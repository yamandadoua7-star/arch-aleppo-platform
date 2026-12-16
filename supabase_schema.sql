-- ============================================================================
-- Mimar Platform (معمار) — Hardened PostgreSQL Schema for Supabase
-- Run this entire script ONCE inside Supabase -> SQL Editor -> New Query
-- Security: Row Level Security (RLS) is ENABLED on every table with ZERO
-- public/anon policies. Only Cloudflare Pages Functions using the server-side
-- SUPABASE_SERVICE_ROLE_KEY can read or write these tables.
-- ============================================================================

-- 1. Main Platform Catalog State (single JSONB document with revision tracking)
CREATE TABLE IF NOT EXISTS public.platform_state (
  id TEXT PRIMARY KEY,
  payload JSONB NOT NULL DEFAULT '{}'::jsonb,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_by TEXT NOT NULL DEFAULT 'system'
);

-- 2. Admin & Owner Accounts (PBKDF2-SHA256 salted password/code hashes ONLY)
CREATE TABLE IF NOT EXISTS public.admin_users (
  id TEXT PRIMARY KEY,
  role TEXT NOT NULL CHECK (role IN ('owner', 'admin')),
  name TEXT NOT NULL,
  code_hint TEXT NOT NULL DEFAULT '',
  code_hash TEXT NOT NULL,
  code_salt TEXT NOT NULL,
  perms JSONB NOT NULL DEFAULT '{}'::jsonb,
  disabled BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Daily Visit Counters
CREATE TABLE IF NOT EXISTS public.analytics_daily (
  day DATE PRIMARY KEY,
  visits INTEGER NOT NULL DEFAULT 0
);

-- 4. Aggregated Interaction Counters (course views, program views, clicks, searches)
CREATE TABLE IF NOT EXISTS public.analytics_counters (
  kind TEXT NOT NULL CHECK (kind IN ('course', 'program', 'click', 'search')),
  item_key TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (kind, item_key)
);

-- 5. Student Content Suggestions
CREATE TABLE IF NOT EXISTS public.suggestions (
  id BIGSERIAL PRIMARY KEY,
  title TEXT NOT NULL,
  url TEXT NOT NULL DEFAULT '',
  note TEXT NOT NULL DEFAULT '',
  ip_hash TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 6. Admin Audit Log
CREATE TABLE IF NOT EXISTS public.audit_logs (
  id BIGSERIAL PRIMARY KEY,
  actor TEXT NOT NULL,
  role TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 7. Brute-Force Rate Limiting (IP hashes only — privacy preserving)
CREATE TABLE IF NOT EXISTS public.rate_limits (
  bucket_key TEXT PRIMARY KEY,
  attempts INTEGER NOT NULL DEFAULT 1,
  window_start TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Atomic RPC helper for daily visit increments (prevents race conditions)
CREATE OR REPLACE FUNCTION public.inc_daily_visit(p_day DATE)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  INSERT INTO public.analytics_daily (day, visits)
  VALUES (p_day, 1)
  ON CONFLICT (day) DO UPDATE SET visits = public.analytics_daily.visits + 1;
END;
$$;

-- Atomic RPC helper for interaction counters
CREATE OR REPLACE FUNCTION public.inc_counter(p_kind TEXT, p_key TEXT)
RETURNS VOID LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN
  INSERT INTO public.analytics_counters (kind, item_key, count, updated_at)
  VALUES (p_kind, p_key, 1, NOW())
  ON CONFLICT (kind, item_key) DO UPDATE
    SET count = public.analytics_counters.count + 1, updated_at = NOW();
END;
$$;

-- ============================================================================
-- STRICT ROW LEVEL SECURITY (DENY ALL ANON / CLIENT-SIDE ACCESS)
-- ============================================================================
ALTER TABLE public.platform_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.admin_users ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analytics_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.analytics_counters ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.suggestions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.rate_limits ENABLE ROW LEVEL SECURITY;

-- Revoke direct execute on RPCs from anon/authenticated roles (service_role only)
REVOKE ALL ON FUNCTION public.inc_daily_visit(DATE) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION public.inc_counter(TEXT, TEXT) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.inc_daily_visit(DATE) TO service_role;
GRANT EXECUTE ON FUNCTION public.inc_counter(TEXT, TEXT) TO service_role;

-- Explicit service_role grants for Supabase new Secret Keys (sb_secret_*)
GRANT USAGE ON SCHEMA public TO service_role;
GRANT ALL ON ALL TABLES IN SCHEMA public TO service_role;
GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO service_role;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA public TO service_role;

-- Run this once in Supabase -> SQL Editor -> New Query to enable Student Accounts, Google Sign-In & Cloud Progress Sync
CREATE TABLE IF NOT EXISTS public.student_users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  avatar TEXT NOT NULL DEFAULT '',
  google_sub TEXT,
  pass_hash TEXT NOT NULL,
  pass_salt TEXT NOT NULL,
  progress JSONB NOT NULL DEFAULT '{"completed":[],"saved":[],"lessons":{},"notes":{},"lastCourseId":""}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS avatar TEXT NOT NULL DEFAULT '';
ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS google_sub TEXT;

ALTER TABLE public.student_users ENABLE ROW LEVEL SECURITY;

GRANT USAGE ON SCHEMA public TO service_role;
GRANT ALL ON TABLE public.student_users TO service_role;

-- Run this once in Supabase -> SQL Editor -> New Query (Mimar v8.5 Hardened Release)
-- Enables Student Accounts, Google Sign-In, Session Revocation (token_version), Admin Student Controls & Atomic Rate Limiting

CREATE TABLE IF NOT EXISTS public.student_users (
  id TEXT PRIMARY KEY,
  email TEXT UNIQUE NOT NULL,
  name TEXT NOT NULL,
  avatar TEXT NOT NULL DEFAULT '',
  google_sub TEXT,
  pass_hash TEXT NOT NULL,
  pass_salt TEXT NOT NULL,
  disabled BOOLEAN NOT NULL DEFAULT FALSE,
  token_version INTEGER NOT NULL DEFAULT 1,
  progress JSONB NOT NULL DEFAULT '{"completed":[],"saved":[],"lessons":{},"notes":{},"lastCourseId":""}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS avatar TEXT NOT NULL DEFAULT '';
ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS google_sub TEXT;
ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS disabled BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE public.admin_users ADD COLUMN IF NOT EXISTS token_version INTEGER NOT NULL DEFAULT 1;

CREATE INDEX IF NOT EXISTS idx_student_users_google_sub ON public.student_users (google_sub) WHERE google_sub IS NOT NULL;

ALTER TABLE public.student_users ENABLE ROW LEVEL SECURITY;

GRANT USAGE ON SCHEMA public TO service_role;
GRANT ALL ON TABLE public.student_users TO service_role;

-- Atomic Rate Limiting RPC with automatic expired-row cleanup (prevents TOCTOU race & DB bloat)
CREATE OR REPLACE FUNCTION public.check_and_hit_rate_limit(
  p_bucket TEXT,
  p_max INTEGER,
  p_window_sec INTEGER
)
RETURNS TABLE(allowed BOOLEAN, current_hits INTEGER, retry_after_sec INTEGER)
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
DECLARE
  v_now TIMESTAMPTZ := NOW();
  v_reset TIMESTAMPTZ := v_now + make_interval(secs => p_window_sec);
  v_hits INTEGER;
  v_existing_reset TIMESTAMPTZ;
BEGIN
  -- Probabilistic cleanup (~5% of calls) of expired rows to prevent table bloat
  IF random() < 0.05 THEN
    DELETE FROM public.rate_limits WHERE reset_at < v_now;
  END IF;

  INSERT INTO public.rate_limits (bucket_key, hits, reset_at)
  VALUES (p_bucket, 1, v_reset)
  ON CONFLICT (bucket_key) DO UPDATE
  SET
    hits = CASE WHEN public.rate_limits.reset_at <= v_now THEN 1 ELSE public.rate_limits.hits + 1 END,
    reset_at = CASE WHEN public.rate_limits.reset_at <= v_now THEN v_reset ELSE public.rate_limits.reset_at END
  RETURNING public.rate_limits.hits, public.rate_limits.reset_at
  INTO v_hits, v_existing_reset;

  allowed := (v_hits <= p_max);
  current_hits := v_hits;
  retry_after_sec := GREATEST(1, CEIL(EXTRACT(EPOCH FROM (v_existing_reset - v_now)))::INTEGER);
  RETURN NEXT;
END;
$$;

GRANT EXECUTE ON FUNCTION public.check_and_hit_rate_limit(TEXT, INTEGER, INTEGER) TO service_role;
