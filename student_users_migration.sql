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

-- v8.6: Track student device & approximate geo location (city, country from Cloudflare edge)
ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS device_info TEXT NOT NULL DEFAULT '';
ALTER TABLE public.student_users ADD COLUMN IF NOT EXISTS geo_location TEXT NOT NULL DEFAULT '';
