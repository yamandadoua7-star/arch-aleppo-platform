// Mimar Platform — Server-Side Security, Cryptography & Supabase REST Helpers
// Runs strictly on Cloudflare Pages Functions (Edge). Zero secrets exposed to client.

const enc = new TextEncoder();
const dec = new TextDecoder();

export const COOKIE_NAME = 'mimar_session';
export const SESSION_TTL_SEC = 60 * 60 * 12; // 12 hours

export function jsonRes(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      ...extraHeaders
    }
  });
}

export function normalizeCode(raw, uppercase = false) {
  let s = String(raw || '').trim();
  // Convert Arabic-Indic and Eastern Arabic digits to Western 0-9
  s = s.replace(/[٠-٩]/g, d => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
       .replace(/[۰-۹]/g, d => String('۰۱۲۳۴۵۶۷۸۹'.indexOf(d)));
  return uppercase ? s.toUpperCase() : s;
}

export function isValidHttpUrl(u) {
  if (!u || typeof u !== 'string') return false;
  const s = u.trim();
  if (s.startsWith('data:image/jpeg;base64,') || s.startsWith('data:image/png;base64,') || s.startsWith('data:image/webp;base64,')) {
    return s.length < 350000;
  }
  if (/^[a-zA-Z0-9._-]+\.(jpg|jpeg|png|webp|svg)$/.test(s)) return true;
  try {
    const parsed = new URL(s);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function cleanText(v, maxLen = 500) {
  return String(v == null ? '' : v).trim().slice(0, maxLen);
}

function toHex(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

function fromHex(hex) {
  const arr = new Uint8Array(hex.length / 2);
  for (let i = 0; i < arr.length; i++) arr[i] = parseInt(hex.substr(i * 2, 2), 16);
  return arr;
}

function toB64Url(bytes) {
  let bin = '';
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < u8.length; i++) bin += String.fromCharCode(u8[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromB64Url(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const bin = atob(str.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return diff === 0;
}

// PBKDF2-SHA256 Password / Admin Code Hashing (100,000 iterations + 16-byte random salt)
export async function hashSecret(secret, saltHex = null) {
  const salt = saltHex ? fromHex(saltHex) : crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'PBKDF2' }, false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, key, 256);
  return { hash: toHex(bits), salt: toHex(salt) };
}

export async function verifySecret(secret, expectedHash, saltHex) {
  if (!secret || !expectedHash || !saltHex) return false;
  const { hash } = await hashSecret(secret, saltHex);
  return timingSafeEqual(hash, expectedHash);
}

// HMAC-SHA256 Signed Session Token (stored in HttpOnly; Secure; SameSite=Strict cookie)
async function getHmacKey(secret) {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

export async function signSession(payload, secret) {
  const body = { ...payload, exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC };
  const bodyB64 = toB64Url(enc.encode(JSON.stringify(body)));
  const key = await getHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(bodyB64));
  return `${bodyB64}.${toB64Url(sig)}`;
}

export async function verifySession(token, secret) {
  if (!token || !secret || !token.includes('.')) return null;
  const [bodyB64, sigB64] = token.split('.');
  if (!bodyB64 || !sigB64) return null;
  try {
    const key = await getHmacKey(secret);
    const ok = await crypto.subtle.verify('HMAC', key, fromB64Url(sigB64), enc.encode(bodyB64));
    if (!ok) return null;
    const payload = JSON.parse(dec.decode(fromB64Url(bodyB64)));
    if (!payload.exp || payload.exp < Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch {
    return null;
  }
}

export function getCookie(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) return decodeURIComponent(part.slice(idx + 1).trim());
  }
  return null;
}

export function buildSessionCookie(token, maxAge = SESSION_TTL_SEC) {
  return `${COOKIE_NAME}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

export function clearSessionCookie() {
  return `${COOKIE_NAME}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

export async function hashIp(request, salt) {
  const ip = request.headers.get('CF-Connecting-IP') || request.headers.get('X-Forwarded-For') || 'unknown';
  const buf = await crypto.subtle.digest('SHA-256', enc.encode(`${salt}:${ip}`));
  return toHex(buf).slice(0, 24);
}

// Supabase Server-Side REST Client (Service Role Key ONLY)
export function getEnvConfig(env) {
  const url = (env.SUPABASE_URL || '').replace(/\/+$/, '');
  const key = env.SUPABASE_SERVICE_ROLE_KEY || '';
  const secret = env.SESSION_SECRET || '';
  const ownerInit = env.OWNER_INITIAL_PASS || '2026';
  return { url, key, secret, ownerInit, configured: Boolean(url && key && secret) };
}

export async function sbFetch(env, path, opts = {}) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) throw new Error('BACKEND_NOT_CONFIGURED');
  const headers = {
    'apikey': cfg.key,
    'User-Agent': 'Mimar-Edge-Backend/1.0',
    'Content-Type': 'application/json',
    ...(cfg.key.startsWith('eyJ') ? { 'Authorization': `Bearer ${cfg.key}` } : {}),
    ...(opts.headers || {})
  };
  const res = await fetch(`${cfg.url}/rest/v1/${path}`, {
    method: opts.method || 'GET',
    headers,
    body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { data = text; }
  if (!res.ok) {
    throw new Error(`SUPABASE_${res.status}: ${typeof data === 'string' ? data : JSON.stringify(data)}`);
  }
  return data;
}

// Privacy-preserving Rate Limiter backed by Supabase
export async function checkRateLimit(env, bucketKey, maxAttempts, windowSec) {
  const now = Date.now();
  const rows = await sbFetch(env, `rate_limits?bucket_key=eq.${encodeURIComponent(bucketKey)}&select=*`);
  const row = Array.isArray(rows) ? rows[0] : null;
  if (!row) return { allowed: true, remaining: maxAttempts };
  const elapsed = (now - new Date(row.window_start).getTime()) / 1000;
  if (elapsed >= windowSec) {
    await sbFetch(env, `rate_limits?bucket_key=eq.${encodeURIComponent(bucketKey)}`, { method: 'DELETE' });
    return { allowed: true, remaining: maxAttempts };
  }
  if (row.attempts >= maxAttempts) {
    return { allowed: false, retryAfter: Math.ceil(windowSec - elapsed) };
  }
  return { allowed: true, remaining: maxAttempts - row.attempts };
}

export async function recordRateHit(env, bucketKey, windowSec) {
  const nowIso = new Date().toISOString();
  const rows = await sbFetch(env, `rate_limits?bucket_key=eq.${encodeURIComponent(bucketKey)}&select=*`);
  const row = Array.isArray(rows) ? rows[0] : null;
  if (!row || ((Date.now() - new Date(row.window_start).getTime()) / 1000) >= windowSec) {
    await sbFetch(env, 'rate_limits', {
      method: 'POST',
      headers: { 'Prefer': 'resolution=merge-duplicates' },
      body: { bucket_key: bucketKey, attempts: 1, window_start: nowIso }
    });
  } else {
    await sbFetch(env, `rate_limits?bucket_key=eq.${encodeURIComponent(bucketKey)}`, {
      method: 'PATCH',
      body: { attempts: row.attempts + 1 }
    });
  }
}

export async function clearRateLimit(env, bucketKey) {
  await sbFetch(env, `rate_limits?bucket_key=eq.${encodeURIComponent(bucketKey)}`, { method: 'DELETE' });
}

// Ensure Owner account exists on first boot (hashed with PBKDF2-SHA256)
export async function ensureOwnerExists(env) {
  const rows = await sbFetch(env, 'admin_users?id=eq.owner&select=*');
  if (Array.isArray(rows) && rows.length > 0) return rows[0];
  const cfg = getEnvConfig(env);
  const { hash, salt } = await hashSecret(normalizeCode(cfg.ownerInit, false));
  const owner = {
    id: 'owner',
    role: 'owner',
    name: 'م. يمان دادوع',
    code_hint: 'المالك',
    code_hash: hash,
    code_salt: salt,
    perms: {},
    disabled: false
  };
  await sbFetch(env, 'admin_users', {
    method: 'POST',
    headers: { 'Prefer': 'resolution=merge-duplicates' },
    body: owner
  });
  return owner;
}

// Verify active session cookie + live DB user status & permissions
export async function requireSession(request, env) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) return { error: jsonRes({ error: 'BACKEND_NOT_CONFIGURED' }, 503) };
  const token = getCookie(request, COOKIE_NAME);
  const claims = await verifySession(token, cfg.secret);
  if (!claims || !claims.uid) {
    return { error: jsonRes({ error: 'UNAUTHORIZED' }, 401, { 'Set-Cookie': clearSessionCookie() }) };
  }
  const rows = await sbFetch(env, `admin_users?id=eq.${encodeURIComponent(claims.uid)}&select=id,role,name,perms,disabled`);
  const user = Array.isArray(rows) ? rows[0] : null;
  if (!user || user.disabled) {
    return { error: jsonRes({ error: 'SESSION_REVOKED' }, 401, { 'Set-Cookie': clearSessionCookie() }) };
  }
  return { user };
}

export function hasPerm(user, perm) {
  if (!user) return false;
  if (user.role === 'owner') return true;
  return Boolean(user.perms && user.perms[perm]);
}

export async function addAudit(env, user, action, target = '') {
  try {
    await sbFetch(env, 'audit_logs', {
      method: 'POST',
      body: {
        actor: user ? user.name : 'النظام',
        role: user ? (user.role === 'owner' ? 'المالك' : 'مشرف') : 'system',
        action: cleanText(action, 120),
        target: cleanText(target, 200)
      }
    });
  } catch {}
}
