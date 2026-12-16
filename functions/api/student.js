import {
  atomicRateLimit, clearRateLimit, cleanText, getCookie, getEnvConfig, hashIp,
  hashSecret, jsonRes, sbFetch, signSession, verifySameOrigin,
  verifySecret, verifySession
} from './_lib/security.js';

const STUDENT_COOKIE = 'mimar_student';
const STUDENT_TTL_SEC = 60 * 60 * 24 * 30; // 30 days

// In-memory cache for Google JWKS public keys (refreshed hourly)
let cachedGoogleJwks = { keys: [], fetchedAt: 0 };

function studentCookieHeader(token, maxAge = STUDENT_TTL_SEC) {
  return `${STUDENT_COOKIE}=${encodeURIComponent(token)}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=${maxAge}`;
}

function clearStudentCookie() {
  return `${STUDENT_COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`;
}

function normalizeEmail(raw) {
  return String(raw || '').trim().toLowerCase().slice(0, 120);
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email);
}

function getGoogleClientId(env) {
  return String(env.GOOGLE_CLIENT_ID || '').trim();
}

function b64UrlToUint8(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}


function extractClientMeta(request) {
  const ua = String(request.headers.get('User-Agent') || '');
  let os = 'جهاز غير معروف';
  let model = '';
  const androidM = ua.match(/Android\s+([0-9.]+)(?:;\s*([^;)]+))?/i);
  if (androidM) {
    os = 'Android';
    const rawModel = (androidM[2] || '').replace(/Build\/.*/i, '').trim();
    if (rawModel && rawModel.toLowerCase() !== 'k' && rawModel.toLowerCase() !== 'mobile') {
      model = rawModel.slice(0, 32);
    }
  } else if (/iPhone/i.test(ua)) {
    os = 'iPhone (iOS)';
  } else if (/iPad/i.test(ua)) {
    os = 'iPad (iPadOS)';
  } else if (/Windows NT/i.test(ua)) {
    os = 'Windows';
  } else if (/Macintosh|Mac OS X/i.test(ua)) {
    os = 'macOS';
  } else if (/Linux/i.test(ua)) {
    os = 'Linux';
  }

  let browser = '';
  if (/Edg\//i.test(ua)) browser = 'Edge';
  else if (/OPR\//i.test(ua)) browser = 'Opera';
  else if (/Firefox\//i.test(ua)) browser = 'Firefox';
  else if (/Chrome\//i.test(ua)) browser = 'Chrome';
  else if (/Safari\//i.test(ua)) browser = 'Safari';

  const parts = [model ? `${os} (${model})` : os];
  if (browser) parts.push(browser);
  const deviceInfo = cleanText(parts.join(' · '), 90);

  const cf = request.cf || {};
  const city = cleanText(cf.city || '', 50);
  const country = cleanText(cf.country || '', 12);
  const geoLocation = city && country ? `${city}, ${country}` : (country || city || 'غير محدد');

  return { deviceInfo, geoLocation };
}

async function patchStudentMeta(env, id, meta) {
  if (!id || !meta) return;
  try {
    await sbFetch(env, `student_users?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      body: {
        device_info: meta.deviceInfo,
        geo_location: meta.geoLocation,
        updated_at: new Date().toISOString()
      }
    });
  } catch { /* ignore if v8.6 columns not yet migrated */ }
}

function randomSecretHex(bytes = 32) {
  const arr = new Uint8Array(bytes);
  crypto.getRandomValues(arr);
  return [...arr].map(b => b.toString(16).padStart(2, '0')).join('');
}

function sanitizeProgress(p) {
  if (!p || typeof p !== 'object') {
    return { completed: [], saved: [], lessons: {}, notes: {}, lastCourseId: '' };
  }
  const completed = Array.isArray(p.completed)
    ? [...new Set(p.completed.map(x => cleanText(x, 60)).filter(Boolean))].slice(0, 500)
    : [];
  const saved = Array.isArray(p.saved)
    ? [...new Set(p.saved.map(x => cleanText(x, 60)).filter(Boolean))].slice(0, 500)
    : [];
  const lessons = {};
  if (p.lessons && typeof p.lessons === 'object') {
    for (const [k, v] of Object.entries(p.lessons).slice(0, 2000)) {
      const ck = cleanText(k, 80);
      if (ck && v) lessons[ck] = true;
    }
  }
  const notes = {};
  if (p.notes && typeof p.notes === 'object') {
    for (const [k, v] of Object.entries(p.notes).slice(0, 200)) {
      const ck = cleanText(k, 60);
      const cv = cleanText(v, 3000);
      if (ck && cv) notes[ck] = cv;
    }
  }
  const lastCourseId = cleanText(p.lastCourseId || '', 60);
  return { completed, saved, lessons, notes, lastCourseId };
}

async function fetchStudentByQuery(env, query) {
  try {
    return await sbFetch(env, `student_users?${query}&select=id,name,email,avatar,google_sub,pass_hash,pass_salt,disabled,token_version,progress`);
  } catch {
    return await sbFetch(env, `student_users?${query}&select=id,name,email,avatar,google_sub,pass_hash,pass_salt,progress`);
  }
}

async function getActiveStudent(request, env) {
  const cfg = getEnvConfig(env);
  const raw = getCookie(request, STUDENT_COOKIE);
  if (!raw) return null;
  const claims = await verifySession(raw, cfg.secret);
  if (!claims || claims.role !== 'student' || !claims.sid) return null;
  const rows = await fetchStudentByQuery(env, `id=eq.${encodeURIComponent(claims.sid)}`);
  const st = Array.isArray(rows) && rows[0] ? rows[0] : null;
  if (!st || st.disabled) return null;
  if (claims.tv && st.token_version && Number(claims.tv) !== Number(st.token_version)) return null;
  return st;
}

async function getGoogleJwks() {
  const now = Date.now();
  if (cachedGoogleJwks.keys.length && (now - cachedGoogleJwks.fetchedAt) < 3600_000) {
    return cachedGoogleJwks.keys;
  }
  const res = await fetch('https://www.googleapis.com/oauth2/v3/certs', {
    headers: { 'User-Agent': 'Mimar-Edge-Backend/2.5' }
  });
  if (!res.ok) throw new Error('JWKS_FETCH_FAILED');
  const data = await res.json();
  if (Array.isArray(data.keys) && data.keys.length) {
    cachedGoogleJwks = { keys: data.keys, fetchedAt: now };
  }
  return cachedGoogleJwks.keys;
}

async function verifyGoogleIdToken(idToken, expectedClientId) {
  if (!idToken || typeof idToken !== 'string' || idToken.length > 4096) return null;
  const parts = idToken.split('.');
  if (parts.length !== 3) return null;

  try {
    const header = JSON.parse(new TextDecoder().decode(b64UrlToUint8(parts[0])));
    const payload = JSON.parse(new TextDecoder().decode(b64UrlToUint8(parts[1])));
    const nowSec = Math.floor(Date.now() / 1000);

    // Validate standard JWT claims strictly
    if (header.alg !== 'RS256' || !header.kid) return null;
    if (payload.iss !== 'https://accounts.google.com' && payload.iss !== 'accounts.google.com') return null;
    if (!expectedClientId || payload.aud !== expectedClientId) return null;
    if (!payload.exp || Number(payload.exp) <= nowSec) return null;
    if (payload.email_verified !== true && payload.email_verified !== 'true') return null;

    // Verify RS256 signature locally using Google JWKS
    const keys = await getGoogleJwks();
    const jwk = keys.find(k => k.kid === header.kid);
    if (!jwk) return null;
    const cryptoKey = await crypto.subtle.importKey(
      'jwk',
      jwk,
      { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
      false,
      ['verify']
    );
    const sigBytes = b64UrlToUint8(parts[2]);
    const signedData = new TextEncoder().encode(`${parts[0]}.${parts[1]}`);
    const valid = await crypto.subtle.verify('RSASSA-PKCS1-v1_5', cryptoKey, sigBytes, signedData);
    if (!valid) return null;

    const email = normalizeEmail(payload.email);
    if (!isValidEmail(email)) return null;
    return {
      sub: cleanText(payload.sub || '', 80),
      email,
      name: cleanText(payload.name || email.split('@')[0], 60) || 'طالب معمار',
      avatar: cleanText(payload.picture || '', 300)
    };
  } catch {
    // Graceful fallback to Google tokeninfo only if JWKS fetch failed
    try {
      const res = await fetch(`https://oauth2.googleapis.com/tokeninfo?id_token=${encodeURIComponent(idToken)}`, {
        headers: { 'User-Agent': 'Mimar-Edge-Backend/2.5' }
      });
      if (!res.ok) return null;
      const info = await res.json();
      if (!expectedClientId || info.aud !== expectedClientId) return null;
      if (info.email_verified !== 'true' && info.email_verified !== true) return null;
      const email = normalizeEmail(info.email);
      if (!isValidEmail(email)) return null;
      return {
        sub: cleanText(info.sub || '', 80),
        email,
        name: cleanText(info.name || email.split('@')[0], 60) || 'طالب معمار',
        avatar: cleanText(info.picture || '', 300)
      };
    } catch {
      return null;
    }
  }
}

export async function onRequestGet({ request, env }) {
  const googleClientId = getGoogleClientId(env);
  try {
    const st = await getActiveStudent(request, env);
    if (!st) return jsonRes({ authenticated: false, student: null, googleClientId }, 200);
    return jsonRes({
      authenticated: true,
      googleClientId,
      student: {
        id: st.id,
        name: st.name,
        email: st.email,
        avatar: st.avatar || '',
        isGoogle: Boolean(st.google_sub),
        progress: sanitizeProgress(st.progress)
      }
    }, 200);
  } catch {
    return jsonRes({ authenticated: false, student: null, googleClientId }, 200);
  }
}

export async function onRequestPost({ request, env }) {
  if (!verifySameOrigin(request)) return jsonRes({ error: 'طلب غير مصرح به' }, 403);
  try {
    const cfg = getEnvConfig(env);
    const body = await request.json().catch(() => ({}));
    const action = String(body.action || '');
    const clientMeta = extractClientMeta(request);

    // 1. GOOGLE SIGN-IN (Hardened against Pre-Account Takeover)
    if (action === 'google') {
      const expectedClientId = getGoogleClientId(env);
      if (!expectedClientId) {
        return jsonRes({ error: 'لم يتم تفعيل تسجيل الدخول عبر Google على الخادم بعد (GOOGLE_CLIENT_ID غير مضبوط).' }, 503);
      }
      const ipH = await hashIp(request, cfg.secret);
      const rl = await atomicRateLimit(env, `st_google:${ipH}`, 20, 600);
      if (!rl.allowed) return jsonRes({ error: 'محاولات كثيرة، يرجى المحاولة بعد قليل' }, 429);

      const gUser = await verifyGoogleIdToken(body.credential, expectedClientId);
      if (!gUser) return jsonRes({ error: 'تعذر التحقق من حساب Google، يرجى المحاولة مجدداً' }, 401);

      // Step A: Look up by google_sub first (most authoritative)
      let rows = await fetchStudentByQuery(env, `google_sub=eq.${encodeURIComponent(gUser.sub)}`);
      let st = Array.isArray(rows) && rows[0] ? rows[0] : null;

      // Step B: If not found by google_sub, look up by verified email
      if (!st) {
        rows = await fetchStudentByQuery(env, `email=eq.${encodeURIComponent(gUser.email)}`);
        st = Array.isArray(rows) && rows[0] ? rows[0] : null;
      }

      if (st && st.disabled) {
        return jsonRes({ error: 'تم تعطيل هذا الحساب من قبل إدارة المنصة' }, 403);
      }

      if (!st) {
        const id = 'st_' + crypto.randomUUID().replace(/-/g, '').slice(0, 14);
        const { hash, salt } = await hashSecret(randomSecretHex(32));
        const progress = sanitizeProgress(body.progress);
        await sbFetch(env, 'student_users', {
          method: 'POST',
          body: {
            id,
            email: gUser.email,
            name: gUser.name,
            avatar: gUser.avatar,
            google_sub: gUser.sub,
            pass_hash: hash,
            pass_salt: salt,
            token_version: 1,
            progress
          }
        });
        st = { id, name: gUser.name, email: gUser.email, avatar: gUser.avatar, google_sub: gUser.sub, token_version: 1, progress };
      } else if (!st.google_sub) {
        // CRITICAL SECURITY FIX (Pre-Account Takeover Defense):
        // Rotate password hash & bump token_version so any unverified pre-registered password is permanently invalidated!
        const { hash, salt } = await hashSecret(randomSecretHex(32));
        const nextTv = Number(st.token_version || 1) + 1;
        await sbFetch(env, `student_users?id=eq.${encodeURIComponent(st.id)}`, {
          method: 'PATCH',
          body: {
            avatar: gUser.avatar,
            google_sub: gUser.sub,
            pass_hash: hash,
            pass_salt: salt,
            token_version: nextTv,
            updated_at: new Date().toISOString()
          }
        });
        st.avatar = gUser.avatar;
        st.google_sub = gUser.sub;
        st.token_version = nextTv;
      } else if (gUser.avatar && st.avatar !== gUser.avatar) {
        await sbFetch(env, `student_users?id=eq.${encodeURIComponent(st.id)}`, {
          method: 'PATCH',
          body: { avatar: gUser.avatar, updated_at: new Date().toISOString() }
        });
        st.avatar = gUser.avatar;
      }

      await patchStudentMeta(env, st.id, clientMeta);
      const token = await signSession(
        { sid: st.id, role: 'student', tv: st.token_version || 1 },
        cfg.secret,
        STUDENT_TTL_SEC
      );
      return jsonRes(
        {
          ok: true,
          student: {
            id: st.id,
            name: st.name,
            email: st.email,
            avatar: st.avatar || '',
            isGoogle: true,
            progress: sanitizeProgress(st.progress)
          }
        },
        200,
        { 'Set-Cookie': studentCookieHeader(token) }
      );
    }

    // 2. EMAIL REGISTER
    if (action === 'register') {
      const name = cleanText(body.name, 60);
      const email = normalizeEmail(body.email);
      const pass = String(body.password || '');
      if (!name || name.length < 2) return jsonRes({ error: 'يرجى إدخال اسمك الكامل' }, 400);
      if (!isValidEmail(email)) return jsonRes({ error: 'صيغة البريد الإلكتروني غير صحيحة' }, 400);
      if (pass.length < 6 || pass.length > 100) return jsonRes({ error: 'كلمة المرور يجب أن تكون 6 أحرف على الأقل' }, 400);

      const ipH = await hashIp(request, cfg.secret);
      const rl = await atomicRateLimit(env, `st_reg:${ipH}`, 8, 3600);
      if (!rl.allowed) return jsonRes({ error: 'تم إنشاء عدة حسابات مؤخراً، يرجى المحاولة لاحقاً' }, 429);

      const existing = await sbFetch(env, `student_users?email=eq.${encodeURIComponent(email)}&select=id`);
      if (Array.isArray(existing) && existing.length > 0) {
        return jsonRes({ error: 'تعذّر إتمام التسجيل بهذه البيانات، جرّب تسجيل الدخول أو استخدم حساب Google.' }, 409);
      }

      const { hash, salt } = await hashSecret(pass);
      const id = 'st_' + crypto.randomUUID().replace(/-/g, '').slice(0, 14);
      const progress = sanitizeProgress(body.progress);
      await sbFetch(env, 'student_users', {
        method: 'POST',
        body: { id, email, name, avatar: '', pass_hash: hash, pass_salt: salt, token_version: 1, progress }
      });

      await patchStudentMeta(env, id, clientMeta);
      const token = await signSession({ sid: id, role: 'student', tv: 1 }, cfg.secret, STUDENT_TTL_SEC);
      return jsonRes(
        { ok: true, student: { id, name, email, avatar: '', isGoogle: false, progress } },
        200,
        { 'Set-Cookie': studentCookieHeader(token) }
      );
    }

    // 3. EMAIL LOGIN (Timing-safe against email enumeration)
    if (action === 'login') {
      const email = normalizeEmail(body.email);
      const pass = String(body.password || '');
      if (!isValidEmail(email) || !pass) return jsonRes({ error: 'يرجى إدخال البريد وكلمة المرور' }, 400);

      const ipH = await hashIp(request, cfg.secret);
      const rlKey = `st_login:${ipH}`;
      const rl = await atomicRateLimit(env, rlKey, 10, 900);
      if (!rl.allowed) return jsonRes({ error: 'محاولات كثيرة فاشلة، يرجى المحاولة بعد 15 دقيقة' }, 429);

      const rows = await fetchStudentByQuery(env, `email=eq.${encodeURIComponent(email)}`);
      const st = Array.isArray(rows) && rows[0] ? rows[0] : null;
      if (!st) {
        // Dummy PBKDF2 hash to prevent timing-based email enumeration
        await hashSecret(pass, '00112233445566778899aabbccddeeff');
        return jsonRes({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' }, 401);
      }
      if (st.disabled) {
        return jsonRes({ error: 'تم تعطيل هذا الحساب من قبل إدارة المنصة' }, 403);
      }
      if (!(await verifySecret(pass, st.pass_hash, st.pass_salt))) {
        return jsonRes({ error: 'البريد الإلكتروني أو كلمة المرور غير صحيحة' }, 401);
      }
      await clearRateLimit(env, rlKey);
      await patchStudentMeta(env, st.id, clientMeta);
      const token = await signSession(
        { sid: st.id, role: 'student', tv: st.token_version || 1 },
        cfg.secret,
        STUDENT_TTL_SEC
      );
      return jsonRes(
        {
          ok: true,
          student: {
            id: st.id,
            name: st.name,
            email: st.email,
            avatar: st.avatar || '',
            isGoogle: Boolean(st.google_sub),
            progress: sanitizeProgress(st.progress)
          }
        },
        200,
        { 'Set-Cookie': studentCookieHeader(token) }
      );
    }

    // 4. SYNC PROGRESS
    if (action === 'sync') {
      const st = await getActiveStudent(request, env);
      if (!st) return jsonRes({ error: 'UNAUTHORIZED' }, 401, { 'Set-Cookie': clearStudentCookie() });
      const progress = sanitizeProgress(body.progress);
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(st.id)}`, {
        method: 'PATCH',
        body: { progress, updated_at: new Date().toISOString() }
      });
      return jsonRes({ ok: true, progress }, 200);
    }

    // 5. SELF-SERVICE: CHANGE PASSWORD (bumps token_version to revoke old sessions)
    if (action === 'change_password') {
      const st = await getActiveStudent(request, env);
      if (!st) return jsonRes({ error: 'UNAUTHORIZED' }, 401, { 'Set-Cookie': clearStudentCookie() });
      const curPass = String(body.currentPassword || '');
      const newPass = String(body.newPassword || '');
      if (newPass.length < 6 || newPass.length > 100) {
        return jsonRes({ error: 'كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل' }, 400);
      }
      if (!st.google_sub) {
        if (!curPass || !(await verifySecret(curPass, st.pass_hash, st.pass_salt))) {
          return jsonRes({ error: 'كلمة المرور الحالية غير صحيحة' }, 401);
        }
      }
      const { hash, salt } = await hashSecret(newPass);
      const nextTv = Number(st.token_version || 1) + 1;
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(st.id)}`, {
        method: 'PATCH',
        body: { pass_hash: hash, pass_salt: salt, token_version: nextTv, updated_at: new Date().toISOString() }
      });
      const token = await signSession({ sid: st.id, role: 'student', tv: nextTv }, cfg.secret, STUDENT_TTL_SEC);
      return jsonRes({ ok: true }, 200, { 'Set-Cookie': studentCookieHeader(token) });
    }

    // 6. SELF-SERVICE: LOGOUT ALL DEVICES
    if (action === 'logout_all') {
      const st = await getActiveStudent(request, env);
      if (!st) return jsonRes({ ok: true }, 200, { 'Set-Cookie': clearStudentCookie() });
      const nextTv = Number(st.token_version || 1) + 1;
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(st.id)}`, {
        method: 'PATCH',
        body: { token_version: nextTv, updated_at: new Date().toISOString() }
      });
      return jsonRes({ ok: true }, 200, { 'Set-Cookie': clearStudentCookie() });
    }

    // 7. SELF-SERVICE: DELETE ACCOUNT
    if (action === 'delete_account') {
      const st = await getActiveStudent(request, env);
      if (!st) return jsonRes({ error: 'UNAUTHORIZED' }, 401, { 'Set-Cookie': clearStudentCookie() });
      await sbFetch(env, `student_users?id=eq.${encodeURIComponent(st.id)}`, { method: 'DELETE' });
      return jsonRes({ ok: true }, 200, { 'Set-Cookie': clearStudentCookie() });
    }

    return jsonRes({ error: 'إجراء غير معروف' }, 400);
  } catch (e) {
    if (String(e.message || '').includes('student_users')) {
      return jsonRes({ error: 'يرجى تشغيل كود student_users_migration.sql في Supabase أولاً' }, 503);
    }
    return jsonRes({ error: 'تعذر الاتصال بالخادم، حاول مجدداً' }, 500);
  }
}

export async function onRequestDelete({ request }) {
  if (!verifySameOrigin(request)) return jsonRes({ error: 'طلب غير مصرح به' }, 403);
  return jsonRes({ ok: true }, 200, { 'Set-Cookie': clearStudentCookie() });
}
