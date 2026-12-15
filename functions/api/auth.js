import {
  addAudit, buildSessionCookie, checkRateLimit, clearRateLimit, clearSessionCookie,
  ensureOwnerExists, getEnvConfig, hashIp, jsonRes, normalizeCode, recordRateHit,
  requireSession, sbFetch, signSession, verifySecret
} from './_lib/security.js';

// GET /api/auth — verify existing HttpOnly session
export async function onRequestGet({ request, env }) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) {
    return jsonRes({ configured: false, authenticated: false }, 200);
  }
  const { user, error } = await requireSession(request, env);
  if (error) return jsonRes({ configured: true, authenticated: false }, 200);
  return jsonRes({ configured: true, authenticated: true, user }, 200);
}

// POST /api/auth — login with PBKDF2-SHA256 verification + brute-force protection
export async function onRequestPost({ request, env }) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) {
    return jsonRes({ configured: false, error: 'BACKEND_NOT_CONFIGURED' }, 503);
  }

  let body;
  try { body = await request.json(); } catch { return jsonRes({ error: 'طلب غير صالح' }, 400); }

  const rawCode = String((body && body.code) || '');
  const codeExact = normalizeCode(rawCode, false);
  const codeUpper = normalizeCode(rawCode, true);

  if (!codeExact || codeExact.length > 100) {
    return jsonRes({ error: 'يرجى إدخال رمز الدخول' }, 400);
  }

  try {
    const ipHash = await hashIp(request, cfg.secret);
    const bucket = `login:${ipHash}`;
    const rl = await checkRateLimit(env, bucket, 5, 900); // 5 attempts per 15 min
    if (!rl.allowed) {
      const mins = Math.max(1, Math.ceil((rl.retryAfter || 60) / 60));
      return jsonRes({ error: `تم تجاوز عدد المحاولات المسموحة. حاول مجدداً بعد ${mins} دقيقة.` }, 429);
    }
    await ensureOwnerExists(env);
    const users = await sbFetch(env, 'admin_users?select=id,role,name,code_hash,code_salt,perms,disabled');
    let matched = null;

    for (const u of (users || [])) {
      // Owner password preserves case (with Arabic numeral normalization); admin codes are case-insensitive
      const candidate = u.role === 'owner' ? codeExact : codeUpper;
      const ok = await verifySecret(candidate, u.code_hash, u.code_salt);
      if (ok) {
        matched = u;
        break;
      }
      // Fallback for owner if typed uppercase/lowercase accidentally on initial numeric/simple code
      if (u.role === 'owner' && codeUpper !== codeExact) {
        if (await verifySecret(codeUpper, u.code_hash, u.code_salt)) {
          matched = u;
          break;
        }
      }
    }

    if (!matched) {
      await recordRateHit(env, bucket, 900);
      return jsonRes({ error: 'رمز الدخول غير صحيح' }, 401);
    }

    if (matched.disabled) {
      return jsonRes({ error: 'تم إيقاف هذا الحساب من قبل المالك' }, 403);
    }

    await clearRateLimit(env, bucket);
    const sessionUser = { id: matched.id, role: matched.role, name: matched.name, perms: matched.perms || {} };
    const token = await signSession({ uid: matched.id, role: matched.role }, cfg.secret);
    await addAudit(env, sessionUser, 'تسجيل دخول', matched.name);

    return jsonRes(
      { ok: true, user: sessionUser },
      200,
      { 'Set-Cookie': buildSessionCookie(token) }
    );
  } catch (err) {
    return jsonRes({ error: 'تعذر الاتصال بقاعدة البيانات: ' + String(err && err.message || '').slice(0, 120) }, 500);
  }
}

// DELETE /api/auth — logout & revoke cookie
export async function onRequestDelete() {
  return jsonRes({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie() });
}
