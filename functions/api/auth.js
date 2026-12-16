import {
  addAudit, buildSessionCookie, checkRateLimit, clearRateLimit, clearSessionCookie,
  computeCodeLookup, ensureOwnerExists, getEnvConfig, hashIp, jsonRes, normalizeCode,
  recordRateHit, requireSession, sbFetch, signSession, verifySameOrigin, verifySecret
} from './_lib/security.js';

export async function onRequestGet({ request, env }) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) return jsonRes({ configured: false, authenticated: false }, 200);
  const { user, error } = await requireSession(request, env);
  if (error) return jsonRes({ configured: true, authenticated: false }, 200);
  return jsonRes({ configured: true, authenticated: true, user }, 200);
}

export async function onRequestPost({ request, env }) {
  if (!verifySameOrigin(request)) return jsonRes({ error: 'طلب غير مصرح به' }, 403);
  const cfg = getEnvConfig(env);
  if (!cfg.configured) return jsonRes({ configured: false, error: 'BACKEND_NOT_CONFIGURED' }, 503);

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
    const rl = await checkRateLimit(env, bucket, 5, 900);
    if (!rl.allowed) {
      const mins = Math.max(1, Math.ceil((rl.retryAfter || 60) / 60));
      return jsonRes({ error: `تم تجاوز عدد المحاولات المسموحة. حاول مجدداً بعد ${mins} دقيقة.` }, 429);
    }

    await ensureOwnerExists(env);
    let users;
    try {
      users = await sbFetch(env, 'admin_users?select=id,role,name,code_hash,code_salt,perms,disabled,token_version');
    } catch {
      users = await sbFetch(env, 'admin_users?select=id,role,name,code_hash,code_salt,perms,disabled');
    }
    const lookup = await computeCodeLookup(codeUpper, cfg.secret);

    let matched = null;

    // 1. Check Owner first (1 PBKDF2 call)
    const owner = (users || []).find(u => u.role === 'owner');
    if (owner) {
      if (await verifySecret(codeExact, owner.code_hash, owner.code_salt)) {
        matched = owner;
      } else if (codeUpper !== codeExact && await verifySecret(codeUpper, owner.code_hash, owner.code_salt)) {
        matched = owner;
      }
    }

    // 2. O(1) lookup for admins with _lk fingerprint (1 PBKDF2 call regardless of team size!)
    if (!matched) {
      const admins = (users || []).filter(u => u.role === 'admin');
      const fastHit = admins.find(u => u.perms && u.perms._lk === lookup);
      if (fastHit) {
        if (await verifySecret(codeUpper, fastHit.code_hash, fastHit.code_salt)) matched = fastHit;
      } else {
        // Backward-compatible fallback for legacy admin rows created before v7.0 (no _lk yet)
        const legacyAdmins = admins.filter(u => !(u.perms && u.perms._lk));
        for (const u of legacyAdmins) {
          if (await verifySecret(codeUpper, u.code_hash, u.code_salt)) {
            matched = u;
            // Upgrade row with _lk asynchronously for O(1) future logins
            sbFetch(env, `admin_users?id=eq.${encodeURIComponent(u.id)}`, {
              method: 'PATCH',
              body: { perms: { ...(u.perms || {}), _lk: lookup } }
            }).catch(() => {});
            break;
          }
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
    const cleanPerms = { ...(matched.perms || {}) };
    delete cleanPerms._lk;
    const sessionUser = { id: matched.id, role: matched.role, name: matched.name, perms: cleanPerms };
    const token = await signSession({ uid: matched.id, role: matched.role }, cfg.secret);
    await addAudit(env, sessionUser, 'تسجيل دخول', matched.name);

    return jsonRes({ ok: true, user: sessionUser }, 200, { 'Set-Cookie': buildSessionCookie(token) });
  } catch {
    return jsonRes({ error: 'تعذر الاتصال بالخادم، حاول مجدداً' }, 500);
  }
}

export async function onRequestDelete({ request }) {
  if (!verifySameOrigin(request)) return jsonRes({ error: 'طلب غير مصرح به' }, 403);
  return jsonRes({ ok: true }, 200, { 'Set-Cookie': clearSessionCookie() });
}
