import {
  checkRateLimit, cleanText, getEnvConfig, hashIp, jsonRes, recordRateHit, sbFetch, verifySameOrigin
} from './_lib/security.js';

const ALLOWED_TYPES = new Set(['visit', 'course', 'program', 'click', 'search']);

export async function onRequestPost({ request, env }) {
  if (!verifySameOrigin(request)) return jsonRes({ ok: false }, 403);
  const cfg = getEnvConfig(env);
  if (!cfg.configured) return jsonRes({ ok: true, localOnly: true }, 200);

  let body;
  try { body = await request.json(); } catch { return jsonRes({ error: 'INVALID_JSON' }, 400); }

  const type = cleanText(body && body.type, 20);
  if (!ALLOWED_TYPES.has(type)) return jsonRes({ error: 'INVALID_TYPE' }, 400);

  try {
    // Rate limit per IP: max 60 tracking events per 5 minutes (prevents analytics flooding / DB abuse)
    const ipHash = await hashIp(request, cfg.secret);
    const bucket = `track:${ipHash}`;
    const rl = await checkRateLimit(env, bucket, 60, 300);
    if (!rl.allowed) return jsonRes({ ok: false, limited: true }, 429);
    await recordRateHit(env, bucket, 300);

    if (type === 'visit') {
      const today = new Date().toISOString().slice(0, 10);
      await sbFetch(env, 'rpc/inc_daily_visit', { method: 'POST', body: { p_day: today } });
    } else {
      let key = cleanText(body && body.key, type === 'search' ? 40 : 120);
      if (type === 'search') {
        key = key.toLowerCase().replace(/[^\u0600-\u06FFa-z0-9\s.-]/g, '').trim();
        if (key.length < 2) return jsonRes({ ok: true }, 200);
      }
      if (!key) return jsonRes({ error: 'MISSING_KEY' }, 400);
      await sbFetch(env, 'rpc/inc_counter', { method: 'POST', body: { p_kind: type, p_key: key } });
    }
    return jsonRes({ ok: true }, 200);
  } catch {
    return jsonRes({ ok: false }, 200);
  }
}
