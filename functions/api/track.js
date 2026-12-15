import { cleanText, getEnvConfig, jsonRes, sbFetch } from './_lib/security.js';

const ALLOWED_TYPES = new Set(['visit', 'course', 'program', 'click', 'search']);

export async function onRequestPost({ request, env }) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) return jsonRes({ ok: true, localOnly: true }, 200);

  let body;
  try { body = await request.json(); } catch { return jsonRes({ error: 'INVALID_JSON' }, 400); }

  const type = cleanText(body && body.type, 20);
  if (!ALLOWED_TYPES.has(type)) return jsonRes({ error: 'INVALID_TYPE' }, 400);

  try {
    if (type === 'visit') {
      const today = new Date().toISOString().slice(0, 10);
      await sbFetch(env, 'rpc/inc_daily_visit', { method: 'POST', body: { p_day: today } });
    } else {
      const key = cleanText(body && body.key, 120);
      if (!key) return jsonRes({ error: 'MISSING_KEY' }, 400);
      await sbFetch(env, 'rpc/inc_counter', { method: 'POST', body: { p_kind: type, p_key: key } });
    }
    return jsonRes({ ok: true }, 200);
  } catch {
    return jsonRes({ ok: false }, 200);
  }
}
