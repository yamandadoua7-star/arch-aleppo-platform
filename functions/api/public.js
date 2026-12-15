import { getEnvConfig, jsonRes, sbFetch } from './_lib/security.js';

export async function onRequestGet({ env }) {
  const cfg = getEnvConfig(env);
  if (!cfg.configured) {
    return jsonRes({ configured: false, data: null }, 200);
  }
  try {
    const rows = await sbFetch(env, 'platform_state?id=eq.main&select=payload,updated_at');
    const row = Array.isArray(rows) ? rows[0] : null;
    return jsonRes({
      configured: true,
      data: row && row.payload && Array.isArray(row.payload.programs) ? row.payload : null,
      updatedAt: row ? row.updated_at : null
    }, 200, { 'Cache-Control': 'public, max-age=30, s-maxage=60' });
  } catch (err) {
    return jsonRes({ configured: true, data: null, error: 'DB_UNAVAILABLE', detail: String(err && err.message || '').slice(0, 180) }, 200);
  }
}
