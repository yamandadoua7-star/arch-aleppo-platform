import { getEnvConfig, jsonRes, sbFetch } from './_lib/security.js';

export async function onRequestGet({ request, env }) {
  try {
    getEnvConfig(env);
    const rows = await sbFetch(env, 'platform_state?id=eq.main&select=payload,updated_at');
    const row = Array.isArray(rows) && rows[0] ? rows[0] : null;
    const updatedAt = row && row.updated_at ? String(row.updated_at) : 'empty';
    const etag = `W/"mimar-${updatedAt}"`;
    const cacheHeaders = {
      'Cache-Control': 'public, max-age=60, stale-while-revalidate=300',
      'ETag': etag
    };
    const inm = request.headers.get('If-None-Match');
    if (inm && inm === etag) {
      return new Response(null, { status: 304, headers: cacheHeaders });
    }
    return jsonRes({
      ok: true,
      catalog: row && row.payload && Array.isArray(row.payload.programs) ? row.payload : null,
      updatedAt: row ? row.updated_at : null
    }, 200, cacheHeaders);
  } catch {
    return jsonRes({ ok: false, catalog: null }, 503, { 'Cache-Control': 'no-store' });
  }
}
