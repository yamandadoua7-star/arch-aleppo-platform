import {
  checkRateLimit, cleanText, getEnvConfig, hashIp, isValidHttpUrl, jsonRes,
  recordRateHit, sbFetch, verifySameOrigin
} from './_lib/security.js';

export async function onRequestPost({ request, env }) {
  if (!verifySameOrigin(request)) return jsonRes({ error: 'طلب غير مصرح به' }, 403);
  const cfg = getEnvConfig(env);
  if (!cfg.configured) return jsonRes({ ok: false, error: 'BACKEND_NOT_CONFIGURED' }, 503);

  let body;
  try { body = await request.json(); } catch { return jsonRes({ error: 'INVALID_JSON' }, 400); }

  const title = cleanText(body && body.title, 180);
  const url = cleanText(body && body.url, 500);
  const note = cleanText(body && body.note, 600);

  if (!title || title.length < 3) return jsonRes({ error: 'يرجى كتابة عنوان واضح للاقتراح' }, 400);
  if (url && !isValidHttpUrl(url)) return jsonRes({ error: 'الرابط غير صالح' }, 400);

  try {
    const ipHash = await hashIp(request, cfg.secret);
    const bucket = `suggest:${ipHash}`;
    const rl = await checkRateLimit(env, bucket, 6, 3600);
    if (!rl.allowed) {
      return jsonRes({ error: 'تم إرسال عدة اقتراحات مؤخراً، يرجى المحاولة لاحقاً' }, 429);
    }

    await recordRateHit(env, bucket, 3600);
    await sbFetch(env, 'suggestions', {
      method: 'POST',
      body: { title, url, note, ip_hash: ipHash }
    });
    return jsonRes({ ok: true }, 201);
  } catch {
    return jsonRes({ error: 'تعذر حفظ الاقتراح حالياً' }, 500);
  }
}
