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
  let url = cleanText(body && body.url, 500);
  let note = cleanText(body && body.note, 600);
  const type = cleanText(body && body.type, 40);

  if (!title || title.length < 2) return jsonRes({ error: 'يرجى كتابة عنوان واضح للاقتراح' }, 400);

  // Auto-normalize URL if user omitted https://, or fold plain text into note
  if (url) {
    if (!/^https?:\/\//i.test(url) && /^[a-z0-9.-]+\.[a-z]{2,}/i.test(url)) {
      url = 'https://' + url;
    }
    if (!isValidHttpUrl(url)) {
      note = note ? (url + ' — ' + note) : url;
      url = '';
    }
  }
  if (type && !note.includes('[')) {
    const typeLbl = type === 'course' ? 'كورس' : type === 'ai' ? 'أداة ذكاء' : type === 'channel' ? 'قناة/مرجع' : type;
    note = note ? (`[${typeLbl}] ` + note) : `[${typeLbl}]`;
  }

  try {
    const ipHash = await hashIp(request, cfg.secret);
    // Graceful rate limit (never break suggestion saving if rate_limits table differs)
    try {
      const bucket = `suggest:${ipHash}`;
      const rl = await checkRateLimit(env, bucket, 12, 3600);
      if (!rl.allowed) {
        return jsonRes({ error: 'تم إرسال عدة اقتراحات مؤخراً، يرجى المحاولة لاحقاً' }, 429);
      }
      await recordRateHit(env, bucket, 3600);
    } catch {}

    try {
      await sbFetch(env, 'suggestions', {
        method: 'POST',
        body: { title, url, note, ip_hash: ipHash }
      });
    } catch {
      await sbFetch(env, 'suggestions', {
        method: 'POST',
        body: { title, url, note }
      });
    }
    return jsonRes({ ok: true }, 201);
  } catch {
    return jsonRes({ error: 'تعذر حفظ الاقتراح حالياً' }, 500);
  }
}
