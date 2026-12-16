import { atomicRateLimit, getEnvConfig, hashIp, verifySameOrigin } from './_lib/security.js';

function makeHeaders(hasData) {
  return {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': hasData ? 'public, max-age=3600' : 'no-store',
    'X-Content-Type-Options': 'nosniff'
  };
}

const YT_UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36';

const TOPIC_RULES = [
  {
    title: 'التصميم الداخلي والديكور',
    re: /(interior|bedroom|living|kitchen|bath|sofa|curtain|furniture|room|dining|office|salon|داخلي|ديكور|غرف|غرفة|مطبخ|حمام|مجلس|صالة|نوم|أثاث|اثاث|ستائر|مكتب|فيلا داخلي)/i
  },
  {
    title: 'التصميم الخارجي والواجهات',
    re: /(exterior|facade|villa|building|house|landscape|garden|pool|urban|site|tower|خارجي|واجهة|واجهات|فيلا|مبنى|مباني|عمارة|حديقة|لاندسكيب|مسبح|برج|منزل|شاليه)/i
  },
  {
    title: 'الإضاءة والخامات والرندر الواقعي',
    re: /(render|vray|v-ray|corona|lumion|light|lighting|material|texture|camera|hdri|sun|night|realism|realistic|post|photoshop|رندر|ريندر|فيراي|كورونا|لوميون|إضاءة|اضاءة|خامات|ماتيريال|كاميرا|واقعي|واقعية|ليلي|نهاري|فوتوشوب)/i
  },
  {
    title: 'النمذجة والكتل والتفاصيل المعمارية',
    re: /(model|modeling|poly|spline|rhino|grasshopper|organic|parametric|stair|roof|wall|door|window|shell|mass|cad|revit|bim|مودلينج|موديلنج|نمذجة|كتلة|كتل|عضوي|بارامتريك|درج|سلم|سقف|قشرية|تمرين|تطبيق|تفاصيل|رينو|ريفيت|اوتوكاد)/i
  },
  {
    title: 'نصائح واستراتيجيات احترافية',
    re: /(tip|trick|workflow|mistake|secret|ai|chatgpt|midjourney|speed|fast|pro|guide|نصائح|أسرار|اسرار|أخطاء|اخطاء|احتراف|سريع|ذكاء|ورشة|شرح)/i
  }
];

function classifyVideosIntoSections(videos) {
  const buckets = new Map();
  for (const r of TOPIC_RULES) buckets.set(r.title, []);
  const other = [];

  for (const v of videos) {
    const t = v.title || '';
    let placed = false;
    for (const r of TOPIC_RULES) {
      if (r.re.test(t)) {
        buckets.get(r.title).push(v);
        placed = true;
        break;
      }
    }
    if (!placed) other.push(v);
  }

  const sections = [];
  for (const [title, list] of buckets.entries()) {
    if (list.length > 0) sections.push({ title, lessons: list });
  }
  if (other.length > 0) {
    sections.push({
      title: sections.length ? 'دروس وتمارين متنوعة' : `دروس القناة (${other.length})`,
      lessons: other
    });
  }
  let idx = 0;
  for (const s of sections) {
    for (const l of s.lessons) l.index = idx++;
  }
  return sections;
}

async function fetchPlaylistVideos(listId) {
  const videos = [];
  const seen = new Set();

  try {
    const itRes = await fetch('https://www.youtube.com/youtubei/v1/browse?prettyPrint=false', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': YT_UA, 'Origin': 'https://www.youtube.com' },
      body: JSON.stringify({
        context: { client: { clientName: 'WEB', clientVersion: '2.20240726.00.00', hl: 'ar', gl: 'US' } },
        browseId: 'VL' + listId
      })
    });
    if (itRes.ok) {
      const json = await itRes.json();
      const walk = (node) => {
        if (!node || typeof node !== 'object') return;
        if (node.playlistVideoRenderer && node.playlistVideoRenderer.videoId) {
          const r = node.playlistVideoRenderer;
          if (!seen.has(r.videoId)) {
            seen.add(r.videoId);
            const title = (r.title && r.title.runs && r.title.runs.map(x => x.text).join(''))
              || (r.title && r.title.simpleText) || `الدرس ${videos.length + 1}`;
            const duration = (r.lengthText && r.lengthText.simpleText) || '';
            videos.push({ videoId: r.videoId, title, duration, index: videos.length });
          }
          return;
        }
        if (Array.isArray(node)) { for (const x of node) walk(x); }
        else { for (const k of Object.keys(node)) walk(node[k]); }
      };
      walk(json);
    }
  } catch (e) {}

  if (!videos.length) {
    try {
      const rssRes = await fetch(`https://www.youtube.com/feeds/videos.xml?playlist_id=${encodeURIComponent(listId)}`, { headers: { 'User-Agent': YT_UA } });
      if (rssRes.ok) {
        const xml = await rssRes.text();
        const re = /<entry>([\s\S]*?)<\/entry>/g;
        let m;
        while ((m = re.exec(xml)) !== null) {
          const vidM = m[1].match(/<yt:videoId>([^<]+)<\/yt:videoId>/);
          const titM = m[1].match(/<title>([^<]+)<\/title>/);
          if (vidM && !seen.has(vidM[1].trim())) {
            seen.add(vidM[1].trim());
            const title = (titM ? titM[1] : `الدرس ${videos.length + 1}`)
              .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
            videos.push({ videoId: vidM[1].trim(), title, duration: '', index: videos.length });
          }
        }
      }
    } catch (e) {}
  }
  return videos;
}

async function fetchChannelVideos(handle) {
  const videos = [];
  const seen = new Set();
  let channelId = null;

  try {
    const res = await fetch('https://www.youtube.com/youtubei/v1/navigation/resolve_url?prettyPrint=false', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'User-Agent': YT_UA, 'Origin': 'https://www.youtube.com' },
      body: JSON.stringify({
        context: { client: { clientName: 'WEB', clientVersion: '2.20240726.00.00', hl: 'ar', gl: 'US' } },
        url: `https://www.youtube.com/${handle}`
      })
    });
    if (res.ok) {
      const j = await res.json();
      channelId = j && j.endpoint && j.endpoint.browseEndpoint && j.endpoint.browseEndpoint.browseId;
    }
  } catch (e) {}

  if (channelId && channelId.startsWith('UC')) {
    const uploadsList = 'UU' + channelId.slice(2);
    const plVids = await fetchPlaylistVideos(uploadsList);
    for (const v of plVids) {
      if (!seen.has(v.videoId)) { seen.add(v.videoId); videos.push(v); }
    }
  }

  if (!videos.length && channelId) {
    try {
      const rssRes = await fetch(`https://www.youtube.com/feeds/videos.xml?channel_id=${encodeURIComponent(channelId)}`, { headers: { 'User-Agent': YT_UA } });
      if (rssRes.ok) {
        const xml = await rssRes.text();
        const re = /<entry>([\s\S]*?)<\/entry>/g;
        let m;
        while ((m = re.exec(xml)) !== null) {
          const vidM = m[1].match(/<yt:videoId>([^<]+)<\/yt:videoId>/);
          const titM = m[1].match(/<title>([^<]+)<\/title>/);
          if (vidM && !seen.has(vidM[1].trim())) {
            seen.add(vidM[1].trim());
            const title = (titM ? titM[1] : `الدرس ${videos.length + 1}`)
              .replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"').replace(/&#39;/g, "'");
            videos.push({ videoId: vidM[1].trim(), title, duration: '', index: videos.length });
          }
        }
      }
    } catch (e) {}
  }

  return videos.slice(0, 60);
}

export async function onRequestGet(context) {
  const { request, env } = context;
  // Block cross-origin hotlinking / open-proxy abuse
  const origin = request.headers.get('Origin');
  const referer = request.headers.get('Referer');
  const reqOrigin = new URL(request.url).origin;
  if ((origin && origin !== reqOrigin) || (referer && !referer.startsWith(reqOrigin))) {
    return new Response(JSON.stringify({ error: 'Forbidden origin', videos: [] }), { status: 403, headers: makeHeaders(false) });
  }
  try {
    const cfg = getEnvConfig(env);
    const ipH = await hashIp(request, cfg.sessionSecret);
    const rl = await atomicRateLimit(env, `playlist:${ipH}`, 40, 600);
    if (!rl.allowed) {
      return new Response(JSON.stringify({ error: 'Rate limit exceeded', videos: [] }), { status: 429, headers: makeHeaders(false) });
    }
  } catch { /* allow playlist fetch even if DB env not configured */ }

  const url = new URL(context.request.url);
  const listId = url.searchParams.get('list');
  const channel = url.searchParams.get('channel');

  if (listId && /^[A-Za-z0-9_-]+$/.test(listId)) {
    const videos = await fetchPlaylistVideos(listId);
    return new Response(JSON.stringify({ listId, count: videos.length, videos }), { headers: makeHeaders(videos.length > 0) });
  }

  if (channel && /^@[A-Za-z0-9_.-]+$/.test(channel)) {
    const videos = await fetchChannelVideos(channel);
    const sections = classifyVideosIntoSections(videos);
    return new Response(JSON.stringify({ channel, count: videos.length, sections, videos }), { headers: makeHeaders(videos.length > 0) });
  }

  return new Response(JSON.stringify({ error: 'Missing list or channel parameter', videos: [] }), { status: 400, headers: makeHeaders(false) });
}
