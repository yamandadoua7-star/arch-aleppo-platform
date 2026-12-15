export async function onRequestGet(context) {
  const url = new URL(context.request.url);
  const listId = url.searchParams.get('list');
  if (!listId || !/^[A-Za-z0-9_-]+$/.test(listId)) {
    return new Response(JSON.stringify({ error: 'Invalid playlist id', videos: [] }), {
      status: 400, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }
  try {
    const ytRes = await fetch(`https://www.youtube.com/playlist?list=${encodeURIComponent(listId)}`, {
      headers: { 'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36', 'Accept-Language': 'ar,en;q=0.9' }
    });
    const html = await ytRes.text();
    const videos = [];
    const seen = new Set();
    const re = /"playlistVideoRenderer":\{"videoId":"([A-Za-z0-9_-]{11})".*?"title":\{"runs":\[\{"text":"((?:\\.|[^"\\])*)"\}\]/g;
    let m;
    while ((m = re.exec(html)) !== null) {
      const videoId = m[1];
      if (seen.has(videoId)) continue;
      seen.add(videoId);
      let title = m[2];
      try { title = JSON.parse(`"${title}"`); } catch (e) {}
      videos.push({ videoId, title, index: videos.length });
    }
    return new Response(JSON.stringify({ listId, count: videos.length, videos }), {
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'public, max-age=3600',
        'Access-Control-Allow-Origin': '*'
      }
    });
  } catch (err) {
    return new Response(JSON.stringify({ error: 'Fetch failed', videos: [] }), {
      status: 500, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }
}
