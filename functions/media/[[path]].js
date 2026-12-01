// Serves uploaded images from the R2 bucket bound as MEDIA:  /media/<folder>/<file>
export async function onRequestGet({ params, env }) {
  if (!env.MEDIA) return new Response('Storage not configured', { status: 500 });
  const key = (Array.isArray(params.path) ? params.path : [params.path]).join('/');
  if (!key || key.includes('..')) return new Response('Not found', { status: 404 });
  const obj = await env.MEDIA.get(key);
  if (!obj) return new Response('Not found', { status: 404 });
  const headers = new Headers();
  obj.writeHttpMetadata(headers);
  headers.set('etag', obj.httpEtag);
  if (!headers.has('cache-control')) headers.set('cache-control', 'public, max-age=31536000, immutable');
  headers.set('x-content-type-options', 'nosniff');
  if ((headers.get('content-type') || '').includes('svg')) headers.set('content-security-policy', "default-src 'none'; style-src 'unsafe-inline'; sandbox");
  return new Response(obj.body, { headers });
}
