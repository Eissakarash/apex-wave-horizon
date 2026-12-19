// =====================================================================
//  Site on/off switch. When settings.site_enabled = '0', visitors get a
//  maintenance page. A logged-in admin still sees the full site.
//  /api, /admin, /media and static files are never blocked.
// =====================================================================
const COOKIE = 'awh_session';
const enc = new TextEncoder();
const b64url = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function isAdmin(req, env) {
  if (!env.SESSION_SECRET) return false;
  const m = (req.headers.get('cookie') || '').match(/(?:^|;\s*)awh_session=([^;]+)/);
  if (!m) return false;
  const [exp, sig] = decodeURIComponent(m[1]).split('.');
  if (!exp || !sig || Date.now() > Number(exp)) return false;
  const key = await crypto.subtle.importKey('raw', enc.encode(env.SESSION_SECRET), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return sig === b64url(await crypto.subtle.sign('HMAC', key, enc.encode('admin.' + exp)));
}

const esc = t => String(t == null ? '' : t).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const intl = v => { let d = String(v || '').replace(/\D/g, ''); if (d.startsWith('00')) d = d.slice(2); if (d.startsWith('0')) d = '966' + d.slice(1); return d; };

function page(S) {
  const msg = S.maintenance_msg || 'نعمل حالياً على تحديث الموقع لنقدّم لكم تجربة أفضل. سنعود قريباً.';
  const msgEn = S.maintenance_msg_en || 'We are updating our website to serve you better. We will be back shortly.';
  const wa = intl(S.whatsapp || S.phone1 || '0559407770');
  const phone = S.phone1 || '0559407770';
  const fmt = v => { const d = intl(v); return d.length === 12 && d.startsWith('966') ? '+966 ' + d.slice(3, 5) + ' ' + d.slice(5, 8) + ' ' + d.slice(8) : String(v); };
  return `<!doctype html><html lang="ar" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<title>APEX WAVE HORIZON — قريباً</title><link rel="icon" href="/assets/logo-mark.png">
<link href="https://fonts.googleapis.com/css2?family=Alexandria:wght@500;700&family=IBM+Plex+Sans+Arabic:wght@400;500&family=Cinzel:wght@600&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}html,body{margin:0;min-height:100%;overflow-x:hidden;background:#071528;color:#F4F1EA;font-family:'IBM Plex Sans Arabic',system-ui,sans-serif}
body{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:32px 20px;background:radial-gradient(90% 80% at 50% 30%,#14325C 0%,#0B1F3B 55%,#050F1E 100%);overflow:hidden;position:relative}
body::after{content:'';position:fixed;left:-30vw;right:-30vw;bottom:-140px;pointer-events:none;height:260px;border-top:2px solid rgba(201,154,61,.7);border-radius:50%}
main{position:relative;z-index:1;width:100%;max-width:620px;text-align:center;display:flex;flex-direction:column;align-items:center;gap:20px}
img{width:150px;height:auto;filter:drop-shadow(0 18px 40px rgba(0,0,0,.45));animation:f 4s ease-in-out infinite alternate}
@keyframes f{to{transform:translateY(-8px)}}
.n{font-family:Cinzel,serif;font-weight:600;letter-spacing:2px;font-size:clamp(15px,4.6vw,20px);white-space:nowrap}.n b{color:#C99A3D;font-weight:600}
h1{margin:6px 0 0;font-family:Alexandria,sans-serif;font-weight:700;font-size:clamp(30px,6vw,44px);line-height:1.3}h1 span{color:#C99A3D}
p{margin:0;font-size:17px;line-height:1.9;color:rgba(244,241,234,.78)}p.en{direction:ltr;font-size:15px;color:rgba(244,241,234,.6)}
.bar{width:180px;height:3px;border-radius:3px;background:rgba(244,241,234,.12);overflow:hidden}.bar i{display:block;width:40%;height:100%;background:#C99A3D;border-radius:3px;animation:b 1.8s ease-in-out infinite alternate}
@keyframes b{from{transform:translateX(-150%)}to{transform:translateX(250%)}}
.c{display:flex;flex-wrap:wrap;gap:12px;justify-content:center;margin-top:8px}
.c a{display:inline-flex;align-items:center;gap:8px;min-height:48px;padding:0 24px;border-radius:999px;font-weight:600;text-decoration:none;font-size:15px}
.w{background:#C99A3D;color:#0B1F3B}.t{border:1px solid rgba(244,241,234,.3);color:#F4F1EA}
</style></head><body><main>
<img src="/assets/logo-mark.png" alt="APEX WAVE HORIZON">
<div class="n">APEX <b>WAVE</b> HORIZON</div>
<h1>نعود <span>قريباً</span></h1>
<p>${esc(msg)}</p><p class="en">${esc(msgEn)}</p>
<div class="bar" aria-hidden="true"><i></i></div>
<div class="c"><a class="w" href="https://wa.me/${esc(wa)}">تواصل عبر واتساب</a><a class="t" href="tel:+${esc(intl(phone))}" dir="ltr">${esc(fmt(phone))}</a></div>
</main></body></html>`;
}

export async function onRequest(ctx) {
  const { request: req, env, next } = ctx;
  const p = new URL(req.url).pathname;
  if (req.method !== 'GET' || /^\/(api|admin|media|assets)(\/|$)/.test(p) || /\.(png|jpe?g|webp|gif|svg|ico|css|js|json|txt|xml|woff2?)$/i.test(p)) return next();
  if (!env.DB) return next();
  try {
    const { results } = await env.DB.prepare("SELECT key, value FROM settings WHERE key IN ('site_enabled','maintenance_msg','maintenance_msg_en','whatsapp','phone1')").all();
    const S = {}; results.forEach(r => { S[r.key] = r.value; });
    if (S.site_enabled !== '0') return next();
    if (await isAdmin(req, env)) { const r = await next(); const h = new Headers(r.headers); h.set('cache-control', 'no-store'); h.set('x-site-status', 'off-admin-preview'); return new Response(r.body, { status: r.status, headers: h }); }
    return new Response(page(S), { status: 503, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'retry-after': '3600', 'x-robots-tag': 'noindex' } });
  } catch (e) { return next(); }
}
