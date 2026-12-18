// Device gate for the kids board.
// A device is approved once, by the approval link or by typing the device code on the page that
// unapproved devices see. Approval stores a long-lived signed cookie; every other request without it
// gets that page and nothing from the site. The widgets send the device value in the x-kb-dev header. The code and the signing secret live only in Vercel's
// environment (KIDS_DEVICE_CODE, KIDS_COOKIE_SECRET). Changing the secret signs every device out.
import { next } from '@vercel/functions';

export const config = { runtime: 'nodejs' };

const COOKIE = 'kb_dev';
const MAX_AGE = 400 * 24 * 3600; // the longest that browsers keep a cookie
const PUBLIC = new Set(['/robots.txt', '/kids/privacy.html']);
const START = { noam: '/kids/', ben: '/kids/ben/', niv: '/niv/' };

const enc = new TextEncoder();
const b64url = (buf) => Buffer.from(buf).toString('base64url');

async function hmac(secret, msg) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, enc.encode(msg)));
}
async function sha(s) {
  return b64url(await crypto.subtle.digest('SHA-256', enc.encode(s)));
}
function same(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
}
const norm = (c) => String(c || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

async function codeOk(given) {
  const real = norm(process.env.KIDS_DEVICE_CODE);
  if (real.length < 16) return false;
  return same(await sha(norm(given)), await sha(real));
}
async function deviceValue() {
  return hmac(process.env.KIDS_COOKIE_SECRET || '', 'kids-device-v1');
}
function readCookie(req, name) {
  const all = req.headers.get('cookie') || '';
  for (const part of all.split(';')) {
    const i = part.indexOf('=');
    if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}
async function approved(req) {
  if ((process.env.KIDS_COOKIE_SECRET || '').length < 32) return false;
  const dev = await deviceValue();
  // Browsers send the approval cookie. The kids' Scriptable widgets can't share Safari's cookies,
  // so they send the same device value in this header instead.
  return same(readCookie(req, COOKIE), dev) || same(req.headers.get('x-kb-dev') || '', dev);
}
async function approve(to) {
  const target = START[to] || '/kids/';
  return new Response(null, {
    status: 303,
    headers: {
      Location: target,
      'Set-Cookie': `${COOKIE}=${await deviceValue()}; Max-Age=${MAX_AGE}; Path=/; HttpOnly; Secure; SameSite=Lax`,
      'Cache-Control': 'no-store',
    },
  });
}

function gatePage(to, wrong) {
  const html = `<!doctype html><html lang="he" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow">
<title>לוח הילדים</title><style>
body{font-family:system-ui,-apple-system,sans-serif;background:#f6f3ee;color:#222;display:flex;min-height:100vh;align-items:center;justify-content:center;margin:0}
form{background:#fff;padding:28px;border-radius:18px;box-shadow:0 4px 20px #0001;max-width:340px;width:90%;text-align:center}
input{font-size:22px;letter-spacing:2px;text-align:center;width:100%;box-sizing:border-box;padding:12px;border:2px solid #ddd;border-radius:12px;direction:ltr}
button{margin-top:14px;font-size:20px;padding:12px 24px;border:0;border-radius:12px;background:#3b7;color:#fff;width:100%}
p{color:#555}.err{color:#c33}</style></head><body>
<form method="post" action="/approve"><h2>המכשיר הזה עוד לא מאושר</h2>
<p>כתבו כאן את קוד האישור פעם אחת.</p>${wrong ? '<p class="err">הקוד לא נכון.</p>' : ''}
<input name="code" autocomplete="off" autocapitalize="characters" spellcheck="false" required>
<input type="hidden" name="to" value="${START[to] ? to : ''}"><button>אישור</button></form></body></html>`;
  return new Response(html, {
    status: 401,
    headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Robots-Tag': 'noindex, nofollow' },
  });
}

export default async function middleware(req) {
  const url = new URL(req.url);
  const path = url.pathname;
  if (PUBLIC.has(path)) return next();

  if (path === '/approve') {
    let code = url.searchParams.get('k') || '';
    let to = url.searchParams.get('to') || '';
    if (req.method === 'POST') {
      const form = await req.formData().catch(() => null);
      code = String(form?.get('code') || '');
      to = String(form?.get('to') || '');
    }
    if (await codeOk(code)) return approve(to);
    return gatePage(to, true);
  }

  if (await approved(req)) return next();
  const to = path.startsWith('/kids/ben') ? 'ben' : path.startsWith('/niv') ? 'niv' : 'noam';
  return gatePage(to, false);
}
