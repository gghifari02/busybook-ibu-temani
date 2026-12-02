// Logika verifikasi kode akses (dipanggil dari src/index.js)
const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // tanpa I, L, O, 0, 1
const enc = new TextEncoder();
const json = (obj, status) => new Response(JSON.stringify(obj), {
  status,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store' },
});
async function sign(body, secret) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  let o = ''; for (let i = 0; i < 4; i++) o += A[h[i] % A.length]; return o;
}
export async function handleVerify(request, env) {
  if (request.method !== 'POST') return json({ ok: false }, 405);
  const secret = env.CODE_SECRET;
  if (!secret) return json({ ok: false, error: 'config' }, 500);
  let code = '';
  try { const b = await request.json(); code = String((b && b.code) || ''); } catch (e) {}
  code = code.trim().toUpperCase();
  const m = /^IBU-([A-Z2-9]{4})-([A-Z2-9]{4})$/.exec(code);
  let ok = false;
  if (m) {
    const want = await sign('IBU-' + m[1], secret);
    let diff = want.length ^ m[2].length;
    for (let i = 0; i < want.length; i++) diff |= want.charCodeAt(i) ^ m[2].charCodeAt(i);
    ok = diff === 0;
    const revoked = (env.REVOKED_CODES || '').toUpperCase().split(',').map(s => s.trim()).filter(Boolean);
    if (revoked.includes(code)) ok = false;
  }
  return json({ ok }, ok ? 200 : 401);
}
