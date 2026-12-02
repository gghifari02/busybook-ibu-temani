const crypto = require('crypto');
const A = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; // tanpa I, L, O, 0, 1
const sign = (body, secret) => {
  const h = crypto.createHmac('sha256', secret).update(body).digest();
  let o = ''; for (let i = 0; i < 4; i++) o += A[h[i] % A.length]; return o;
};
module.exports = (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ ok: false });
  const secret = process.env.CODE_SECRET;
  if (!secret) return res.status(500).json({ ok: false, error: 'config' });
  let code = '';
  try { const b = typeof req.body === 'string' ? JSON.parse(req.body) : (req.body || {}); code = String(b.code || ''); } catch (e) {}
  code = code.trim().toUpperCase();
  const m = /^IBU-([A-Z2-9]{4})-([A-Z2-9]{4})$/.exec(code);
  let ok = false;
  if (m) {
    const want = Buffer.from(sign('IBU-' + m[1], secret)), got = Buffer.from(m[2]);
    ok = want.length === got.length && crypto.timingSafeEqual(want, got);
    const revoked = (process.env.REVOKED_CODES || '').toUpperCase().split(',').map(s => s.trim()).filter(Boolean);
    if (revoked.includes(code)) ok = false;
  }
  return res.status(ok ? 200 : 401).json({ ok });
};
