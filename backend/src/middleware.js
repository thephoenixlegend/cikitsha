const jwt = require('jsonwebtoken');
const { Audit } = require('./models');
const cookieToken = (h) => ((h || '').split(';').map((s) => s.trim()).find((s) => s.startsWith('cikitsa_token=')) || '').slice(14);
exports.cookieToken = cookieToken;
// Session = httpOnly cookie (or Bearer for non-browser clients). Role and active state are re-read from the database on every request.
exports.auth = async (req, res, next) => {
  try {
    const { User } = require('./models');
    const cookie = cookieToken(req.headers.cookie), bearer = (req.headers.authorization || '').replace(/^Bearer /, '');
    const fromJwt = async (t) => User.findById(jwt.verify(t, process.env.JWT_SECRET).id).select('active role');
    const fromFirebase = async (t) => { const d = await require('./firebaseAdmin').verifyIdToken(t); const or = [{ firebaseUid: d.uid }]; if (d.email && d.email_verified) or.push({ email: d.email.toLowerCase() }); return User.findOne({ $or: or }).select('active role'); };
    let u = null;
    if (cookie) { try { u = await fromJwt(cookie); } catch {} }
    if (!u && bearer) { try { u = await fromJwt(bearer); } catch { u = await fromFirebase(bearer); } }
    if (!u || u.active === false) throw new Error('unauthorised');
    req.user = { id: String(u._id), role: u.role };
    next();
  } catch { res.status(401).json({ error: 'Unauthorized' }); }
};
exports.role = (...r) => (req, res, next) =>
  r.includes(req.user.role) || req.user.role === 'superadmin' ? next() : res.status(403).json({ error: 'Forbidden' });
exports.audit = (req, action, target, meta) =>
  Audit.create({ actor: req.user?.id, role: req.user?.role, action, target, meta, ip: req.ip }).catch(() => {});
exports.wrap = (fn) => (req, res, next) => fn(req, res, next).catch(next);
