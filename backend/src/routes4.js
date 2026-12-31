// Authentication: password + OTP login, staff MFA, multi-step patient registration, password reset, cookie sessions
const router = require('express').Router();
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const mongoose = require('mongoose');
const M = require('./models');
const { auth, wrap } = require('./middleware');
const { verifyIdToken } = require('./firebaseAdmin');

const Otp = mongoose.models.Otp || mongoose.model('Otp', new mongoose.Schema({ identifier: String, purpose: String, codeHash: String, attempts: { type: Number, default: 0 },
  used: { type: Boolean, default: false }, expiresAt: Date, createdAt: { type: Date, default: Date.now } }).index({ expiresAt: 1 }, { expireAfterSeconds: 0 }).index({ identifier: 1, purpose: 1, createdAt: -1 }));
const bad = (s, m) => { const e = new Error(m); e.status = s; throw e; };
const isEmail = (s) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(s);
const normPhone = (s) => String(s || '').replace(/\D/g, '').slice(-10);
const normId = (s) => { s = String(s || '').trim(); return s.includes('@') ? s.toLowerCase() : normPhone(s); };
const validId = (id) => isEmail(id) || /^\d{10}$/.test(id);
const pwOk = (p) => typeof p === 'string' && p.length >= 8 && /[A-Za-z]/.test(p) && /\d/.test(p);
const hmac = (s) => crypto.createHmac('sha256', process.env.JWT_SECRET).update(s).digest('hex');
const DUMMY = bcrypt.hashSync('not-a-real-password', 12); // equalises timing for unknown accounts
const echo = () => process.env.OTP_DEV_ECHO === 'true' && process.env.NODE_ENV !== 'production';
const MFA_ROLES = ['admin', 'superadmin'];

// Delivery hook. Connect your SMS / email provider here (e.g. MSG91, Twilio, SES). OTPs are never logged in production.
async function deliver(identifier, code, purpose) { if (process.env.NODE_ENV !== 'production') console.log(`[OTP ${purpose}] ${identifier}: ${code}`); }
async function createOtp(identifier, purpose) {
  const recent = await Otp.countDocuments({ identifier, purpose, createdAt: { $gt: new Date(Date.now() - 3600e3) } });
  if (recent >= 5) bad(429, 'Too many codes requested. Please try again in an hour.');
  const code = String(crypto.randomInt(100000, 1000000));
  await Otp.create({ identifier, purpose, codeHash: hmac(`${identifier}|${purpose}|${code}`), expiresAt: new Date(Date.now() + 10 * 60e3) });
  await deliver(identifier, code, purpose); return code;
}
async function checkOtp(identifier, purpose, code) {
  const o = await Otp.findOne({ identifier, purpose, used: false, expiresAt: { $gt: new Date() } }).sort('-createdAt');
  if (!o) bad(400, 'Invalid or expired code');
  if (o.attempts >= 5) bad(429, 'Too many wrong attempts. Request a new code.');
  const ok = crypto.timingSafeEqual(Buffer.from(o.codeHash), Buffer.from(hmac(`${identifier}|${purpose}|${String(code || '')}`)));
  if (!ok) { o.attempts++; await o.save(); bad(400, 'Invalid or expired code'); }
  o.used = true; await o.save();
}
const cookieOpts = (remember) => ({ httpOnly: true, secure: process.env.NODE_ENV === 'production', sameSite: process.env.COOKIE_SAMESITE || 'lax', path: '/', ...(remember && { maxAge: 30 * 864e5 }) });
const issue = (res, u, remember) => { res.cookie('cikitsa_token', jwt.sign({ id: u._id }, process.env.JWT_SECRET, { expiresIn: remember ? '30d' : '8h' }), cookieOpts(remember)); };
const view = (u) => ({ id: u._id, name: u.name, role: u.role, patientId: u.patientId });
const log = (req, u, action, target, meta) => M.Audit.create({ actor: u?._id, role: u?.role, action, target, meta, ip: req.ip }).catch(() => {});
const findByIdf = (id) => M.User.findOne(id.includes('@') ? { email: id } : { phone: id });

router.post('/auth/otp/send', wrap(async (req, res) => {
  const id = normId(req.body.identifier), purpose = req.body.purpose;
  if (!validId(id) || !['register', 'login', 'reset'].includes(purpose)) bad(400, 'Enter a valid mobile number or email');
  const u = await findByIdf(id);
  if (purpose === 'register' && u) bad(409, 'An account already exists with these details. Try logging in.');
  if (purpose !== 'register' && (!u || u.active === false || (purpose === 'login' && u.role !== 'patient'))) return res.json({ sent: true }); // never reveal whether an account exists
  const code = await createOtp(id, purpose); res.json({ sent: true, ...(echo() && { devOtp: code }) });
}));
router.post('/auth/otp/verify', wrap(async (req, res) => {
  const id = normId(req.body.identifier), purpose = req.body.purpose;
  if (!['register', 'login'].includes(purpose)) bad(400, 'Invalid request');
  await checkOtp(id, purpose, req.body.code);
  if (purpose === 'register') return res.json({ verifiedToken: jwt.sign({ idf: id, purpose: 'register' }, process.env.JWT_SECRET, { expiresIn: '30m' }) });
  const u = await findByIdf(id);
  if (!u || u.role !== 'patient' || u.active === false) bad(401, 'Invalid or expired code');
  issue(res, u, !!req.body.remember); await log(req, u, 'login.otp', id); res.json(view(u));
}));
router.post('/auth/register', wrap(async (req, res) => {
  const b = req.body; const phone = normPhone(b.phone), email = normId(b.email); let fbUid;
  if (b.firebaseIdToken) { // phone verified by Firebase SMS
    const d = await verifyIdToken(b.firebaseIdToken);
    if (d.firebase?.sign_in_provider !== 'phone' || normPhone(d.phone_number) !== phone) bad(400, 'The verified number does not match your details');
    fbUid = d.uid;
  } else { // phone or email verified by our own one-time code
    let v; try { v = jwt.verify(b.verifiedToken, process.env.JWT_SECRET); } catch { bad(400, 'Please verify your mobile number or email first'); }
    if (v.purpose !== 'register' || (v.idf !== phone && v.idf !== email)) bad(400, 'The verified number does not match your details');
  }
  if (!b.name || String(b.name).trim().length < 2 || !/^\d{10}$/.test(phone) || !isEmail(email)) bad(400, 'Check your name, mobile number and email');
  if (!pwOk(b.password)) bad(400, 'Password needs at least 8 characters, with a letter and a number');
  if (!b.dob || new Date(b.dob) >= new Date()) bad(400, 'Enter a valid date of birth');
  if (b.consent !== true) bad(400, 'Please accept the privacy notice and terms');
  let u; try {
    u = await M.User.create({ name: String(b.name).trim(), email, phone, dob: b.dob, gender: b.gender, address: b.address, emergencyContact: b.emergencyContact, bloodGroup: b.bloodGroup, role: 'patient',
      passwordHash: await bcrypt.hash(b.password, 12), patientId: `PAT-${crypto.randomBytes(5).toString('hex').toUpperCase()}`, termsAcceptedAt: new Date(), ...(fbUid && { firebaseUid: fbUid }), authProviders: fbUid ? ['phone', 'password'] : ['password'] });
  } catch (e) { if (e.code === 11000) bad(409, 'An account already exists with these details'); throw e; }
  issue(res, u, false); await log(req, u, 'register', u.patientId); res.status(201).json(view(u));
}));
router.post('/auth/login', wrap(async (req, res) => {
  const id = normId(req.body.identifier ?? req.body.email), pw = String(req.body.password || ''), remember = !!req.body.remember;
  const u = validId(id) ? await findByIdf(id) : null;
  if (u?.lockUntil && u.lockUntil > new Date()) bad(423, 'Too many failed attempts. Please try again in 15 minutes.');
  const ok = await bcrypt.compare(pw, u ? u.passwordHash : DUMMY);
  if (!u || !ok) {
    if (u) { u.failedLogins = (u.failedLogins || 0) + 1; if (u.failedLogins >= 5) { u.lockUntil = new Date(Date.now() + 15 * 60e3); u.failedLogins = 0; } await u.save(); }
    await log(req, u, 'login.fail', id); bad(401, 'Incorrect email, mobile number or password');
  }
  if (u.active === false) bad(403, 'This account has been suspended. Please contact your administrator.');
  if ((req.body.portal === 'staff') !== (u.role !== 'patient')) bad(403, u.role === 'patient' ? 'This is a patient account. Use Patient Login.' : 'This is a staff account. Use Hospital & Staff Login.');
  u.failedLogins = 0; u.lockUntil = undefined; await u.save();
  if (MFA_ROLES.includes(u.role) && process.env.MFA_REQUIRED !== 'false') {
    const code = await createOtp(u.email, 'mfa');
    return res.json({ mfaRequired: true, mfaToken: jwt.sign({ id: u._id, remember }, process.env.JWT_SECRET, { expiresIn: '10m' }), ...(echo() && { devOtp: code }) });
  }
  issue(res, u, remember); await log(req, u, 'login'); res.json(view(u));
}));
// Shared by Google sign-in: lockout is not needed (no password), but suspended accounts, portal rules and admin MFA still apply.
async function afterAuth(req, res, u, remember, method) {
  if (u.active === false) bad(403, 'This account has been suspended. Please contact your administrator.');
  if (MFA_ROLES.includes(u.role) && process.env.MFA_REQUIRED !== 'false') {
    const code = await createOtp(u.email, 'mfa');
    return res.json({ mfaRequired: true, mfaToken: jwt.sign({ id: u._id, remember }, process.env.JWT_SECRET, { expiresIn: '10m' }), ...(echo() && { devOtp: code }) });
  }
  issue(res, u, remember); await log(req, u, method); res.json(view(u));
}
router.post('/auth/firebase', wrap(async (req, res) => {
  const d = await verifyIdToken(req.body.idToken), remember = !!req.body.remember, portal = req.body.portal;
  if (d.firebase?.sign_in_provider !== 'google.com') bad(400, 'Unsupported sign-in method');
  if (!d.email || !d.email_verified) bad(403, 'Your Google email address is not verified.');
  const email = d.email.toLowerCase();
  let u = await M.User.findOne({ $or: [{ firebaseUid: d.uid }, { email }] });
  if (!u) { // only patients can self-create; staff accounts must already exist
    if (portal === 'staff') bad(403, 'No staff account exists for this email. Ask your hospital administrator.');
    if (req.body.consent !== true) bad(400, 'Please accept the privacy notice and terms');
    try {
      u = await M.User.create({ name: d.name || email.split('@')[0], email, role: 'patient', passwordHash: await bcrypt.hash(crypto.randomBytes(24).toString('hex'), 12), firebaseUid: d.uid, authProviders: ['google'],
        patientId: `PAT-${crypto.randomBytes(5).toString('hex').toUpperCase()}`, termsAcceptedAt: new Date() });
    } catch (e) { if (e.code === 11000) bad(409, 'An account already exists with these details'); throw e; }
    await log(req, u, 'register.google', u.patientId);
  } else if (!u.firebaseUid || !(u.authProviders || []).includes('google')) { u.firebaseUid = u.firebaseUid || d.uid; u.authProviders = [...new Set([...(u.authProviders || ['password']), 'google'])]; await u.save(); }
  if ((portal === 'staff') !== (u.role !== 'patient')) bad(403, u.role === 'patient' ? 'This is a patient account. Use Patient Login.' : 'This is a staff account. Use Hospital & Staff Login.');
  await afterAuth(req, res, u, remember, 'login.google');
}));
router.post('/auth/mfa/verify', wrap(async (req, res) => {
  let p; try { p = jwt.verify(req.body.mfaToken, process.env.JWT_SECRET); } catch { bad(401, 'Your verification expired. Please sign in again.'); }
  const u = await M.User.findById(p.id); if (!u || u.active === false) bad(401, 'Unauthorized');
  await checkOtp(u.email, 'mfa', req.body.code); issue(res, u, !!p.remember); await log(req, u, 'login.mfa'); res.json(view(u));
}));
router.post('/auth/forgot', wrap(async (req, res) => {
  const id = normId(req.body.identifier); if (!validId(id)) bad(400, 'Enter a valid mobile number or email');
  const u = await findByIdf(id); let devOtp;
  if (u && u.active !== false) devOtp = await createOtp(id, 'reset');
  res.json({ sent: true, ...(echo() && devOtp && { devOtp }) });
}));
router.post('/auth/reset', wrap(async (req, res) => {
  const id = normId(req.body.identifier); if (!pwOk(req.body.newPassword)) bad(400, 'Password needs at least 8 characters, with a letter and a number');
  await checkOtp(id, 'reset', req.body.code);
  const u = await findByIdf(id); if (!u) bad(400, 'Invalid or expired code');
  u.passwordHash = await bcrypt.hash(req.body.newPassword, 12); u.failedLogins = 0; u.lockUntil = undefined; await u.save(); await log(req, u, 'password.reset'); res.json({ reset: true });
}));
router.get('/auth/me', auth, wrap(async (req, res) => res.json(view(await M.User.findById(req.user.id)))));
router.post('/auth/logout', wrap(async (_req, res) => { res.clearCookie('cikitsa_token', cookieOpts(false)); res.json({ ok: true }); }));
module.exports = router;
