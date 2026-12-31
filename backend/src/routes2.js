// Persistent patient QR identity, role-filtered scans, reception, nursing, staff, analytics, search
const router = require('express').Router();
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const QRCode = require('qrcode');
const M = require('./models');
const { auth, role, audit, wrap } = require('./middleware');
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const esc = (s) => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
const tokenFor = (u) => crypto.createHmac('sha256', process.env.JWT_SECRET).update(`${u._id}:${u.qrVersion}`).digest('base64url');

// ---- Patient: permanent identity QR (token never contains medical data; rotate to invalidate) ----
router.get('/qr/identity', auth, role('patient'), wrap(async (req, res) => {
  const u = await M.User.findById(req.user.id); const t = tokenFor(u); const h = sha(t);
  if (u.qrTokenHash !== h) { u.qrTokenHash = h; await u.save(); }
  res.json({ qr: await QRCode.toDataURL(`${process.env.APP_URL}/scan?t=${t}`), sharingEnabled: u.sharingEnabled, patientId: u.patientId });
}));
router.post('/qr/identity/rotate', auth, role('patient'), wrap(async (req, res) => {
  await M.User.updateOne({ _id: req.user.id }, { $inc: { qrVersion: 1 }, $unset: { qrTokenHash: 1 } });
  await audit(req, 'qr.identity.rotate'); res.json({ rotated: true });
}));
router.patch('/patients/me/sharing', auth, role('patient'), wrap(async (req, res) => {
  await M.User.updateOne({ _id: req.user.id }, { sharingEnabled: !!req.body.enabled });
  await audit(req, 'sharing.set', String(!!req.body.enabled)); res.json({ sharingEnabled: !!req.body.enabled });
}));

// ---- Staff scan: always the LATEST data, filtered by the staff member's role ----
const view = async (R, u) => {
  const p = { id: u._id, patientId: u.patientId, name: u.name, dob: u.dob, gender: u.gender };
  const out = { role: R, patient: p };
  if (['doctor', 'nurse'].includes(R)) Object.assign(p, { allergies: u.allergies, alerts: u.alerts, bloodGroup: u.bloodGroup });
  if (['doctor', 'receptionist'].includes(R)) p.phone = u.phone;
  if (R === 'doctor') p.emergencyContact = u.emergencyContact;
  if (['doctor', 'receptionist', 'admin'].includes(R)) out.appointments = await M.Appointment.find({ patientId: u._id }).sort('-createdAt').limit(20);
  if (R === 'doctor') {
    [out.prescriptions, out.tests, out.reports] = await Promise.all([M.Prescription.find({ patientId: u._id }).sort('-createdAt'), M.LabTest.find({ patientId: u._id }), M.LabReport.find({ patientId: u._id })]);
  }
  if (R === 'nurse') {
    out.prescriptions = (await M.Prescription.find({ patientId: u._id }).sort('-createdAt').limit(3)).map((x) => ({ prescriptionId: x.prescriptionId, medicines: x.medicines, instructions: x.instructions }));
    out.notes = await M.NursingNote.find({ patientId: u._id }).sort('-createdAt').limit(10);
  }
  if (R === 'lab') out.tests = await M.LabTest.find({ patientId: u._id, status: { $ne: 'Cancelled' } });
  return out;
};
router.post('/qr/scan', auth, role('doctor', 'lab', 'receptionist', 'nurse', 'admin'), wrap(async (req, res, next) => {
  const u = await M.User.findOne({ qrTokenHash: sha(String(req.body.token || '')) });
  if (!u) return next(); // maybe a scoped token: handled by routes.js
  if (!u.sharingEnabled) { await audit(req, 'qr.scan.blocked', u.patientId); return res.status(403).json({ error: 'The patient has paused sharing' }); }
  await audit(req, 'qr.identity.scan', u.patientId);
  res.json(await view(req.user.role, u));
}));

// ---- Reception ----
const STAFF = ['receptionist', 'doctor', 'nurse', 'admin'];
router.get('/patients/search', auth, role(...STAFF), wrap(async (req, res) => {
  const q = new RegExp(esc(req.query.q || ''), 'i');
  res.json(await M.User.find({ role: 'patient', $or: [{ name: q }, { patientId: q }, { phone: q }] }).select('name patientId phone').limit(20));
}));
router.post('/reception/register', auth, role('receptionist', 'admin'), wrap(async (req, res) => {
  const { name, email, phone, password } = req.body;
  if (!name || !email || !password || password.length < 8) return res.status(400).json({ error: 'name, email and an 8+ character temporary password are required' });
  const u = await M.User.create({ name, email, phone, role: 'patient', passwordHash: await bcrypt.hash(password, 12), patientId: `PAT-${crypto.randomBytes(5).toString('hex').toUpperCase()}` });
  await audit(req, 'reception.register', u.patientId); res.status(201).json({ id: u._id, patientId: u.patientId });
}));
router.get('/reception/today', auth, role('receptionist', 'admin', 'doctor'), wrap(async (req, res) => {
  const day = new Date().toISOString().slice(0, 10);
  res.json(await M.Appointment.find({ day }).sort('queueToken').populate('patientId', 'name patientId').populate('doctorId', 'name department'));
}));
router.post('/reception/checkin', auth, role('receptionist'), wrap(async (req, res) => {
  const a = await M.Appointment.findByIdAndUpdate(req.body.appointmentId, { checkedIn: true }, { new: true });
  if (!a) return res.status(404).json({ error: 'Appointment not found' });
  await audit(req, 'reception.checkin', String(a._id)); req.app.get('io').emit('queue:update', { day: a.day }); res.json(a);
}));
router.post('/reception/walkin', auth, role('receptionist'), wrap(async (req, res) => {
  const [p, d] = await Promise.all([M.User.findOne({ _id: req.body.patientId, role: 'patient' }), M.User.findOne({ _id: req.body.doctorId, role: 'doctor' })]);
  if (!p || !d) return res.status(404).json({ error: 'Patient or doctor not found' });
  const day = new Date().toISOString().slice(0, 10);
  const c = await M.Counter.findOneAndUpdate({ key: `${d._id}:${day}` }, { $inc: { seq: 1 } }, { upsert: true, new: true });
  const a = await M.Appointment.create({ patientId: p._id, doctorId: d._id, hospitalId: d.hospitalId, day, reason: 'Walk-in', queueToken: c.seq * 2, checkedIn: true });
  await audit(req, 'reception.walkin', String(a._id)); req.app.get('io').emit('queue:update', { day }); res.status(201).json(a);
}));

// ---- Nursing ----
router.post('/nursing/notes', auth, role('nurse'), wrap(async (req, res) => {
  if (!req.body.patientId || !req.body.note) return res.status(400).json({ error: 'patientId and note are required' });
  const n = await M.NursingNote.create({ patientId: req.body.patientId, nurseId: req.user.id, note: req.body.note, vitals: req.body.vitals });
  await audit(req, 'nursing.note', String(n._id)); res.status(201).json(n);
}));
router.get('/nursing/notes/:patientId', auth, role('nurse', 'doctor'), wrap(async (req, res) => res.json(await M.NursingNote.find({ patientId: req.params.patientId }).sort('-createdAt'))));

// ---- Staff management & analytics ----
router.get('/staff', auth, role('admin'), wrap(async (_q, res) => res.json(await M.User.find({ role: { $ne: 'patient' } }).select('name email role department active'))));
router.patch('/staff/:id/active', auth, role('admin'), wrap(async (req, res) => {
  const t = await M.User.findById(req.params.id);
  if (!t || t.role === 'patient' || (t.role === 'superadmin') || (t.role === 'admin' && req.user.role !== 'superadmin')) return res.status(403).json({ error: 'Forbidden' });
  t.active = !!req.body.active; await t.save(); await audit(req, 'staff.active', String(t._id), { active: t.active }); res.json({ active: t.active });
}));
router.get('/analytics', auth, role('admin'), wrap(async (_q, res) => {
  const since = new Date(Date.now() - 14 * 864e5).toISOString().slice(0, 10);
  const [daily, status, types] = await Promise.all([
    M.Appointment.aggregate([{ $match: { day: { $gte: since } } }, { $group: { _id: '$day', count: { $sum: 1 } } }, { $sort: { _id: 1 } }]),
    M.Appointment.aggregate([{ $group: { _id: '$status', count: { $sum: 1 } } }]),
    M.Hospital.aggregate([{ $group: { _id: '$type', count: { $sum: 1 } } }])]);
  res.json({ daily: daily.map((d) => ({ day: d._id, count: d.count })), status: status.map((d) => ({ status: d._id, count: d.count })), hospitalsByType: types.map((d) => ({ type: d._id, count: d.count })) });
}));

// ---- Global search (permission-aware) ----
router.get('/search', auth, role(...STAFF, 'lab'), wrap(async (req, res) => {
  const s = String(req.query.q || '').trim(); if (s.length < 2) return res.json({});
  const q = new RegExp(esc(s), 'i'); const R = req.user.role; const out = {};
  out.patients = await M.User.find({ role: 'patient', $or: [{ name: q }, { patientId: q }] }).select('name patientId').limit(5);
  if (['doctor', 'nurse', 'admin'].includes(R)) out.prescriptions = await M.Prescription.find({ prescriptionId: q }).select('prescriptionId diagnosis').limit(5);
  if (['doctor', 'lab', 'nurse'].includes(R)) out.tests = await M.LabTest.find({ testId: q }).select('testId testName status').limit(5);
  if (/^[0-9a-f]{24}$/i.test(s) && ['doctor', 'receptionist', 'admin'].includes(R)) out.appointments = await M.Appointment.find({ _id: s }).select('day queueToken status').limit(1);
  res.json(out);
}));
module.exports = router;
