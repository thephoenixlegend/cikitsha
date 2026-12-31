const router = require('express').Router();
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const QRCode = require('qrcode');
const M = require('./models');
const { auth, role, audit, wrap } = require('./middleware');
const rid = (p) => `${p}-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
const sha = (s) => crypto.createHash('sha256').update(s).digest('hex');
const need = (b, ...f) => { for (const k of f) if (!b[k]) { const e = new Error(`${k} is required`); e.status = 400; throw e; } };

// ---- Public platform counts (no personal data) ----
router.get('/stats', wrap(async (_q, res) => {
  const [hospitals, doctors, patients, consultations] = await Promise.all([M.Hospital.countDocuments(), M.User.countDocuments({ role: 'doctor' }),
    M.User.countDocuments({ role: 'patient' }), M.Appointment.countDocuments({ status: 'Completed' })]);
  res.json({ hospitals, doctors, patients, consultations });
}));

// ---- Auth (public signup creates patients only) ----
router.post('/auth/register', wrap(async (req, res) => {
  need(req.body, 'name', 'email', 'password');
  if (req.body.password.length < 8) return res.status(400).json({ error: 'Password too short' });
  const u = await M.User.create({ name: req.body.name, email: req.body.email, phone: req.body.phone, role: 'patient',
    passwordHash: await bcrypt.hash(req.body.password, 12), patientId: rid('PAT') });
  res.status(201).json({ id: u._id, patientId: u.patientId });
}));
router.post('/auth/login', wrap(async (req, res) => {
  const id = String(req.body.email || '');
  const u = await M.User.findOne({ $or: [{ email: id.toLowerCase() }, { phone: id }] });
  if (!u || u.active === false || !(await bcrypt.compare(req.body.password || '', u.passwordHash)))
    return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign({ id: u._id, role: u.role }, process.env.JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, role: u.role, name: u.name, id: u._id, patientId: u.patientId });
}));

// ---- Hospitals / staff (admin) ----
router.get('/hospitals', auth, wrap(async (_q, res) => res.json(await M.Hospital.find())));
router.post('/hospitals', auth, role('admin'), wrap(async (req, res) => res.status(201).json(await M.Hospital.create(req.body))));
router.get('/doctors', auth, wrap(async (_q, res) =>
  res.json(await M.User.find({ role: 'doctor' }).select('name department hospitalId registrationNo'))));
router.post('/doctors', auth, role('admin'), wrap(async (req, res) => {
  need(req.body, 'name', 'email', 'password');
  const R = ['doctor', 'lab', 'receptionist', 'nurse', 'admin'].includes(req.body.role) ? req.body.role : 'doctor';
  if (R === 'admin' && req.user.role !== 'superadmin') return res.status(403).json({ error: 'Only a super administrator can create administrators' });
  const d = await M.User.create({ ...req.body, role: R,
    passwordHash: await bcrypt.hash(req.body.password, 12) });
  res.status(201).json({ id: d._id });
}));

// ---- Appointments + EVEN-ONLY queue tokens ----
const nextEven = async (doctorId, day) => {
  const c = await M.Counter.findOneAndUpdate({ key: `${doctorId}:${day}` }, { $inc: { seq: 1 } }, { upsert: true, new: true });
  return c.seq * 2; // 2, 4, 6, ...
};
router.post('/appointments', auth, role('patient'), wrap(async (req, res) => {
  need(req.body, 'doctorId', 'day');
  const doc = await M.User.findOne({ _id: req.body.doctorId, role: 'doctor' });
  if (!doc) return res.status(404).json({ error: 'Doctor not found' });
  const a = await M.Appointment.create({ patientId: req.user.id, doctorId: doc._id, hospitalId: doc.hospitalId,
    day: req.body.day, reason: req.body.reason, queueToken: await nextEven(doc._id, req.body.day) });
  await audit(req, 'appointment.create', String(a._id));
  req.app.get('io').to(`doctor:${doc._id}`).emit('queue:update', { day: a.day });
  res.status(201).json(a);
}));
router.get('/appointments/my', auth, wrap(async (req, res) =>
  res.json(await M.Appointment.find(req.user.role === 'doctor' ? { doctorId: req.user.id } : { patientId: req.user.id }).sort('-createdAt'))));
router.get('/appointments/:id', auth, wrap(async (req, res) => {
  const a = await M.Appointment.findById(req.params.id);
  if (!a) return res.status(404).json({ error: 'Not found' });
  const own = [String(a.patientId), String(a.doctorId)].includes(req.user.id) || req.user.role === 'admin';
  return own ? res.json(a) : res.status(403).json({ error: 'Forbidden' });
}));
router.get('/queue/:appointmentId', auth, wrap(async (req, res) => {
  const a = await M.Appointment.findById(req.params.appointmentId);
  if (!a || (String(a.patientId) !== req.user.id && req.user.role === 'patient')) return res.status(404).json({ error: 'Not found' });
  const ahead = await M.Appointment.countDocuments({ doctorId: a.doctorId, day: a.day, status: 'Booked', queueToken: { $lt: a.queueToken } });
  const cur = await M.Appointment.findOne({ doctorId: a.doctorId, day: a.day, status: 'In Consultation' });
  res.json({ nowServing: cur?.queueToken, queueToken: a.queueToken, ahead });
}));
router.post('/queue/next', auth, role('doctor'), wrap(async (req, res) => {
  const day = req.body.day || new Date().toISOString().slice(0, 10);
  const a = await M.Appointment.findOneAndUpdate({ doctorId: req.user.id, day, status: 'Booked' },
    { status: 'In Consultation' }, { sort: { queueToken: 1 }, new: true });
  req.app.get('io').emit('queue:update', { doctorId: req.user.id, nowServing: a?.queueToken ?? null });
  res.json(a || { message: 'Queue empty' });
}));

// ---- Prescriptions (doctor) with lab orders ----
router.post('/prescriptions', auth, role('doctor'), wrap(async (req, res) => {
  need(req.body, 'appointmentId', 'diagnosis');
  const a = await M.Appointment.findOne({ _id: req.body.appointmentId, doctorId: req.user.id });
  if (!a) return res.status(404).json({ error: 'Appointment not found' });
  const body = { patientId: a.patientId, doctorId: req.user.id, hospitalId: a.hospitalId, appointmentId: a._id,
    diagnosis: req.body.diagnosis, symptoms: req.body.symptoms || [], medicines: req.body.medicines || [],
    instructions: req.body.instructions, followUpDate: req.body.followUpDate };
  const prescriptionId = rid('RX');
  const signature = crypto.createHmac('sha256', process.env.JWT_SECRET).update(JSON.stringify({ prescriptionId, ...body })).digest('hex');
  const rx = await M.Prescription.create({ ...body, prescriptionId, digitalSignature: { algo: 'HMAC-SHA256', value: signature, signedAt: new Date() } });
  const tests = await M.LabTest.insertMany((req.body.laboratoryTests || []).map((t) => ({
    testId: rid('LAB'), patientId: a.patientId, prescriptionId: rx._id, doctorId: req.user.id, hospitalId: a.hospitalId,
    testName: t.testName, category: t.category, priority: t.priority, instructions: t.instructions })));
  rx.laboratoryTests = tests.map((t) => ({ testId: t.testId, testName: t.testName }));
  await rx.save();
  await M.Appointment.updateOne({ _id: a._id }, { status: 'Completed' });
  await audit(req, 'prescription.create', rx.prescriptionId);
  res.status(201).json(rx);
}));
const canSee = (req, patientId) => req.user.role !== 'patient' || String(patientId) === req.user.id;
router.get('/prescriptions/:id', auth, wrap(async (req, res) => {
  const rx = await M.Prescription.findOne({ prescriptionId: req.params.id });
  if (!rx || !canSee(req, rx.patientId) || ['receptionist'].includes(req.user.role)) return res.status(404).json({ error: 'Not found' });
  await audit(req, 'prescription.view', rx.prescriptionId);
  res.json(rx);
}));
router.get('/patients/:id/prescriptions', auth, wrap(async (req, res) => {
  if (!canSee(req, req.params.id) || ['lab', 'receptionist'].includes(req.user.role)) return res.status(403).json({ error: 'Forbidden' });
  res.json(await M.Prescription.find({ patientId: req.params.id }).sort('-createdAt'));
}));
router.get('/patients/:id/medical-records', auth, role('patient', 'doctor', 'admin'), wrap(async (req, res) => {
  if (!canSee(req, req.params.id)) return res.status(403).json({ error: 'Forbidden' });
  await audit(req, 'records.view', req.params.id);
  const [prescriptions, tests, reports] = await Promise.all([
    M.Prescription.find({ patientId: req.params.id }), M.LabTest.find({ patientId: req.params.id }), M.LabReport.find({ patientId: req.params.id })]);
  res.json({ prescriptions, tests, reports });
}));

// ---- Laboratory ----
router.get('/laboratory/tests/pending', auth, role('lab', 'admin'), wrap(async (_q, res) =>
  res.json(await M.LabTest.find({ status: { $nin: ['Verified', 'Cancelled'] } }).sort('requestedAt'))));
router.post('/laboratory/tests', auth, role('doctor'), wrap(async (req, res) => {
  need(req.body, 'patientId', 'testName');
  res.status(201).json(await M.LabTest.create({ ...req.body, testId: rid('LAB'), doctorId: req.user.id }));
}));
router.patch('/laboratory/tests/:id/status', auth, role('lab'), wrap(async (req, res) => {
  if (!M.LAB_STATUSES.includes(req.body.status)) return res.status(400).json({ error: 'Invalid status' });
  const t = await M.LabTest.findByIdAndUpdate(req.params.id, { status: req.body.status, laboratoryId: req.user.id,
    ...(req.body.status === 'Completed' && { completedAt: new Date() }) }, { new: true });
  if (!t) return res.status(404).json({ error: 'Not found' });
  await audit(req, 'lab.status', t.testId, { status: req.body.status });
  req.app.get('io').to(`patient:${t.patientId}`).emit('lab:update', { testId: t.testId, status: t.status });
  res.json(t);
}));
router.post('/laboratory/reports', auth, role('lab'), wrap(async (req, res) => {
  need(req.body, 'testId', 'results');
  const t = await M.LabTest.findById(req.body.testId);
  if (!t) return res.status(404).json({ error: 'Test not found' });
  const r = await M.LabReport.create({ reportId: rid('REP'), patientId: t.patientId, testId: t._id, prescriptionId: t.prescriptionId,
    laboratoryId: req.user.id, results: req.body.results, reportDocument: req.body.reportDocument });
  await M.LabTest.updateOne({ _id: t._id }, { status: 'Report Uploaded' });
  await audit(req, 'lab.report.upload', r.reportId);
  req.app.get('io').to(`patient:${t.patientId}`).emit('report:ready', { reportId: r.reportId });
  res.status(201).json(r);
}));
router.get('/laboratory/reports/:id', auth, wrap(async (req, res) => {
  const r = await M.LabReport.findOne({ reportId: req.params.id });
  if (!r || !canSee(req, r.patientId)) return res.status(404).json({ error: 'Not found' });
  await audit(req, 'lab.report.view', r.reportId);
  res.json(r);
}));

// ---- QR: random token, only the hash is stored, scoped + expiring + revocable ----
router.post('/qr/generate', auth, role('patient', 'doctor'), wrap(async (req, res) => {
  const patientId = req.user.role === 'patient' ? req.user.id : req.body.patientId;
  const perms = (req.body.permissions || ['appointment']).filter((p) => ['appointment', 'prescription', 'labtests'].includes(p));
  const raw = crypto.randomBytes(32).toString('base64url');
  const q = await M.QRToken.create({ tokenId: rid('QR'), tokenHash: sha(raw), patientId, appointmentId: req.body.appointmentId,
    prescriptionId: req.body.prescriptionId, permissions: perms,
    expiresAt: new Date(Date.now() + (Math.min(req.body.ttlMinutes || 60, 1440)) * 60000) });
  await audit(req, 'qr.generate', q.tokenId);
  res.status(201).json({ tokenId: q.tokenId, expiresAt: q.expiresAt, qr: await QRCode.toDataURL(`${process.env.APP_URL}/scan?t=${raw}`) });
}));
router.post('/qr/scan', auth, role('doctor', 'lab', 'admin'), wrap(async (req, res) => {
  const q = await M.QRToken.findOne({ tokenHash: sha(String(req.body.token || '')), revoked: false, expiresAt: { $gt: new Date() } });
  if (!q) return res.status(404).json({ error: 'Invalid, expired or revoked QR' });
  await audit(req, 'qr.scan', q.tokenId);
  const out = { patient: await M.User.findById(q.patientId).select('name patientId') };
  if (q.permissions.includes('appointment') && q.appointmentId) out.appointment = await M.Appointment.findById(q.appointmentId);
  if (q.permissions.includes('prescription') && q.prescriptionId) out.prescription = await M.Prescription.findById(q.prescriptionId);
  if (q.permissions.includes('labtests')) out.labTests = await M.LabTest.find({ patientId: q.patientId, ...(q.prescriptionId && { prescriptionId: q.prescriptionId }) });
  res.json(out); // never the full history
}));
router.post('/qr/revoke', auth, role('patient', 'doctor', 'admin'), wrap(async (req, res) => {
  const q = await M.QRToken.findOne({ tokenId: req.body.tokenId });
  if (!q || (req.user.role === 'patient' && String(q.patientId) !== req.user.id)) return res.status(404).json({ error: 'Not found' });
  q.revoked = true; await q.save();
  await audit(req, 'qr.revoke', q.tokenId);
  res.json({ revoked: true });
}));
router.get('/audit-logs', auth, role('admin'), wrap(async (_q, res) => res.json(await M.Audit.find().sort('-createdAt').limit(200))));

module.exports = router;
