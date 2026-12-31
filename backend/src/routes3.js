// Scheduling (slot booking), notifications, pharmacy marketplace, prescription-to-order
const router = require('express').Router();
const crypto = require('crypto');
const bcrypt = require('bcryptjs');
const M = require('./models');
const X = require('./models3');
const { auth, role, audit, wrap } = require('./middleware');
const rid = (p) => `${p}-${crypto.randomBytes(5).toString('hex').toUpperCase()}`;
const bad = (s, m) => { const e = new Error(m); e.status = s; throw e; };
const need = (b, ...f) => { for (const k of f) if (b[k] === undefined || b[k] === '') bad(400, `${k} is required`); };
const localDay = (d = new Date()) => d.toLocaleDateString('en-CA');
const toMin = (t) => { const [h, m] = String(t).split(':').map(Number); return h * 60 + m; };
const hm = (n) => `${String(Math.floor(n / 60)).padStart(2, '0')}:${String(n % 60).padStart(2, '0')}`;
const norm = (s) => String(s || '').toLowerCase().replace(/[^a-z0-9.]/g, '');
const notify = async (req, r, userId, title, body) => { if (!userId) return; await X.Notification.create({ userId, title, body }); req.app.get('io').to(`${r}:${userId}`).emit('notification', { title, body }); };

// ---------- Doctor availability & slot generation ----------
const slotsFor = async (doctorId, day) => {
  const a = await X.Availability.findOne({ doctorId });
  if (!a || a.blockedDates.includes(day)) return [];
  const dow = new Date(`${day}T00:00:00`).getDay(); const all = [];
  for (const w of a.weekly.filter((w) => w.day === dow)) for (let t = toMin(w.start); t + a.slotMinutes <= toMin(w.end); t += a.slotMinutes) all.push(hm(t));
  const taken = new Set((await X.Slot.find({ doctorId, day })).map((s) => s.time));
  const now = new Date(), today = localDay(now);
  return all.filter((t) => !taken.has(t) && day >= today && !(day === today && toMin(t) <= now.getHours() * 60 + now.getMinutes()));
};
router.get('/schedule/me', auth, role('doctor'), wrap(async (req, res) => res.json((await X.Availability.findOne({ doctorId: req.user.id })) || { slotMinutes: 15, weekly: [], blockedDates: [] })));
router.put('/schedule/me', auth, role('doctor'), wrap(async (req, res) => {
  const { slotMinutes, weekly = [], blockedDates = [] } = req.body;
  if (![10, 15, 20, 30, 45, 60].includes(slotMinutes)) bad(400, 'Invalid consultation duration');
  for (const w of weekly) if (!(w.day >= 0 && w.day <= 6) || !/^\d\d:\d\d$/.test(w.start) || !/^\d\d:\d\d$/.test(w.end) || toMin(w.start) >= toMin(w.end)) bad(400, 'Invalid session times');
  const a = await X.Availability.findOneAndUpdate({ doctorId: req.user.id }, { slotMinutes, weekly, blockedDates }, { upsert: true, new: true });
  await audit(req, 'schedule.update', String(a._id)); res.json(a);
}));
router.get('/doctors/:id/availability', auth, wrap(async (req, res) => {
  const from = req.query.from || localDay(), n = Math.min(Number(req.query.days) || 7, 14), out = [];
  for (let i = 0; i < n; i++) { const d = new Date(`${from}T00:00:00`); d.setDate(d.getDate() + i); const day = localDay(d); out.push({ day, times: await slotsFor(req.params.id, day) }); }
  res.json(out);
}));
router.post('/appointments/book', auth, role('patient'), wrap(async (req, res) => {
  const { doctorId, day, time, reason } = req.body; need(req.body, 'doctorId', 'day', 'time');
  const doc = await M.User.findOne({ _id: doctorId, role: 'doctor', active: { $ne: false } }); if (!doc) bad(404, 'Doctor not found');
  if (!(await slotsFor(doctorId, day)).includes(time)) bad(409, 'That time is not available');
  let slot; try { slot = await X.Slot.create({ doctorId, day, time }); } catch (e) { if (e.code === 11000) bad(409, 'That slot was just booked. Please choose another.'); throw e; }
  try {
    const c = await M.Counter.findOneAndUpdate({ key: `${doctorId}:${day}` }, { $inc: { seq: 1 } }, { upsert: true, new: true });
    const a = await M.Appointment.create({ patientId: req.user.id, doctorId, hospitalId: doc.hospitalId, day, time, reason, queueToken: c.seq * 2 });
    slot.appointmentId = a._id; await slot.save();
    await audit(req, 'appointment.book', String(a._id));
    await notify(req, 'patient', req.user.id, 'Appointment confirmed', `${day} at ${time}, token ${a.queueToken}`);
    await notify(req, 'doctor', doctorId, 'New appointment', `${day} at ${time}`);
    req.app.get('io').to(`doctor:${doctorId}`).emit('calendar:update', { day });
    res.status(201).json(a);
  } catch (e) { await slot.deleteOne(); throw e; }
}));
router.patch('/appointments/:id/cancel', auth, role('patient', 'doctor', 'receptionist'), wrap(async (req, res) => {
  const a = await M.Appointment.findById(req.params.id); if (!a) bad(404, 'Not found');
  const mine = [String(a.patientId), String(a.doctorId)].includes(req.user.id) || req.user.role === 'receptionist';
  if (!mine) bad(403, 'Forbidden'); if (a.status !== 'Booked') bad(400, 'Only booked appointments can be cancelled');
  if (req.user.role !== 'patient' && !req.body.reason) bad(400, 'A reason is required');
  a.status = 'Cancelled'; a.cancelReason = req.body.reason; await a.save(); await X.Slot.deleteOne({ appointmentId: a._id });
  await audit(req, 'appointment.cancel', String(a._id));
  await notify(req, 'patient', a.patientId, 'Appointment cancelled', `${a.day} ${a.time || ''}${req.body.reason ? `: ${req.body.reason}` : ''}`);
  await notify(req, 'doctor', a.doctorId, 'Appointment cancelled', `${a.day} ${a.time || ''}`);
  req.app.get('io').to(`doctor:${a.doctorId}`).emit('calendar:update', { day: a.day }); res.json(a);
}));
router.get('/calendar/me', auth, role('doctor'), wrap(async (req, res) => {
  const from = req.query.from || localDay(), d = new Date(`${from}T00:00:00`); d.setDate(d.getDate() + (Math.min(Number(req.query.days) || 7, 31) - 1));
  res.json(await M.Appointment.find({ doctorId: req.user.id, day: { $gte: from, $lte: localDay(d) } }).sort('day time').populate('patientId', 'name patientId'));
}));

// ---------- Notifications ----------
router.get('/notifications', auth, wrap(async (req, res) => res.json(await X.Notification.find({ userId: req.user.id }).sort('-createdAt').limit(30))));
router.post('/notifications/read', auth, wrap(async (req, res) => { await X.Notification.updateMany({ userId: req.user.id }, { read: true }); res.json({ ok: true }); }));

// ---------- Pharmacy registration & verification ----------
router.post('/pharmacies/register', wrap(async (req, res) => {
  const b = req.body; need(b, 'name', 'email', 'password', 'storeName', 'licenseNo', 'pharmacistReg', 'address', 'phone');
  if (b.password.length < 8) bad(400, 'Password too short');
  const u = await M.User.create({ name: b.name, email: b.email, phone: b.phone, role: 'pharmacy', passwordHash: await bcrypt.hash(b.password, 12) });
  const p = await X.Pharmacy.create({ ownerId: u._id, name: b.storeName, type: ['hospital', 'independent', 'chain'].includes(b.type) ? b.type : 'independent', licenseNo: b.licenseNo, pharmacistReg: b.pharmacistReg, address: b.address, phone: b.phone });
  res.status(201).json({ id: p._id, status: p.status });
}));
router.get('/pharmacies/all', auth, role('admin'), wrap(async (_q, res) => res.json(await X.Pharmacy.find().sort('-createdAt'))));
router.patch('/pharmacies/:id/verify', auth, role('admin'), wrap(async (req, res) => {
  if (!['Verified', 'Rejected'].includes(req.body.status)) bad(400, 'Invalid status');
  const p = await X.Pharmacy.findByIdAndUpdate(req.params.id, { status: req.body.status }, { new: true }); if (!p) bad(404, 'Not found');
  await audit(req, 'pharmacy.verify', String(p._id), { status: p.status }); await notify(req, 'pharmacy', p.ownerId, 'Store verification', `Your store is now ${p.status}`); res.json(p);
}));
router.get('/pharmacies', auth, wrap(async (_q, res) => res.json(await X.Pharmacy.find({ status: 'Verified' }).select('name type address delivery pickup deliveryFee'))));

// ---------- Pharmacy owner area (pharmacyId always derived from the logged-in owner: tenant isolation) ----------
const mine = wrap(async (req, _res, next) => { req.ph = await X.Pharmacy.findOne({ ownerId: req.user.id }); if (!req.ph) bad(404, 'No store on this account'); next(); });
const live = (req, _res, next) => (req.ph.status === 'Verified' ? next() : next(Object.assign(new Error('Your store is not verified yet'), { status: 403 })));
const P = [auth, role('pharmacy'), mine];
router.get('/pharmacy/mine', ...P, wrap(async (req, res) => res.json(req.ph)));
router.get('/pharmacy/inventory', ...P, wrap(async (req, res) => res.json(await X.Medicine.find({ pharmacyId: req.ph._id }).sort('name'))));
router.post('/pharmacy/inventory', ...P, live, wrap(async (req, res) => {
  const b = req.body; need(b, 'name', 'strength', 'form', 'price', 'mrp', 'stock', 'expiry');
  if (!(b.price > 0) || b.mrp < b.price || !Number.isInteger(+b.stock) || +b.stock < 0 || b.expiry <= localDay()) bad(400, 'Check price (must not exceed MRP), stock and expiry date');
  const med = await X.Medicine.create({ pharmacyId: req.ph._id, name: b.name, brand: b.brand, generic: b.generic, strength: b.strength, form: b.form, manufacturer: b.manufacturer, mrp: +b.mrp, price: +b.price, stock: +b.stock, batchNo: b.batchNo, expiry: b.expiry, rxRequired: !!b.rxRequired });
  await audit(req, 'inventory.add', String(med._id)); res.status(201).json(med);
}));
router.patch('/pharmacy/inventory/:id', ...P, live, wrap(async (req, res) => {
  const set = {}; for (const k of ['stock', 'price', 'mrp']) if (req.body[k] !== undefined) set[k] = +req.body[k];
  const m = await X.Medicine.findOneAndUpdate({ _id: req.params.id, pharmacyId: req.ph._id }, set, { new: true }); if (!m) bad(404, 'Not found');
  if (m.price > m.mrp) bad(400, 'Price cannot exceed MRP'); res.json(m);
}));
router.get('/pharmacy/offers', ...P, wrap(async (req, res) => res.json(await X.Offer.find({ pharmacyId: req.ph._id }))));
router.post('/pharmacy/offers', ...P, live, wrap(async (req, res) => {
  const b = req.body; need(b, 'code', 'title', 'percent'); if (!(b.percent >= 1 && b.percent <= 90)) bad(400, 'Discount must be 1 to 90 percent');
  res.status(201).json(await X.Offer.create({ pharmacyId: req.ph._id, code: String(b.code).toUpperCase(), title: b.title, percent: +b.percent, validUntil: b.validUntil }));
}));
router.patch('/pharmacy/offers/:id', ...P, wrap(async (req, res) => res.json(await X.Offer.findOneAndUpdate({ _id: req.params.id, pharmacyId: req.ph._id }, { active: !!req.body.active }, { new: true }))));
router.get('/pharmacy/analytics', ...P, wrap(async (req, res) => {
  const day = localDay(), soon = localDay(new Date(Date.now() + 60 * 864e5)), id = req.ph._id;
  const [orders, low, expiring] = await Promise.all([X.Order.find({ pharmacyId: id }).select('status total createdAt'), X.Medicine.find({ pharmacyId: id, stock: { $lte: 10 } }).select('name strength stock'), X.Medicine.find({ pharmacyId: id, expiry: { $lte: soon } }).select('name strength expiry')]);
  const byStatus = {}; orders.forEach((o) => { byStatus[o.status] = (byStatus[o.status] || 0) + 1; });
  res.json({ status: req.ph.status, orders: orders.length, byStatus, revenue: orders.filter((o) => o.status === 'Delivered').reduce((s, o) => s + o.total, 0), low, expiring, today: day });
}));
const NEXT = { 'Awaiting Pharmacist Verification': ['Prescription Approved', 'Rejected'], 'Prescription Approved': ['Order Confirmed'], 'Payment Pending': ['Order Confirmed', 'Rejected'], 'Order Confirmed': ['Preparing Medicines'], 'Preparing Medicines': ['Ready for Pickup', 'Out for Delivery'], 'Ready for Pickup': ['Delivered'], 'Out for Delivery': ['Delivered'] };
router.get('/pharmacy/orders', ...P, wrap(async (req, res) => res.json(await X.Order.find({ pharmacyId: req.ph._id }).sort('-createdAt').populate('patientId', 'name'))));
const restock = (o) => Promise.all(o.items.map((i) => X.Medicine.updateOne({ _id: i.medicineId }, { $inc: { stock: i.qty } })));
const setStatus = async (req, o, status, actorRole) => {
  o.status = status; o.history.push({ status, at: new Date(), by: actorRole });
  if (status === 'Delivered' && o.payment) o.payment = { ...o.payment, status: 'Collected by pharmacy' };
  if (['Rejected', 'Cancelled'].includes(status)) await restock(o);
  o.markModified('payment'); await o.save();
  await audit(req, 'order.status', o.orderId, { status });
  await notify(req, 'patient', o.patientId, `Order ${o.orderId}`, status);
  const ph = await X.Pharmacy.findById(o.pharmacyId); const io = req.app.get('io');
  io.to(`patient:${o.patientId}`).emit('order:update', { orderId: o.orderId, status }); if (ph) io.to(`pharmacy:${ph.ownerId}`).emit('order:update', { orderId: o.orderId, status });
};
router.patch('/pharmacy/orders/:id/status', ...P, live, wrap(async (req, res) => {
  const o = await X.Order.findOne({ _id: req.params.id, pharmacyId: req.ph._id }); if (!o) bad(404, 'Not found');
  if (!(NEXT[o.status] || []).includes(req.body.status)) bad(400, `Cannot move from ${o.status} to ${req.body.status}`);
  await setStatus(req, o, req.body.status, 'pharmacy'); res.json(o);
}));

// ---------- Patient: prescription matching & ordering ----------
const candidates = async () => {
  const ids = (await X.Pharmacy.find({ status: 'Verified' }).select('_id')).map((p) => p._id);
  return X.Medicine.find({ pharmacyId: { $in: ids }, stock: { $gt: 0 }, expiry: { $gt: localDay() } }).populate('pharmacyId', 'name type delivery pickup deliveryFee');
};
const exact = (p, m) => [m.name, m.brand, m.generic].filter(Boolean).some((n) => norm(n + m.strength) === norm(p.name));
// Strict matching only: same name/brand/generic AND the strength written in the prescription. No substitution.
router.get('/prescriptions/:id/match', auth, role('patient'), wrap(async (req, res) => {
  const rx = await M.Prescription.findOne({ prescriptionId: req.params.id, patientId: req.user.id }); if (!rx) bad(404, 'Prescription not found');
  const all = await candidates();
  res.json(rx.medicines.map((p) => ({ medicine: p, offers: all.filter((m) => exact(p, m)).map((m) => ({ pharmacy: m.pharmacyId, item: { _id: m._id, name: m.name, brand: m.brand, strength: m.strength, form: m.form, mrp: m.mrp, price: m.price, stock: m.stock, rxRequired: m.rxRequired } })) })));
}));
router.post('/orders', auth, role('patient'), wrap(async (req, res) => {
  const b = req.body; need(b, 'pharmacyId', 'fulfilment'); if (!Array.isArray(b.items) || !b.items.length) bad(400, 'Add at least one medicine');
  const ph = await X.Pharmacy.findOne({ _id: b.pharmacyId, status: 'Verified' }); if (!ph) bad(404, 'Pharmacy not available');
  if (!['pickup', 'delivery'].includes(b.fulfilment) || (b.fulfilment === 'delivery' && (!ph.delivery || !b.address)) || (b.fulfilment === 'pickup' && !ph.pickup)) bad(400, 'Choose a valid delivery or pickup option');
  const rx = b.prescriptionId ? await M.Prescription.findOne({ prescriptionId: b.prescriptionId, patientId: req.user.id }) : null; if (b.prescriptionId && !rx) bad(404, 'Prescription not found');
  const meds = await X.Medicine.find({ _id: { $in: b.items.map((i) => i.medicineId) }, pharmacyId: ph._id });
  const lines = b.items.map((i) => { const m = meds.find((x) => String(x._id) === String(i.medicineId)); const q = Number(i.qty);
    if (!m || !Number.isInteger(q) || q < 1 || q > 100) bad(400, 'Invalid item'); if (m.expiry <= localDay()) bad(400, `${m.name} is expired`);
    if (m.rxRequired && !(rx && rx.medicines.some((p) => exact(p, m)))) bad(400, `${m.name} ${m.strength} needs a matching prescription`);
    return { m, q }; });
  let offer = null; if (b.couponCode) { offer = await X.Offer.findOne({ pharmacyId: ph._id, code: String(b.couponCode).toUpperCase(), active: true }); if (!offer || (offer.validUntil && offer.validUntil < localDay())) bad(400, 'Invalid or expired coupon'); }
  const subtotal = lines.reduce((s, l) => s + l.m.price * l.q, 0), mrpTotal = lines.reduce((s, l) => s + l.m.mrp * l.q, 0);
  const discount = offer ? Math.round(subtotal * offer.percent) / 100 : 0, deliveryFee = b.fulfilment === 'delivery' ? ph.deliveryFee : 0;
  const done = []; // atomic stock decrement with rollback
  for (const l of lines) { const r = await X.Medicine.updateOne({ _id: l.m._id, stock: { $gte: l.q } }, { $inc: { stock: -l.q } });
    if (!r.modifiedCount) { await Promise.all(done.map((d) => X.Medicine.updateOne({ _id: d.m._id }, { $inc: { stock: d.q } }))); bad(409, `${l.m.name} is out of stock`); } done.push(l); }
  const status = lines.some((l) => l.m.rxRequired) ? 'Awaiting Pharmacist Verification' : 'Payment Pending';
  const o = await X.Order.create({ orderId: rid('ORD'), patientId: req.user.id, pharmacyId: ph._id, prescriptionId: b.prescriptionId, subtotal, mrpTotal, discount, couponCode: offer?.code, deliveryFee, total: subtotal - discount + deliveryFee,
    fulfilment: b.fulfilment, address: b.address, status, payment: { method: b.fulfilment === 'delivery' ? 'cash_on_delivery' : 'pay_at_pickup', status: 'Pending' }, history: [{ status, at: new Date(), by: 'patient' }],
    items: lines.map((l) => ({ medicineId: l.m._id, name: l.m.name, strength: l.m.strength, form: l.m.form, qty: l.q, mrp: l.m.mrp, price: l.m.price, rxRequired: l.m.rxRequired })) });
  await audit(req, 'order.create', o.orderId); await notify(req, 'patient', req.user.id, `Order ${o.orderId} placed`, status); await notify(req, 'pharmacy', ph.ownerId, 'New order', o.orderId);
  req.app.get('io').to(`pharmacy:${ph.ownerId}`).emit('order:update', { orderId: o.orderId, status }); res.status(201).json(o);
}));
router.get('/orders/my', auth, role('patient'), wrap(async (req, res) => res.json(await X.Order.find({ patientId: req.user.id }).sort('-createdAt').populate('pharmacyId', 'name type'))));
router.patch('/orders/:id/cancel', auth, role('patient'), wrap(async (req, res) => {
  const o = await X.Order.findOne({ _id: req.params.id, patientId: req.user.id }); if (!o) bad(404, 'Not found');
  if (!['Awaiting Pharmacist Verification', 'Prescription Approved', 'Payment Pending', 'Order Confirmed'].includes(o.status)) bad(400, 'This order can no longer be cancelled');
  await setStatus(req, o, 'Cancelled', 'patient'); res.json(o);
}));
module.exports = router;
