const m = require('mongoose');
const { Schema: S } = m; const O = S.Types.ObjectId;
const mk = (n, d, idx) => { const s = new S(d, { timestamps: true }); if (idx) idx(s); return m.model(n, s); };
exports.Availability = mk('DoctorAvailability', { doctorId: { type: O, unique: true }, slotMinutes: { type: Number, default: 15 }, weekly: [{ day: Number, start: String, end: String }], blockedDates: [String] });
// The unique index IS the double-booking guard: two requests for one slot cannot both insert.
exports.Slot = mk('AppointmentSlot', { doctorId: O, day: String, time: String, appointmentId: O }, (s) => s.index({ doctorId: 1, day: 1, time: 1 }, { unique: true }));
exports.Notification = mk('Notification', { userId: O, type: String, title: String, body: String, read: { type: Boolean, default: false } });
exports.Pharmacy = mk('Pharmacy', { ownerId: O, name: String, type: { type: String, enum: ['hospital', 'independent', 'chain'], default: 'independent' }, licenseNo: String, pharmacistReg: String, address: String, phone: String,
  delivery: { type: Boolean, default: true }, pickup: { type: Boolean, default: true }, deliveryFee: { type: Number, default: 0 }, hospitalId: O, status: { type: String, enum: ['Pending', 'Verified', 'Rejected'], default: 'Pending' } });
exports.Medicine = mk('Medicine', { pharmacyId: { type: O, index: true }, name: String, brand: String, generic: String, strength: String, form: String, manufacturer: String, mrp: Number, price: Number, stock: Number, batchNo: String, expiry: String, rxRequired: Boolean });
exports.Offer = mk('PharmacyOffer', { pharmacyId: O, code: String, title: String, percent: Number, active: { type: Boolean, default: true }, validUntil: String });
exports.Order = mk('MedicineOrder', { orderId: { type: String, unique: true }, patientId: O, pharmacyId: O, prescriptionId: String, items: [Object], subtotal: Number, mrpTotal: Number, discount: Number, couponCode: String,
  deliveryFee: Number, total: Number, fulfilment: String, address: String, status: String, payment: Object, history: [Object] });
