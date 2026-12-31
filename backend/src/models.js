const m = require('mongoose');
const { Schema: S } = m;
const O = S.Types.ObjectId;
const mk = (n, d) => m.model(n, new S(d, { timestamps: true }));

exports.Hospital = mk('Hospital', { name: { type: String, required: true }, address: String, type: { type: String, enum: ['government', 'private'], default: 'private' }, approved: { type: Boolean, default: true } });
exports.User = mk('User', {
  name: { type: String, required: true },
  email: { type: String, required: true, unique: true, lowercase: true },
  passwordHash: { type: String, required: true },
  role: { type: String, enum: ['patient', 'doctor', 'lab', 'receptionist', 'nurse', 'admin', 'superadmin', 'pharmacy'], default: 'patient' },
  phone: { type: String, unique: true, sparse: true }, dob: String, address: String, failedLogins: { type: Number, default: 0 }, lockUntil: Date, termsAcceptedAt: Date, gender: String, bloodGroup: String, emergencyContact: String, allergies: [String], alerts: [String],
  firebaseUid: { type: String, unique: true, sparse: true }, authProviders: [String], qrVersion: { type: Number, default: 1 }, qrTokenHash: { type: String, index: true }, sharingEnabled: { type: Boolean, default: true }, active: { type: Boolean, default: true },
  patientId: { type: String, unique: true, sparse: true },
  hospitalId: O, department: String, registrationNo: String,
});
exports.Counter = mk('Counter', { key: { type: String, unique: true }, seq: { type: Number, default: 0 } });
exports.Appointment = mk('Appointment', {
  patientId: { type: O, ref: 'User', required: true }, doctorId: { type: O, ref: 'User', required: true },
  hospitalId: O, day: { type: String, required: true }, reason: String,
  queueToken: Number, status: { type: String, default: 'Booked' }, checkedIn: { type: Boolean, default: false }, time: String, cancelReason: String,
});
exports.Prescription = mk('Prescription', {
  prescriptionId: { type: String, unique: true }, patientId: O, doctorId: O, hospitalId: O, appointmentId: O,
  diagnosis: String, symptoms: [String], medicines: [Object], laboratoryTests: [Object],
  instructions: String, followUpDate: Date, status: { type: String, default: 'Active' }, digitalSignature: Object,
});
const LAB = ['Requested','Sample Pending','Sample Collected','Processing','Completed','Report Uploaded','Verified','Cancelled'];
exports.LAB_STATUSES = LAB;
exports.LabTest = mk('LabTest', {
  testId: { type: String, unique: true }, patientId: O, prescriptionId: O, doctorId: O, hospitalId: O, laboratoryId: O,
  testName: String, category: String, priority: { type: String, default: 'Routine' }, instructions: String,
  status: { type: String, enum: LAB, default: 'Requested' }, requestedAt: { type: Date, default: Date.now }, completedAt: Date,
});
exports.LabReport = mk('LabReport', {
  reportId: { type: String, unique: true }, patientId: O, testId: O, prescriptionId: O, laboratoryId: O,
  results: [Object], reportDocument: String, verificationStatus: { type: String, default: 'Pending' }, verifiedBy: O,
  uploadedAt: { type: Date, default: Date.now },
});
const qr = new S({
  tokenId: String, tokenHash: { type: String, unique: true }, patientId: O, appointmentId: O, prescriptionId: O,
  permissions: [String], expiresAt: Date, revoked: { type: Boolean, default: false },
}, { timestamps: true });
qr.index({ expiresAt: 1 }, { expireAfterSeconds: 0 }); // TTL cleanup
exports.QRToken = m.model('PatientQRToken', qr);
exports.NursingNote = mk('NursingNote', { patientId: O, nurseId: O, note: String, vitals: Object });
exports.Audit = mk('AuditLog', { actor: O, role: String, action: String, target: String, meta: Object, ip: String });
