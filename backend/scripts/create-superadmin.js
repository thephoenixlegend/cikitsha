// Usage: npm run create-admin -- "Full Name" email@example.com "StrongPassword1"
require('dotenv').config();
const bcrypt = require('bcryptjs');
const mongoose = require('mongoose');
const { User } = require('../src/models');
(async () => {
  const [name, email, password] = process.argv.slice(2);
  if (!name || !email || !password || password.length < 8) { console.error('Usage: npm run create-admin -- "Name" email "Password (8+ chars, letter and number)"'); process.exit(1); }
  await mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 10000 });
  const u = await User.create({ name, email: email.toLowerCase(), role: 'superadmin', passwordHash: await bcrypt.hash(password, 12) });
  console.log('Super administrator created:', u.email); await mongoose.disconnect();
})().catch((e) => { console.error(e.message); process.exit(1); });
