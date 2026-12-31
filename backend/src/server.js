require('dotenv').config();
const http = require('http');
const express = require('express');
const helmet = require('helmet');
const cors = require('cors');
const mongoose = require('mongoose');
const jwt = require('jsonwebtoken');
const { Server } = require('socket.io');

for (const k of ['MONGODB_URI', 'JWT_SECRET']) if (!process.env[k]) { console.error(`Missing ${k}`); process.exit(1); }

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: process.env.APP_URL, credentials: true } });
app.set('io', io);
if (process.env.NODE_ENV === 'production') app.set('trust proxy', 1);
app.use(helmet(), cors({ origin: process.env.APP_URL, credentials: true }), express.json({ limit: '1mb' }));
app.get('/health', (_q, r) => r.json({ db: mongoose.connection.readyState === 1 }));
const rateLimit = require('express-rate-limit');
app.use('/api/auth', rateLimit({ windowMs: 15 * 60 * 1000, max: 60 }));
app.use('/api/orders', rateLimit({ windowMs: 60 * 1000, max: 30 }));
app.use('/api', require('./routes4'));
app.use('/api', require('./routes3'));
app.use('/api', require('./routes2'));
app.use('/api', require('./routes'));
app.use((e, _q, res, _n) => { if (!e.status) console.error(e); res.status(e.status || 500).json({ error: e.status ? e.message : 'Server error' }); });

io.use((s, next) => { // authenticated sockets join private rooms
  try { s.user = jwt.verify(s.handshake.auth?.token || require('./middleware').cookieToken(s.handshake.headers.cookie), process.env.JWT_SECRET); next(); } catch { next(new Error('unauthorized')); }
});
io.on('connection', (s) => s.join(`${s.user.role}:${s.user.id}`));

const connect = () => mongoose.connect(process.env.MONGODB_URI, { serverSelectionTimeoutMS: 8000 })
  .then(() => console.log('MongoDB connected'))
  .catch((e) => { console.error('MongoDB error:', e.message); setTimeout(connect, 5000); });
mongoose.connection.on('disconnected', () => console.warn('MongoDB disconnected; driver will retry'));
connect();
server.listen(process.env.PORT || 5000, () => console.log('API on', process.env.PORT || 5000));
