const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const crypto = require('crypto');
const path = require('path');

const PROD = process.env.NODE_ENV === 'production';
const db = new Database(process.env.DB_FILE || 'store.db');
db.pragma('journal_mode = WAL');
db.exec(`
create table if not exists users(id integer primary key, username text unique not null, hash text not null);
create table if not exists packages(id integer primary key, diamonds integer not null, price real not null, enabled integer not null default 1);
create table if not exists settings(k text primary key, v text not null);
create table if not exists orders(id integer primary key, token text not null, profile_id text not null, phone text not null,
  diamonds integer not null, qty integer not null, amount real not null, utr text, status text not null default 'Awaiting payment',
  created text default current_timestamp);
`);

const DEFAULTS = {
  store_name: 'SULTAN ENTERPRISES', status: 'active', notice: '', upi_id: '', upi_name: '',
  support_call: 'https://call.imo.im/sultan-ms', support_whatsapp: 'https://wa.me/917880448875', support_group: 'https://s.imoim.net/uW3UkA',
  terms: 'Diamonds are credited to the entered ID only. Wrong ID recharges cannot be refunded.',
  privacy: 'We only use your IMO ID for diamond delivery.',
};
const ins = db.prepare('insert or ignore into settings(k, v) values(?, ?)');
Object.entries(DEFAULTS).forEach(([k, v]) => ins.run(k, v));
const settings = () => Object.fromEntries(db.prepare('select k, v from settings').all().map(r => [r.k, r.v]));

if (!db.prepare('select 1 from users').get()) {
  const pw = process.env.ADMIN_PASSWORD || crypto.randomBytes(9).toString('base64url');
  db.prepare('insert into users(username, hash) values(?, ?)').run('admin', bcrypt.hashSync(pw, 12));
  console.log(`\nAdmin account created.\n  Username: admin\n  Password: ${pw}\n`);
  const ip = db.prepare('insert into packages(diamonds, price) values(?, ?)');
  [[10, 1], [50, 90], [100, 176], [200, 352], [500, 880], [1000, 1760], [2000, 3520], [5000, 8800], [10000, 17600]].forEach(p => ip.run(...p));
}

const app = express();
if (PROD) app.set('trust proxy', 1);
app.use(express.json({ limit: '20kb' }));
app.use(session({
  name: 'sid', secret: process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex'),
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'strict', secure: PROD, maxAge: 8 * 60 * 60 * 1000 },
}));
app.use('/api', (req, res, next) => {
  if (req.method !== 'GET' && !req.is('application/json')) return res.status(415).json({ error: 'JSON only' });
  next();
});

// Simple in-memory rate limiter: max `n` hits per `mins` minutes per IP and bucket.
const hits = new Map();
const limit = (bucket, n, mins) => (req, res, next) => {
  const key = bucket + req.ip, now = Date.now();
  const list = (hits.get(key) || []).filter(t => now - t < mins * 60000);
  if (list.length >= n) return res.status(429).json({ error: 'Too many attempts. Please wait a little and try again.' });
  list.push(now); hits.set(key, list); next();
};

const requireAuth = (req, res, next) => {
  if (req.session.uid) return next();
  if (req.originalUrl.startsWith('/api')) return res.status(401).json({ error: 'Sign in required' });
  res.redirect('/admin-login.html');
};

// ---------- Public store API ----------
app.get('/api/public/config', (req, res) => {
  const s = settings();
  res.json({
    storeName: s.store_name, status: s.status, notice: s.notice, upiReady: !!s.upi_id,
    support: { call: s.support_call, whatsapp: s.support_whatsapp, group: s.support_group },
    terms: s.terms, privacy: s.privacy,
    packages: db.prepare('select id, diamonds, price from packages where enabled = 1 order by diamonds').all(),
  });
});

app.post('/api/public/orders', limit('order', 10, 60), (req, res) => {
  const s = settings();
  if (s.status !== 'active') return res.status(403).json({ error: 'Recharge is paused right now. Please try again later.' });
  if (!s.upi_id) return res.status(503).json({ error: 'Payments are not set up yet. Please contact support.' });
  const { profileId, phone, packageId, qty } = req.body || {};
  const pid = String(profileId || '').trim();
  const ph = String(phone || '').replace(/\D/g, '').slice(-10);
  if (!/^[A-Za-z0-9_.-]{4,40}$/.test(pid)) return res.status(400).json({ error: 'Enter a valid IMO Profile ID (letters and numbers only).' });
  if (ph.length !== 10) return res.status(400).json({ error: 'Enter a 10-digit phone number.' });
  const pkg = db.prepare('select * from packages where id = ? and enabled = 1').get(packageId);
  if (!pkg) return res.status(400).json({ error: 'Choose a diamond package.' });
  if (!Number.isInteger(qty) || qty < 1 || qty > 20) return res.status(400).json({ error: 'Quantity must be between 1 and 20.' });
  const token = crypto.randomBytes(16).toString('hex');
  const amount = Math.round(pkg.price * qty * 100) / 100;   // price always comes from the server
  const r = db.prepare('insert into orders(token, profile_id, phone, diamonds, qty, amount) values(?,?,?,?,?,?)')
    .run(token, pid, ph, pkg.diamonds, qty, amount);
  res.status(201).json({ id: r.lastInsertRowid, token, amount, diamonds: pkg.diamonds * qty, upiId: s.upi_id, upiName: s.upi_name || s.store_name });
});

app.post('/api/public/orders/:id/payment', limit('pay', 20, 60), (req, res) => {
  const { token, utr } = req.body || {};
  const o = db.prepare('select * from orders where id = ?').get(req.params.id);
  if (!o || typeof token !== 'string' || token.length !== 32 || !crypto.timingSafeEqual(Buffer.from(token), Buffer.from(o.token)))
    return res.status(403).json({ error: 'Order not found.' });
  if (!['Awaiting payment', 'Payment submitted'].includes(o.status)) return res.status(400).json({ error: 'This order is already closed.' });
  if (!/^[A-Za-z0-9]{8,30}$/.test(String(utr || '').trim())) return res.status(400).json({ error: 'Enter the UTR or transaction ID from your UPI app (8 to 30 letters and numbers).' });
  db.prepare("update orders set utr = ?, status = 'Payment submitted' where id = ?").run(String(utr).trim(), o.id);
  res.json({ ok: true });
});

app.post('/api/public/track', limit('track', 20, 15), (req, res) => {
  const ph = String((req.body || {}).phone || '').replace(/\D/g, '').slice(-10);
  const pid = String((req.body || {}).profileId || '').trim();
  if (ph.length !== 10 || !pid) return res.status(400).json({ error: 'Enter both your phone number and Profile ID.' });
  res.json(db.prepare('select id, diamonds * qty as diamonds, amount, status, created from orders where phone = ? and profile_id = ? order by id desc limit 20').all(ph, pid));
});

// ---------- Admin auth ----------
const fails = new Map();
app.post('/api/admin/login', (req, res) => {
  const key = req.ip, now = Date.now();
  const f = (fails.get(key) || []).filter(t => now - t < 15 * 60 * 1000);
  if (f.length >= 5) return res.status(429).json({ error: 'Too many attempts. Try again in 15 minutes.' });
  const { username, password } = req.body || {};
  const user = typeof username === 'string' && db.prepare('select * from users where username = ?').get(username);
  if (!(user && typeof password === 'string' && bcrypt.compareSync(password, user.hash))) {
    f.push(now); fails.set(key, f);
    return res.status(401).json({ error: 'Wrong username or password.' });
  }
  fails.delete(key);
  req.session.regenerate(() => { req.session.uid = user.id; req.session.name = user.username; res.json({ ok: true }); });
});
app.post('/api/admin/logout', (req, res) => req.session.destroy(() => { res.clearCookie('sid'); res.json({ ok: true }); }));

app.use('/api/admin', requireAuth);
app.post('/api/admin/password', (req, res) => {
  const { current, next } = req.body || {};
  const u = db.prepare('select * from users where id = ?').get(req.session.uid);
  if (typeof current !== 'string' || !bcrypt.compareSync(current, u.hash)) return res.status(400).json({ error: 'Current password is wrong.' });
  if (typeof next !== 'string' || next.length < 10) return res.status(400).json({ error: 'New password needs at least 10 characters.' });
  db.prepare('update users set hash = ? where id = ?').run(bcrypt.hashSync(next, 12), u.id);
  res.json({ ok: true });
});

// ---------- Admin data ----------
const STATUSES = ['Awaiting payment', 'Payment submitted', 'Completed', 'Rejected'];
app.get('/api/admin/stats', (req, res) => {
  const one = (sql) => db.prepare(sql).get().v;
  res.json({
    toVerify: one("select count(*) v from orders where status = 'Payment submitted'"),
    today: one("select count(*) v from orders where date(created) = date('now')"),
    revenue: one("select coalesce(sum(amount),0) v from orders where status = 'Completed'"),
    completed: one("select count(*) v from orders where status = 'Completed'"),
  });
});
app.get('/api/admin/orders', (req, res) => {
  const s = req.query.status;
  res.json(STATUSES.includes(s)
    ? db.prepare('select id, profile_id, phone, diamonds, qty, amount, utr, status, created from orders where status = ? order by id desc limit 300').all(s)
    : db.prepare('select id, profile_id, phone, diamonds, qty, amount, utr, status, created from orders order by id desc limit 300').all());
});
app.patch('/api/admin/orders/:id', (req, res) => {
  if (!STATUSES.includes((req.body || {}).status)) return res.status(400).json({ error: 'Unknown status.' });
  db.prepare('update orders set status = ? where id = ?').run(req.body.status, req.params.id);
  res.json({ ok: true });
});

app.get('/api/admin/packages', (req, res) => res.json(db.prepare('select * from packages order by diamonds').all()));
app.post('/api/admin/packages', (req, res) => {
  const { diamonds, price } = req.body || {};
  if (!Number.isInteger(diamonds) || diamonds < 1 || !(price >= 0)) return res.status(400).json({ error: 'Enter a whole number of diamonds and a price of 0 or more.' });
  db.prepare('insert into packages(diamonds, price) values(?, ?)').run(diamonds, price);
  res.status(201).json({ ok: true });
});
app.patch('/api/admin/packages/:id', (req, res) => {
  const { price, enabled } = req.body || {};
  if (!(price >= 0) || typeof enabled !== 'boolean') return res.status(400).json({ error: 'Enter a price of 0 or more.' });
  db.prepare('update packages set price = ?, enabled = ? where id = ?').run(price, enabled ? 1 : 0, req.params.id);
  res.json({ ok: true });
});
app.delete('/api/admin/packages/:id', (req, res) => { db.prepare('delete from packages where id = ?').run(req.params.id); res.json({ ok: true }); });

const EDITABLE = Object.keys(DEFAULTS);
app.get('/api/admin/settings', (req, res) => res.json(settings()));
app.put('/api/admin/settings', (req, res) => {
  const b = req.body || {};
  if (b.status !== undefined && !['active', 'locked'].includes(b.status)) return res.status(400).json({ error: 'Status must be Active or Locked.' });
  if (b.upi_id && !/^[\w.\-]{2,}@[A-Za-z0-9]{2,}$/.test(b.upi_id)) return res.status(400).json({ error: 'UPI ID looks wrong. It should look like name@bank.' });
  const up = db.prepare('insert or replace into settings(k, v) values(?, ?)');
  EDITABLE.forEach(k => { if (typeof b[k] === 'string') up.run(k, b[k].trim().slice(0, 2000)); });
  res.json({ ok: true });
});

// ---------- Pages ----------
// Only these pages are served. Nothing else in this folder (server code, database) is reachable.
const page = f => (req, res) => res.sendFile(path.join(__dirname, f));
app.get('/', page('index.html'));
app.get('/admin-login.html', page('admin-login.html'));
app.get('/admin', requireAuth, page('admin.html'));
app.use((req, res) => res.status(404).send('Not found'));
app.listen(process.env.PORT || 3000, () => console.log(`Running at http://localhost:${process.env.PORT || 3000}  (admin: /admin)`));
