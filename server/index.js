/**
 * Vault — Tool Hub API
 * Kullanıcılar, şifreler, profil, avatar, tool istatistikleri
 */
import 'dotenv/config';
import crypto from 'crypto';
import express from 'express';
import cors from 'cors';
import path from 'path';
import fs from 'fs';
import { fileURLToPath } from 'url';
import multer from 'multer';
import { MongoClient, ObjectId } from 'mongodb';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'vault-secret';
const MONGODB_URI = process.env.MONGODB_URI;
const UPLOAD_DIR = path.join(__dirname, 'uploads', 'avatars');

if (!MONGODB_URI) {
  console.error('MONGODB_URI tanımlı değil. .env dosyasını kontrol edin.');
  process.exit(1);
}

if (!fs.existsSync(UPLOAD_DIR)) {
  fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

app.use(cors({ origin: true }));
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// Frontend: aynı projede index.html varsa kök URL'den sun (GET / -> index.html)
const frontendDir = path.join(__dirname, '..');
if (fs.existsSync(path.join(frontendDir, 'index.html'))) {
  app.use(express.static(frontendDir));
}

app.get('/api/health', (req, res) => {
  res.json({ ok: true, message: 'API çalışıyor' });
});

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = (file.mimetype === 'image/png') ? '.png' : (file.mimetype === 'image/webp') ? '.webp' : '.jpg';
    cb(null, (req.userId || 'user') + ext);
  }
});
const upload = multer({
  storage,
  limits: { fileSize: 2 * 1024 * 1024 },
  fileFilter: (req, file, cb) => {
    const allowed = ['image/jpeg', 'image/png', 'image/webp'];
    if (allowed.includes(file.mimetype)) cb(null, true);
    else cb(new Error('Sadece JPEG, PNG veya WebP yüklenebilir'));
  }
});

let db;
const USERS = 'users';
const PASSWORDS = 'passwords';

const TOOL_KEYS = ['vault', 'compressor', 'minitools', 'converter', 'filesim', 'calculator', 'tempmail', 'fakedata', 'linkshortener', 'systeminfo', 'qr'];

function defaultToolStats() {
  return Object.fromEntries(TOOL_KEYS.map(k => [k, 0]));
}

async function connectDB() {
  const client = new MongoClient(MONGODB_URI);
  await client.connect();
  db = client.db();
  await db.collection(USERS).createIndex({ username: 1 }, { unique: true });
  await db.collection(PASSWORDS).createIndex({ userId: 1 });
  console.log('MongoDB bağlantısı başarılı');
}

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth || !auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Yetkisiz' });
  }
  const token = auth.slice(7);
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.userId = payload.userId;
    req.username = payload.username;
    next();
  } catch {
    return res.status(401).json({ error: 'Token geçersiz veya süresi dolmuş' });
  }
}

// ----- Auth -----
app.post('/api/auth/register', async (req, res) => {
  try {
    const { username, password, email } = req.body || {};
    if (!username || !password || typeof username !== 'string' || typeof password !== 'string') {
      return res.status(400).json({ error: 'Kullanıcı adı ve şifre gerekli' });
    }
    const name = username.trim().toLowerCase();
    if (name.length < 2) return res.status(400).json({ error: 'Kullanıcı adı en az 2 karakter olmalı' });
    if (password.length < 6) return res.status(400).json({ error: 'Şifre en az 6 karakter olmalı' });

    const existing = await db.collection(USERS).findOne({ username: name });
    if (existing) return res.status(409).json({ error: 'Bu kullanıcı adı zaten kullanılıyor' });

    const salt = await bcrypt.genSalt(12);
    const passwordHash = await bcrypt.hash(password, salt);
    const pbkdf2Salt = crypto.randomBytes(16).toString('base64');

    const user = {
      _id: new ObjectId(),
      username: name,
      email: (email && typeof email === 'string') ? email.trim() : '',
      passwordHash,
      salt: pbkdf2Salt,
      avatarPath: null,
      toolStats: defaultToolStats(),
      favorites: [],
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString()
    };
    await db.collection(USERS).insertOne(user);

    const token = jwt.sign(
      { userId: user._id.toString(), username: user.username },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.status(201).json({
      success: true,
      token,
      user: { id: user._id.toString(), username: user.username, salt: user.salt }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Kayıt sırasında hata' });
  }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { username, password } = req.body || {};
    if (!username || !password) return res.status(400).json({ error: 'Kullanıcı adı ve şifre gerekli' });

    const user = await db.collection(USERS).findOne({
      username: username.trim().toLowerCase()
    });
    if (!user) return res.status(401).json({ error: 'Kullanıcı bulunamadı' });

    const valid = await bcrypt.compare(password, user.passwordHash);
    if (!valid) return res.status(401).json({ error: 'Şifre hatalı' });

    const token = jwt.sign(
      { userId: user._id.toString(), username: user.username },
      JWT_SECRET,
      { expiresIn: '7d' }
    );
    res.json({
      success: true,
      token,
      user: { id: user._id.toString(), username: user.username, salt: user.salt }
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Giriş sırasında hata' });
  }
});

// ----- Passwords (şifreler frontend'de AES ile şifrelenir, burada ciphertext saklanır) -----
app.get('/api/passwords', authMiddleware, async (req, res) => {
  try {
    const list = await db
      .collection(PASSWORDS)
      .find({ userId: req.userId })
      .sort({ createdAt: -1 })
      .toArray();
    res.json(list.map(({ _id, userId, website, username, password, createdAt }) => ({
      id: _id.toString(),
      userId,
      website,
      username,
      password,
      createdAt
    })));
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Şifreler yüklenemedi' });
  }
});

app.post('/api/passwords', authMiddleware, async (req, res) => {
  try {
    const { website, username, password } = req.body || {};
    if (!website || !username || !password) {
      return res.status(400).json({ error: 'Site, kullanıcı adı ve şifre gerekli' });
    }
    const doc = {
      _id: new ObjectId(),
      userId: req.userId,
      website: String(website),
      username: String(username),
      password: String(password),
      createdAt: new Date().toISOString()
    };
    await db.collection(PASSWORDS).insertOne(doc);
    res.status(201).json({
      id: doc._id.toString(),
      userId: doc.userId,
      website: doc.website,
      username: doc.username,
      password: doc.password,
      createdAt: doc.createdAt
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Şifre eklenemedi' });
  }
});

app.put('/api/passwords/:id', authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    const { website, username, password } = req.body || {};
    if (!ObjectId.isValid(id)) return res.status(400).json({ error: 'Geçersiz id' });
    if (!website || !username || !password) return res.status(400).json({ error: 'Tüm alanlar gerekli' });

    const result = await db.collection(PASSWORDS).findOneAndUpdate(
      { _id: new ObjectId(id), userId: req.userId },
      {
        $set: {
          website: String(website),
          username: String(username),
          password: String(password),
          updatedAt: new Date().toISOString()
        }
      },
      { returnDocument: 'after' }
    );
    if (!result) return res.status(404).json({ error: 'Kayıt bulunamadı' });
    res.json({
      id: result._id.toString(),
      userId: result.userId,
      website: result.website,
      username: result.username,
      password: result.password,
      createdAt: result.createdAt
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Güncellenemedi' });
  }
});

app.delete('/api/passwords/:id', authMiddleware, async (req, res) => {
  try {
    const { id } = req.params;
    if (!ObjectId.isValid(id)) return res.status(400).json({ error: 'Geçersiz id' });
    const result = await db.collection(PASSWORDS).deleteOne({
      _id: new ObjectId(id),
      userId: req.userId
    });
    if (result.deletedCount === 0) return res.status(404).json({ error: 'Kayıt bulunamadı' });
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Silinemedi' });
  }
});

// ----- User Profile -----
app.get('/api/user/profile', authMiddleware, async (req, res) => {
  try {
    const user = await db.collection(USERS).findOne(
      { _id: new ObjectId(req.userId) },
      { projection: { passwordHash: 0, salt: 0 } }
    );
    if (!user) return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
    const baseUrl = req.protocol + '://' + req.get('host');
    res.json({
      id: user._id.toString(),
      username: user.username,
      email: user.email || '',
      avatarUrl: user.avatarPath ? baseUrl + '/uploads/avatars/' + path.basename(user.avatarPath) : null,
      toolStats: { ...defaultToolStats(), ...(user.toolStats || {}) },
      favorites: Array.isArray(user.favorites) ? user.favorites : [],
      createdAt: user.createdAt
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Profil yüklenemedi' });
  }
});

app.put('/api/user/profile', authMiddleware, async (req, res) => {
  try {
    const { username, email } = req.body || {};
    const updates = { updatedAt: new Date().toISOString() };
    if (username !== undefined && typeof username === 'string') {
      const name = username.trim().toLowerCase();
      if (name.length < 2) return res.status(400).json({ error: 'Kullanıcı adı en az 2 karakter olmalı' });
      const existing = await db.collection(USERS).findOne({ username: name, _id: { $ne: new ObjectId(req.userId) } });
      if (existing) return res.status(409).json({ error: 'Bu kullanıcı adı kullanılıyor' });
      updates.username = name;
    }
    if (email !== undefined) updates.email = typeof email === 'string' ? email.trim() : '';
    const result = await db.collection(USERS).findOneAndUpdate(
      { _id: new ObjectId(req.userId) },
      { $set: updates },
      { returnDocument: 'after', projection: { passwordHash: 0, salt: 0 } }
    );
    if (!result) return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
    const baseUrl = req.protocol + '://' + req.get('host');
    res.json({
      id: result._id.toString(),
      username: result.username,
      email: result.email || '',
      avatarUrl: result.avatarPath ? baseUrl + '/uploads/avatars/' + path.basename(result.avatarPath) : null,
      toolStats: { ...defaultToolStats(), ...(result.toolStats || {}) },
      favorites: Array.isArray(result.favorites) ? result.favorites : []
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Profil güncellenemedi' });
  }
});

// ----- Favorites (kullanıcıya özel favori araçlar) -----
app.get('/api/user/favorites', authMiddleware, async (req, res) => {
  try {
    const user = await db.collection(USERS).findOne(
      { _id: new ObjectId(req.userId) },
      { projection: { favorites: 1 } }
    );
    res.json({ favorites: Array.isArray(user?.favorites) ? user.favorites : [] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Favoriler yüklenemedi' });
  }
});

app.post('/api/user/favorites', authMiddleware, async (req, res) => {
  try {
    const { tool } = req.body || {};
    if (!tool || typeof tool !== 'string' || !TOOL_KEYS.includes(tool)) {
      return res.status(400).json({ error: 'Geçersiz tool adı' });
    }
    const result = await db.collection(USERS).findOneAndUpdate(
      { _id: new ObjectId(req.userId), favorites: { $ne: tool } },
      { $push: { favorites: tool }, $set: { updatedAt: new Date().toISOString() } },
      { returnDocument: 'after', projection: { favorites: 1 } }
    );
    if (!result) {
      return res.status(200).json({ favorites: (await db.collection(USERS).findOne({ _id: new ObjectId(req.userId) }, { projection: { favorites: 1 } }))?.favorites || [] });
    }
    res.json({ favorites: result.favorites || [] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Favori eklenemedi' });
  }
});

app.delete('/api/user/favorites/:tool', authMiddleware, async (req, res) => {
  try {
    const { tool } = req.params;
    if (!tool || !TOOL_KEYS.includes(tool)) return res.status(400).json({ error: 'Geçersiz tool adı' });
    await db.collection(USERS).updateOne(
      { _id: new ObjectId(req.userId) },
      { $pull: { favorites: tool }, $set: { updatedAt: new Date().toISOString() } }
    );
    const user = await db.collection(USERS).findOne(
      { _id: new ObjectId(req.userId) },
      { projection: { favorites: 1 } }
    );
    res.json({ favorites: Array.isArray(user?.favorites) ? user.favorites : [] });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Favori kaldırılamadı' });
  }
});

app.put('/api/user/password', authMiddleware, async (req, res) => {
  try {
    const { currentPassword, newPassword } = req.body || {};
    if (!currentPassword || !newPassword) return res.status(400).json({ error: 'Mevcut ve yeni şifre gerekli' });
    if (newPassword.length < 6) return res.status(400).json({ error: 'Yeni şifre en az 6 karakter olmalı' });
    const user = await db.collection(USERS).findOne({ _id: new ObjectId(req.userId) });
    if (!user) return res.status(404).json({ error: 'Kullanıcı bulunamadı' });
    const valid = await bcrypt.compare(currentPassword, user.passwordHash);
    if (!valid) return res.status(401).json({ error: 'Mevcut şifre hatalı' });
    const passwordHash = await bcrypt.hash(newPassword, await bcrypt.genSalt(12));
    await db.collection(USERS).updateOne(
      { _id: new ObjectId(req.userId) },
      { $set: { passwordHash, updatedAt: new Date().toISOString() } }
    );
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'Şifre güncellenemedi' });
  }
});

app.post('/api/user/avatar', authMiddleware, upload.single('avatar'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'Profil fotoğrafı dosyası gerekli' });
    const avatarPath = req.file.filename;
    await db.collection(USERS).updateOne(
      { _id: new ObjectId(req.userId) },
      { $set: { avatarPath, updatedAt: new Date().toISOString() } }
    );
    const baseUrl = req.protocol + '://' + req.get('host');
    res.json({
      avatarUrl: baseUrl + '/uploads/avatars/' + req.file.filename,
      success: true
    });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: err.message || 'Yükleme başarısız' });
  }
});

app.post('/api/user/tool-stats', authMiddleware, async (req, res) => {
  try {
    const { tool } = req.body || {};
    if (!tool || !TOOL_KEYS.includes(tool)) return res.status(400).json({ error: 'Geçersiz tool adı' });
    await db.collection(USERS).updateOne(
      { _id: new ObjectId(req.userId) },
      { $inc: { ['toolStats.' + tool]: 1 }, $set: { updatedAt: new Date().toISOString() } }
    );
    res.json({ success: true });
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: 'İstatistik güncellenemedi' });
  }
});

// ----- Geçici Mail (1secmail + mail.tm fallback — CORS bypass) -----
const SECMAIL_BASE = 'https://www.1secmail.com/api/v1';
const MAILTM_BASE = 'https://api.mail.tm';
const FETCH_HEADERS = { 'Accept': 'application/json', 'User-Agent': 'Mozilla/5.0 (compatible; VaultToolHub/1.0)' };
function fetchOpts(overrides = {}) {
  return { headers: FETCH_HEADERS, signal: AbortSignal.timeout(15000), ...overrides };
}

// mail.tm adresleri için token önbelleği (address -> { token, createdAt })
const mailtmTokens = new Map();
const MAILTM_TOKEN_TTL_MS = 60 * 60 * 1000; // 1 saat

function cleanupMailtmTokens() {
  const now = Date.now();
  for (const [addr, v] of mailtmTokens.entries()) {
    if (now - v.createdAt > MAILTM_TOKEN_TTL_MS) mailtmTokens.delete(addr);
  }
}
setInterval(cleanupMailtmTokens, 10 * 60 * 1000);

async function secmailFetch(params) {
  const url = SECMAIL_BASE + '?' + new URLSearchParams(params).toString();
  const res = await fetch(url, fetchOpts());
  const text = await res.text();
  if (!res.ok) throw new Error('1secmail API hatası: ' + res.status);
  try {
    return JSON.parse(text);
  } catch {
    throw new Error('1secmail geçersiz yanıt');
  }
}

async function mailtmDomains() {
  const res = await fetch(MAILTM_BASE + '/domains', fetchOpts());
  if (!res.ok) throw new Error('mail.tm domains: ' + res.status);
  const data = await res.json();
  const list = data['hydra:member'] ?? data.domains ?? (Array.isArray(data) ? data : []);
  const domain = list[0]?.domain ?? list[0];
  if (!domain) throw new Error('mail.tm domain bulunamadı');
  return domain;
}

async function mailtmNewAddress() {
  const domain = await mailtmDomains();
  const login = 'vault' + crypto.randomBytes(4).toString('hex');
  const address = `${login}@${domain}`;
  const password = crypto.randomBytes(12).toString('hex');
  const resCreate = await fetch(MAILTM_BASE + '/accounts', fetchOpts({
    method: 'POST',
    headers: { ...FETCH_HEADERS, 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, password })
  }));
  if (!resCreate.ok) {
    const errText = await resCreate.text();
    throw new Error('mail.tm account: ' + resCreate.status + ' ' + errText);
  }
  const resToken = await fetch(MAILTM_BASE + '/token', fetchOpts({
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ address, password })
  }));
  if (!resToken.ok) throw new Error('mail.tm token: ' + resToken.status);
  const { token } = await resToken.json();
  mailtmTokens.set(address.toLowerCase(), { token, createdAt: Date.now() });
  return { address, login, domain };
}

function getMailtmToken(login, domain) {
  const address = `${login || ''}@${domain || ''}`.toLowerCase();
  const v = mailtmTokens.get(address);
  return v ? v.token : null;
}

// mail.tm mesaj id'si bazen tam URL olabiliyor; tek id çıkar
function mailtmShortId(m) {
  const id = m.id || (m['@id'] && String(m['@id']).replace(/.*\/messages\/?/, '').replace(/\/$/, ''));
  return id || null;
}

app.get('/api/tempmail/new', async (req, res) => {
  try {
    // Sadece mail.tm kullan (1secmail 403 dönüyor, gelen kutusu da mail.tm ile çalışıyor)
    const out = await mailtmNewAddress();
    res.json(out);
  } catch (err) {
    console.error('tempmail/new', err);
    res.status(502).json({ error: 'Geçici adres alınamadı' });
  }
});

app.get('/api/tempmail/inbox', async (req, res) => {
  try {
    const { login, domain } = req.query;
    if (!login || !domain) return res.status(400).json({ error: 'login ve domain gerekli' });
    const mailtmToken = getMailtmToken(login, domain);
    if (mailtmToken) {
      const r = await fetch(MAILTM_BASE + '/messages', fetchOpts({
        headers: { ...FETCH_HEADERS, 'Authorization': 'Bearer ' + mailtmToken }
      }));
      if (!r.ok) throw new Error('mail.tm messages: ' + r.status);
      const data = await r.json();
      const list = data['hydra:member'] ?? (Array.isArray(data) ? data : []) ?? [];
      const items = list.map((m) => ({
        id: mailtmShortId(m),
        from: (m.from && (typeof m.from === 'string' ? m.from : m.from.address)) || '',
        subject: m.subject ?? '',
        date: m.createdAt ?? m.intro ?? ''
      })).filter((m) => m.id);
      return res.json(items);
    }
    res.json([]);
  } catch (err) {
    console.error('tempmail/inbox', err);
    res.status(502).json({ error: 'Gelen kutusu alınamadı' });
  }
});

app.get('/api/tempmail/messages/:id', async (req, res) => {
  try {
    let { id } = req.params;
    const { login, domain } = req.query;
    if (!login || !domain || !id) return res.status(400).json({ error: 'login, domain ve id gerekli' });
    if (id.includes('/')) id = id.replace(/.*\/messages\/?/, '').replace(/\/$/, '');
    const mailtmToken = getMailtmToken(login, domain);
    if (mailtmToken) {
      const r = await fetch(MAILTM_BASE + '/messages/' + encodeURIComponent(id), fetchOpts({
        headers: { ...FETCH_HEADERS, 'Authorization': 'Bearer ' + mailtmToken }
      }));
      if (!r.ok) throw new Error('mail.tm message: ' + r.status);
      const m = await r.json();
      const htmlPart = Array.isArray(m.html) ? m.html.join('') : (m.html ?? '');
      const raw = (m.text ?? htmlPart ?? '');
      const body = raw.replace(/<[^>]*>/g, ' ').trim();
      return res.json({
        id: m.id,
        from: (m.from && (typeof m.from === 'string' ? m.from : m.from.address)) || '',
        subject: m.subject ?? '',
        date: m.createdAt ?? '',
        body: body || '(İçerik yok)'
      });
    }
    res.status(404).json({ error: 'Bu adres için mesaj alınamıyor (sadece mail.tm adresleri desteklenir)' });
  } catch (err) {
    console.error('tempmail/messages', err);
    res.status(502).json({ error: 'Mesaj alınamadı' });
  }
});

// Eşleşmeyen istekler: API -> 404 JSON, diğer -> SPA için index.html
app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'Not found' });
  }
  res.sendFile(path.join(frontendDir, 'index.html'), (err) => {
    if (err) res.status(404).send('Not found');
  });
});

connectDB()
  .then(() => {
    app.listen(PORT, () => console.log('API http://localhost:' + PORT));
  })
  .catch((err) => {
    console.error('MongoDB bağlantı hatası:', err);
    process.exit(1);
  });
