require('dotenv').config();
const express = require('express');
const multer = require('multer');
const crypto = require('crypto');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const QRCode = require('qrcode');
const path = require('path');
const { ethers } = require('ethers');
const { address, abi } = require('./contract.json');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, '../frontend')));
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

// ---------- File Upload Config (saves to disk now) ----------
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, 'uploads/'),
  filename: (req, file, cb) => cb(null, Date.now() + '-' + file.originalname)
});
const upload = multer({ storage, limits: { fileSize: 10 * 1024 * 1024 } });

// ---------- Database ----------
const db = new Database('docs.db');
db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT, email TEXT UNIQUE,
  password TEXT, role TEXT DEFAULT 'issuer', approved INTEGER DEFAULT 0);
CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY AUTOINCREMENT, doc_id TEXT UNIQUE, title TEXT,
  holder_name TEXT, holder_email TEXT, hash TEXT UNIQUE, tx_hash TEXT,
  issuer_id INTEGER, issued_at TEXT DEFAULT CURRENT_TIMESTAMP, revoked INTEGER DEFAULT 0);
`);

// Add file_path column if it doesn't exist (for existing databases)
try {
  db.exec(`ALTER TABLE documents ADD COLUMN file_path TEXT`);
} catch (e) {
  // Column already exists, ignore error
}

if (!db.prepare('SELECT 1 FROM users WHERE role=?').get('admin')) {
  db.prepare('INSERT INTO users(name,email,password,role,approved) VALUES(?,?,?,?,1)')
    .run('Admin', process.env.ADMIN_EMAIL, bcrypt.hashSync(process.env.ADMIN_PASSWORD, 10), 'admin');
}

// ---------- Blockchain ----------
const provider = new ethers.JsonRpcProvider(process.env.RPC_URL);
const wallet = new ethers.Wallet(process.env.PRIVATE_KEY, provider);
const contract = new ethers.Contract(address, abi, wallet);
const sha256 = (buf) => '0x' + crypto.createHash('sha256').update(buf).digest('hex');

async function checkOnChain(hash) {
  const r = await contract.verifyDocument(hash);
  return { exists: r.exists, revoked: r.revoked, issuer: r.issuer,
           issuedAt: Number(r.issuedAt), docId: r.docId };
}

// ---------- Auth middleware ----------
function auth(roles = []) {
  return (req, res, next) => {
    try {
      const token = (req.headers.authorization || '').split(' ')[1];
      const u = jwt.verify(token, process.env.JWT_SECRET);
      if (roles.length && !roles.includes(u.role)) return res.status(403).json({ error: 'Forbidden' });
      req.user = u; next();
    } catch { res.status(401).json({ error: 'Please login' }); }
  };
}

// ---------- Auth routes ----------
app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password || password.length < 6)
    return res.status(400).json({ error: 'All fields required (password min 6 chars)' });
  try {
    db.prepare('INSERT INTO users(name,email,password) VALUES(?,?,?)')
      .run(name, email, bcrypt.hashSync(password, 10));
    res.json({ message: 'Registered. Wait for admin approval.' });
  } catch { res.status(400).json({ error: 'Email already exists' }); }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;
  const u = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!u || !bcrypt.compareSync(password, u.password))
    return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign({ id: u.id, role: u.role, name: u.name }, process.env.JWT_SECRET, { expiresIn: '2h' });
  res.json({ token, role: u.role, name: u.name, approved: !!u.approved });
});

// ---------- Admin ----------
app.get('/api/admin/issuers', auth(['admin']), (req, res) => {
  res.json(db.prepare("SELECT id,name,email,approved FROM users WHERE role='issuer'").all());
});
app.post('/api/admin/approve/:id', auth(['admin']), (req, res) => {
  db.prepare('UPDATE users SET approved=1 WHERE id=?').run(req.params.id);
  res.json({ message: 'Issuer approved' });
});

// ---------- Issue ----------
app.post('/api/documents/issue', auth(['issuer']), upload.single('file'), async (req, res) => {
  try {
    const u = db.prepare('SELECT approved FROM users WHERE id=?').get(req.user.id);
    if (!u.approved) return res.status(403).json({ error: 'Issuer not approved by admin yet' });
    if (!req.file) return res.status(400).json({ error: 'File required' });
    const { title, holderName, holderEmail } = req.body;

    const fileBuffer = fs.readFileSync(req.file.path);
    const hash = sha256(fileBuffer);
    const docId = 'DOC-' + crypto.randomBytes(4).toString('hex').toUpperCase();

    const tx = await contract.issueDocument(hash, docId);
    await tx.wait();

    db.prepare(`INSERT INTO documents(doc_id,title,holder_name,holder_email,hash,tx_hash,issuer_id,file_path)
                VALUES(?,?,?,?,?,?,?,?)`)
      .run(docId, title, holderName, holderEmail, hash, tx.hash, req.user.id, req.file.path);
    res.json({ docId, hash, txHash: tx.hash });
  } catch (e) { res.status(500).json({ error: e.reason || e.message }); }
});

app.get('/api/documents', auth(['issuer']), (req, res) => {
  res.json(db.prepare('SELECT * FROM documents WHERE issuer_id=? ORDER BY id DESC').all(req.user.id));
});

app.post('/api/documents/:docId/revoke', auth(['issuer']), async (req, res) => {
  try {
    const d = db.prepare('SELECT * FROM documents WHERE doc_id=? AND issuer_id=?').get(req.params.docId, req.user.id);
    if (!d) return res.status(404).json({ error: 'Not found' });
    const tx = await contract.revokeDocument(d.hash);
    await tx.wait();
    db.prepare('UPDATE documents SET revoked=1 WHERE doc_id=?').run(d.doc_id);
    res.json({ message: 'Revoked', txHash: tx.hash });
  } catch (e) { res.status(500).json({ error: e.reason || e.message }); }
});

// ---------- Verify (public) ----------
function buildResult(chain, meta) {
  let status = 'NOT_FOUND';
  if (chain.exists) status = chain.revoked ? 'REVOKED' : 'AUTHENTIC';
  return { status, chain, meta: meta ? {
    title: meta.title, holderName: meta.holder_name, txHash: meta.tx_hash } : null };
}

app.post('/api/verify', upload.single('file'), async (req, res) => {
  try {
    if (!req.file) return res.status(400).json({ error: 'File required' });
    const fileBuffer = fs.readFileSync(req.file.path);
    const hash = sha256(fileBuffer);
    const chain = await checkOnChain(hash);
    const meta = db.prepare('SELECT * FROM documents WHERE hash=?').get(hash);
    res.json({ hash, ...buildResult(chain, meta) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

app.get('/api/verify/:docId', async (req, res) => {
  try {
    const meta = db.prepare('SELECT * FROM documents WHERE doc_id=?').get(req.params.docId);
    if (!meta) return res.json({ status: 'NOT_FOUND' });
    const chain = await checkOnChain(meta.hash);
    res.json({ hash: meta.hash, ...buildResult(chain, meta) });
  } catch (e) { res.status(500).json({ error: e.message }); }
});

// ---------- QR (bonus) ----------
app.get('/api/qr/:docId', async (req, res) => {
  const url = `${process.env.BASE_URL}/verify.html?id=${req.params.docId}`;
  res.type('png').send(await QRCode.toBuffer(url, { width: 300 }));
});

app.listen(process.env.PORT, () => console.log('Server running on', process.env.BASE_URL));