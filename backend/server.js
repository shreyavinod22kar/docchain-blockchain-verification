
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

// ---------- Environment Configuration ----------
const requiredEnv = [
  'ADMIN_EMAIL',
  'ADMIN_PASSWORD',
  'JWT_SECRET',
  'RPC_URL',
  'PRIVATE_KEY'
];

const missingEnv = requiredEnv.filter(key => !process.env[key]);

if (missingEnv.length) {
  throw new Error(
    `Missing required environment variables: ${missingEnv.join(', ')}`
  );
}

const PORT = process.env.PORT || 3000;

const BASE_URL = (
  process.env.BASE_URL ||
  process.env.RENDER_EXTERNAL_URL ||
  `http://localhost:${PORT}`
).replace(/\/+$/, '');

// ---------- App Setup ----------
const app = express();

app.use(express.json());

app.use(express.static(path.join(__dirname, '../frontend')));

// ---------- Persistent Storage ----------
const DATA_DIR = process.env.DATA_DIR || __dirname;
const UPLOAD_DIR = path.join(DATA_DIR, 'uploads');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

app.use('/uploads', express.static(UPLOAD_DIR));

// ---------- File Upload Configuration ----------
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    cb(null, UPLOAD_DIR);
  },

  filename: (req, file, cb) => {
    const safeName = path.basename(file.originalname);
    cb(null, `${Date.now()}-${crypto.randomBytes(4).toString('hex')}-${safeName}`);
  }
});

const upload = multer({
  storage,
  limits: { fileSize: 10 * 1024 * 1024 }
});

// ---------- Database ----------
const db = new Database(path.join(DATA_DIR, 'docs.db'));

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT,
  email TEXT UNIQUE,
  password TEXT,
  role TEXT DEFAULT 'issuer',
  approved INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS documents(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  doc_id TEXT UNIQUE,
  title TEXT,
  holder_name TEXT,
  holder_email TEXT,
  hash TEXT UNIQUE,
  tx_hash TEXT,
  issuer_id INTEGER,
  issued_at TEXT DEFAULT CURRENT_TIMESTAMP,
  revoked INTEGER DEFAULT 0
);
`);

// Add file_path column if it doesn't exist
try {
  db.exec('ALTER TABLE documents ADD COLUMN file_path TEXT');
} catch (e) {
  // Column already exists
}

// ---------- Admin Account ----------
const existingAdmin = db.prepare(
  'SELECT 1 FROM users WHERE role = ?'
).get('admin');

if (!existingAdmin) {
  db.prepare(
    'INSERT INTO users(name,email,password,role,approved) VALUES(?,?,?,?,1)'
  ).run(
    'Admin',
    process.env.ADMIN_EMAIL,
    bcrypt.hashSync(process.env.ADMIN_PASSWORD, 10),
    'admin'
  );
}

// ---------- Blockchain ----------
const provider = new ethers.JsonRpcProvider(process.env.RPC_URL);

const wallet = new ethers.Wallet(
  process.env.PRIVATE_KEY,
  provider
);

const contract = new ethers.Contract(address, abi, wallet);

const sha256 = (buf) =>
  '0x' + crypto.createHash('sha256').update(buf).digest('hex');

async function checkOnChain(hash) {
  const r = await contract.verifyDocument(hash);

  return {
    exists: r.exists,
    revoked: r.revoked,
    issuer: r.issuer,
    issuedAt: Number(r.issuedAt),
    docId: r.docId
  };
}

// ---------- Authentication Middleware ----------
function auth(roles = []) {
  return (req, res, next) => {
    try {
      const token = (req.headers.authorization || '').split(' ')[1];

      const u = jwt.verify(token, process.env.JWT_SECRET);

      if (roles.length && !roles.includes(u.role)) {
        return res.status(403).json({ error: 'Forbidden' });
      }

      req.user = u;
      next();

    } catch {
      res.status(401).json({ error: 'Please login' });
    }
  };
}

// ---------- Authentication Routes ----------
app.post('/api/auth/register', (req, res) => {
  const { name, email, password } = req.body;

  if (!name || !email || !password || password.length < 6) {
    return res.status(400).json({
      error: 'All fields required (password min 6 chars)'
    });
  }

  try {
    db.prepare(
      'INSERT INTO users(name,email,password) VALUES(?,?,?)'
    ).run(
      name,
      email,
      bcrypt.hashSync(password, 10)
    );

    res.json({
      message: 'Registered. Wait for admin approval.'
    });

  } catch {
    res.status(400).json({
      error: 'Email already exists'
    });
  }
});

app.post('/api/auth/login', (req, res) => {
  const { email, password } = req.body;

  const u = db.prepare(
    'SELECT * FROM users WHERE email=?'
  ).get(email);

  if (!u || !bcrypt.compareSync(password, u.password)) {
    return res.status(401).json({
      error: 'Invalid credentials'
    });
  }

  const token = jwt.sign(
    {
      id: u.id,
      role: u.role,
      name: u.name
    },
    process.env.JWT_SECRET,
    { expiresIn: '2h' }
  );

  res.json({
    token,
    role: u.role,
    name: u.name,
    approved: !!u.approved
  });
});

// ---------- Admin Routes ----------
app.get('/api/admin/issuers', auth(['admin']), (req, res) => {
  res.json(
    db.prepare(
      "SELECT id,name,email,approved FROM users WHERE role='issuer'"
    ).all()
  );
});

app.post('/api/admin/approve/:id', auth(['admin']), (req, res) => {
  db.prepare(
    'UPDATE users SET approved=1 WHERE id=?'
  ).run(req.params.id);

  res.json({ message: 'Issuer approved' });
});

// ---------- Issue Document ----------
app.post(
  '/api/documents/issue',
  auth(['issuer']),
  upload.single('file'),
  async (req, res) => {
    try {
      const u = db.prepare(
        'SELECT approved FROM users WHERE id=?'
      ).get(req.user.id);

      if (!u || !u.approved) {
        return res.status(403).json({
          error: 'Issuer not approved by admin yet'
        });
      }

      if (!req.file) {
        return res.status(400).json({
          error: 'File required'
        });
      }

      const { title, holderName, holderEmail } = req.body;

      const fileBuffer = fs.readFileSync(req.file.path);

      const hash = sha256(fileBuffer);

      const docId =
        'DOC-' + crypto.randomBytes(4).toString('hex').toUpperCase();

      const tx = await contract.issueDocument(hash, docId);

      await tx.wait();

      db.prepare(`
        INSERT INTO documents(
          doc_id,title,holder_name,holder_email,
          hash,tx_hash,issuer_id,file_path
        )
        VALUES(?,?,?,?,?,?,?,?)
      `).run(
        docId,
        title,
        holderName,
        holderEmail,
        hash,
        tx.hash,
        req.user.id,
        req.file.path
      );

      res.json({
        docId,
        hash,
        txHash: tx.hash
      });

    } catch (e) {
      res.status(500).json({
        error: e.reason || e.message
      });
    }
  }
);

// ---------- Issuer Documents ----------
app.get('/api/documents', auth(['issuer']), (req, res) => {
  res.json(
    db.prepare(
      'SELECT * FROM documents WHERE issuer_id=? ORDER BY id DESC'
    ).all(req.user.id)
  );
});

// ---------- Revoke Document ----------
app.post(
  '/api/documents/:docId/revoke',
  auth(['issuer']),
  async (req, res) => {
    try {
      const d = db.prepare(
        'SELECT * FROM documents WHERE doc_id=? AND issuer_id=?'
      ).get(req.params.docId, req.user.id);

      if (!d) {
        return res.status(404).json({
          error: 'Not found'
        });
      }

      const tx = await contract.revokeDocument(d.hash);

      await tx.wait();

      db.prepare(
        'UPDATE documents SET revoked=1 WHERE doc_id=?'
      ).run(d.doc_id);

      res.json({
        message: 'Revoked',
        txHash: tx.hash
      });

    } catch (e) {
      res.status(500).json({
        error: e.reason || e.message
      });
    }
  }
);

// ---------- Verification ----------
function buildResult(chain, meta) {
  let status = 'NOT_FOUND';

  if (chain.exists) {
    status = chain.revoked ? 'REVOKED' : 'AUTHENTIC';
  }

  return {
    status,
    chain,
    meta: meta ? {
      title: meta.title,
      holderName: meta.holder_name,
      txHash: meta.tx_hash
    } : null
  };
}

// Verify using uploaded file
app.post('/api/verify', upload.single('file'), async (req, res) => {
  try {
    if (!req.file) {
      return res.status(400).json({
        error: 'File required'
      });
    }

    const fileBuffer = fs.readFileSync(req.file.path);

    const hash = sha256(fileBuffer);

    const chain = await checkOnChain(hash);

    const meta = db.prepare(
      'SELECT * FROM documents WHERE hash=?'
    ).get(hash);

    res.json({
      hash,
      ...buildResult(chain, meta)
    });

  } catch (e) {
    res.status(500).json({
      error: e.message
    });
  }
});

// Verify using Document ID
app.get('/api/verify/:docId', async (req, res) => {
  try {
    const meta = db.prepare(
      'SELECT * FROM documents WHERE doc_id=?'
    ).get(req.params.docId);

    if (!meta) {
      return res.json({
        status: 'NOT_FOUND'
      });
    }

    const chain = await checkOnChain(meta.hash);

    res.json({
      hash: meta.hash,
      ...buildResult(chain, meta)
    });

  } catch (e) {
    res.status(500).json({
      error: e.message
    });
  }
});

// ---------- QR Code ----------
app.get('/api/qr/:docId', async (req, res) => {
  try {
    const url = `${BASE_URL}/verify.html?id=${encodeURIComponent(req.params.docId)}`;

    const qrBuffer = await QRCode.toBuffer(url, {
      width: 300
    });

    res.type('png').send(qrBuffer);

  } catch (e) {
    res.status(500).json({
      error: e.message
    });
  }
});

// ---------- Start Server ----------
app.listen(PORT, () => {
  console.log(`DocChain server running on port ${PORT}`);
  console.log(`Base URL: ${BASE_URL}`);
});

