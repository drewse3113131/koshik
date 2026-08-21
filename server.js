const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const cors = require('cors');

const app = express();

app.use(cors({
  origin: 'https://drewse3113131.github.io',
  credentials: true
}));

app.use(express.json());

const DB_FILE = 'keys.json';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'klukva_admin_2024_x7K9mP2qR5';
const KEY_CHARS = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'; // без похожих 0/O/I/l

function loadKeys() {
  if (!fs.existsSync(DB_FILE)) return {};
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function saveKeys(keys) {
  fs.writeFileSync(DB_FILE, JSON.stringify(keys, null, 2));
}

// Генерация 9-символьного ключа: KLK-XXXX-XXX
function genKey() {
  let key = 'KLK-';
  for (let i = 0; i < 8; i++) {
    key += KEY_CHARS[Math.floor(Math.random() * KEY_CHARS.length)];
    if (i === 3) key += '-';
  }
  return key;
}

function auth(req, res) {
  const token = req.headers['x-admin-token'];
  if (token !== ADMIN_TOKEN) {
    res.status(401).json({ error: 'unauthorized' });
    return false;
  }
  return true;
}

app.post('/api/admin/key', (req, res) => {
  if (!auth(req, res)) return;
  const { days = 30, note = '' } = req.body;
  
  let key;
  const keys = loadKeys();
  // гарантируем уникальность
  do { key = genKey(); } while (keys[key]);
  
  const expires = Date.now() + days * 86400000;
  keys[key] = { created: Date.now(), expires, days, note, used: false };
  saveKeys(keys);
  res.json({ key });
});

app.get('/api/admin/keys', (req, res) => {
  if (!auth(req, res)) return;
  const keys = loadKeys();
  // добавляем вычисленные поля для фронтенда
  const out = {};
  for (const [k, v] of Object.entries(keys)) {
    out[k] = { ...v, expired: Date.now() > v.expires };
  }
  res.json(out);
});

app.delete('/api/admin/key/:key', (req, res) => {
  if (!auth(req, res)) return;
  const keys = loadKeys();
  delete keys[req.params.key];
  saveKeys(keys);
  res.json({ ok: true });
});

app.post('/api/validate', (req, res) => {
  const { key, hwid } = req.body;
  const keys = loadKeys();
  const record = keys[key];
  
  if (!record) {
    return res.json({ valid: false, reason: 'not_found' });
  }
  if (Date.now() > record.expires) {
    return res.json({ valid: false, reason: 'expired' });
  }
  if (record.used && record.hwid !== hwid) {
    return res.json({ valid: false, reason: 'hwid_mismatch' });
  }
  
  if (!record.used) {
    record.used = true;
    record.hwid = hwid;
    record.first_used = Date.now();
    saveKeys(keys);
  }
  
  res.json({ 
    valid: true, 
    expires: record.expires, 
    note: record.note,
    days_left: Math.ceil((record.expires - Date.now()) / 86400000)
  });
});

app.get('/health', (req, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 10000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
