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
const SECRET = 'замени-на-случайную-строку-32-символа-хотя-бы';
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'klukva_admin_2024_x7K9mP2qR5';

function loadKeys() {
  if (!fs.existsSync(DB_FILE)) return {};
  return JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
}

function saveKeys(keys) {
  fs.writeFileSync(DB_FILE, JSON.stringify(keys, null, 2));
}

// Формат: KLK-{expires}-{note}-{sig} (4 части через дефис)
function genKey(days = 30, note = '') {
  const expires = Date.now() + days * 86400000;
  const safeNote = note.replace(/-/g, '_'); // дефисы в заметке заменяем
  const payload = `${expires}-${safeNote}`;
  const sig = crypto.createHmac('sha256', SECRET).update(payload).digest('hex').slice(0, 16);
  return `KLK-${payload}-${sig}`;
}

function verifyKey(key) {
  if (!key || !key.startsWith('KLK-')) return { valid: false };
  const parts = key.split('-');
  // KLK - expires - note - sig = 4 части
  if (parts.length !== 4) return { valid: false };

  const expires = parseInt(parts[1], 10);
  const note = parts[2].replace(/_/g, '-'); // восстанавливаем дефисы
  const sig = parts[3];
  const payload = `${expires}-${parts[2]}`;
  const expected = crypto.createHmac('sha256', SECRET).update(payload).digest('hex').slice(0, 16);

  if (sig !== expected) return { valid: false };
  if (Date.now() > expires) return { valid: false, expired: true };

  return { valid: true, expires, note };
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
  const key = genKey(days, note);
  const keys = loadKeys();
  keys[key] = { created: Date.now(), days, note, used: false };
  saveKeys(keys);
  res.json({ key });
});

app.get('/api/admin/keys', (req, res) => {
  if (!auth(req, res)) return;
  res.json(loadKeys());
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
  const result = verifyKey(key);
  if (!result.valid) {
    return res.json({ valid: false, reason: result.expired ? 'expired' : 'invalid' });
  }

  const keys = loadKeys();
  if (keys[key] && keys[key].used && keys[key].hwid !== hwid) {
    return res.json({ valid: false, reason: 'hwid_mismatch' });
  }

  if (keys[key] && !keys[key].used) {
    keys[key].used = true;
    keys[key].hwid = hwid;
    keys[key].first_used = Date.now();
    saveKeys(keys);
  }

  res.json({ valid: true, expires: result.expires, note: result.note });
});

app.get('/health', (req, res) => res.json({ ok: true }));

const PORT = process.env.PORT || 10000;
app.listen(PORT, () => console.log(`Server running on port ${PORT}`));
