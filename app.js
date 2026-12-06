const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const VALID_STATUSES = ['New', 'Contacted', 'In Progress', 'Completed', 'Archived'];
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

const ADMIN_FALLBACK_SALT = '3c20c70de8a01b0a5f45f77b78df2ba6';
const ADMIN_FALLBACK_HASH =
  '5e194d9b02278cf2eaa5d2cf21c5309224732f241d7afc25693d641ffd42b35072607bbe5e47481d3079ad042edd505bd808d1b73f32d281759ea25c135b87c9';

const loginAttempts = new Map();
const RATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS = 15;

const IS_VERCEL = Boolean(process.env.VERCEL || process.env.VERCEL_ENV);
const DATA_DIR = IS_VERCEL
  ? path.join(os.tmpdir(), 'uscanada-data')
  : path.join(__dirname, 'data');
const SUBMISSIONS_FILE = path.join(DATA_DIR, 'submissions.json');
const KV_KEY = 'uscanada:submissions';

let memorySubmissions = [];

function getKvConfig() {
  const url = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL || '';
  const token = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN || '';
  if (!url || !token) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') return null;
    return { url: url.replace(/\/+$/, ''), token };
  } catch {
    return null;
  }
}

async function readFromKv(kv) {
  const res = await fetch(`${kv.url}/get/${encodeURIComponent(KV_KEY)}`, {
    headers: { Authorization: `Bearer ${kv.token}` },
  });
  if (!res.ok) throw new Error(`KV read failed (${res.status})`);
  const data = await res.json();
  if (!data || data.result == null) return [];
  const parsed = typeof data.result === 'string' ? JSON.parse(data.result) : data.result;
  return Array.isArray(parsed) ? parsed : [];
}

async function writeToKv(kv, list) {
  const res = await fetch(kv.url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${kv.token}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify(['SET', KV_KEY, JSON.stringify(list)]),
  });
  if (!res.ok) throw new Error(`KV write failed (${res.status})`);
}

function readFromFile() {
  try {
    if (!fs.existsSync(SUBMISSIONS_FILE)) {
      return [...memorySubmissions];
    }
    const raw = fs.readFileSync(SUBMISSIONS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    if (Array.isArray(parsed)) {
      memorySubmissions = parsed;
      return parsed;
    }
  } catch (err) {
    console.warn('File read fallback to memory:', err.message);
  }
  return [...memorySubmissions];
}

function writeToFile(list) {
  memorySubmissions = list;
  try {
    if (!fs.existsSync(DATA_DIR)) {
      fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    const tmpFile = `${SUBMISSIONS_FILE}.tmp`;
    fs.writeFileSync(tmpFile, JSON.stringify(list, null, 2), 'utf8');
    fs.renameSync(tmpFile, SUBMISSIONS_FILE);
  } catch (err) {
    console.warn('File write skipped (ephemeral memory active):', err.message);
  }
}

async function loadSubmissions() {
  const kv = getKvConfig();
  if (kv) {
    try {
      const list = await readFromKv(kv);
      memorySubmissions = list;
      return list;
    } catch (err) {
      console.warn('KV read error, falling back to file/memory:', err.message);
    }
  }
  return readFromFile();
}

async function saveSubmissions(list) {
  memorySubmissions = list;
  const kv = getKvConfig();
  if (kv) {
    try {
      await writeToKv(kv, list);
      return;
    } catch (err) {
      console.warn('KV write error, falling back to file/memory:', err.message);
    }
  }
  writeToFile(list);
}

function isRateLimited(ip) {
  const now = Date.now();
  const entry = loginAttempts.get(ip);
  if (!entry || now > entry.resetAt) {
    loginAttempts.set(ip, { count: 1, resetAt: now + RATE_WINDOW_MS });
    return false;
  }
  entry.count += 1;
  return entry.count > MAX_ATTEMPTS;
}

function resetRateLimit(ip) {
  loginAttempts.delete(ip);
}

function safeEqualText(a, b) {
  const hA = crypto.createHash('sha256').update(String(a)).digest();
  const hB = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(hA, hB);
}

function verifyPassword(password) {
  return new Promise((resolve, reject) => {
    const envPass = process.env.ADMIN_PASSWORD;
    if (typeof envPass === 'string' && envPass.length > 0) {
      resolve(safeEqualText(password, envPass));
      return;
    }
    crypto.scrypt(String(password), ADMIN_FALLBACK_SALT, 64, (err, derivedKey) => {
      if (err) {
        reject(err);
        return;
      }
      const expectedBuf = Buffer.from(ADMIN_FALLBACK_HASH, 'hex');
      if (derivedKey.length !== expectedBuf.length) {
        resolve(false);
        return;
      }
      resolve(crypto.timingSafeEqual(derivedKey, expectedBuf));
    });
  });
}

function createToken(username) {
  const now = Date.now();
  const payload = Buffer.from(
    JSON.stringify({ sub: username, iat: now, exp: now + TOKEN_TTL_MS }),
    'utf8'
  ).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  return `${payload}.${sig}`;
}

function verifyToken(token) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [payload, sig] = parts;
  const expectedSig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(payload)
    .digest('base64url');
  const sigBuf = Buffer.from(sig, 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (sigBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(sigBuf, expectedBuf)) {
    return null;
  }
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data || typeof data.sub !== 'string' || typeof data.exp !== 'number') return null;
    if (Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function requireAdmin(req, res, next) {
  const auth = req.headers.authorization || '';
  if (!auth.startsWith('Bearer ')) {
    return res.status(401).json({ error: 'Authentication required' });
  }
  const token = auth.slice(7).trim();
  const session = verifyToken(token);
  if (!session) {
    return res.status(401).json({ error: 'Invalid or expired session' });
  }
  req.admin = session;
  next();
}

function cleanText(val, maxLen) {
  if (typeof val !== 'string') return '';
  return val.trim().slice(0, maxLen);
}

function applySecurityMiddleware(app) {
  app.set('trust proxy', 1);
  app.disable('x-powered-by');
  app.use((req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'same-origin');
    next();
  });
  app.use(express.json({ limit: '32kb' }));
}

function createApiRouter() {
  const router = express.Router();

  router.get('/health', (req, res) => {
    res.json({ ok: true });
  });

  router.post('/submissions', async (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const name = cleanText(body.name, 120);
    const contact = cleanText(body.contact, 160);
    const service = cleanText(body.service, 80);
    const packageName = cleanText(body.packageName, 100);
    const details = cleanText(body.details, 2000);

    if (!name || !contact) {
      return res.status(400).json({ error: 'Name and email or phone are required.' });
    }

    const normalizedService =
      service && service !== 'Service you need' ? service : 'General Inquiry';

    const entry = {
      id: crypto.randomUUID(),
      name,
      contact,
      service: normalizedService,
      packageName: packageName || 'Not specified',
      details,
      status: 'New',
      createdAt: new Date().toISOString(),
    };

    try {
      const list = await loadSubmissions();
      list.unshift(entry);
      await saveSubmissions(list);
      res.status(201).json({ ok: true, id: entry.id });
    } catch (err) {
      console.error('Failed to save submission:', err.message);
      res.status(500).json({ error: 'Unable to save submission right now.' });
    }
  });

  router.post('/admin/login', async (req, res) => {
    const ip = req.ip || 'unknown';
    if (isRateLimited(ip)) {
      return res.status(429).json({ error: 'Too many login attempts. Please wait a few minutes.' });
    }

    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const username = cleanText(body.username, 80);
    const password = typeof body.password === 'string' ? body.password.slice(0, 160) : '';

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required.' });
    }

    const expectedUsername = process.env.ADMIN_USERNAME || 'admin';
    const usernameOk = safeEqualText(username, expectedUsername);

    let passwordOk = false;
    try {
      passwordOk = await verifyPassword(password);
    } catch (err) {
      console.error('Auth verification error:', err.message);
      return res.status(500).json({ error: 'Authentication service error.' });
    }

    if (!usernameOk || !passwordOk) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }

    resetRateLimit(ip);
    const token = createToken(expectedUsername);
    res.json({ ok: true, token, username: expectedUsername });
  });

  router.get('/admin/me', requireAdmin, (req, res) => {
    res.json({ ok: true, username: req.admin.sub });
  });

  router.get('/admin/submissions', requireAdmin, async (req, res) => {
    try {
      const raw = await loadSubmissions();
      const list = [...raw].sort(
        (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
      );
      const summary = {
        total: list.length,
        newCount: list.filter((s) => s.status === 'New').length,
        packageCount: list.filter((s) => s.packageName && s.packageName !== 'Not specified').length,
        completedCount: list.filter((s) => s.status === 'Completed').length,
      };
      res.json({ ok: true, submissions: list, summary });
    } catch (err) {
      console.error('Failed to load submissions:', err.message);
      res.status(500).json({ error: 'Unable to load submissions.' });
    }
  });

  router.patch('/admin/submissions/:id', requireAdmin, async (req, res) => {
    const id = String(req.params.id || '');
    const status = cleanText(req.body && req.body.status, 40);
    if (!VALID_STATUSES.includes(status)) {
      return res.status(400).json({ error: 'Invalid status value.' });
    }

    try {
      const list = await loadSubmissions();
      const item = list.find((s) => s.id === id);
      if (!item) {
        return res.status(404).json({ error: 'Submission not found.' });
      }
      item.status = status;
      item.updatedAt = new Date().toISOString();
      await saveSubmissions(list);
      res.json({ ok: true, submission: item });
    } catch (err) {
      console.error('Failed to update submission:', err.message);
      res.status(500).json({ error: 'Failed to update submission.' });
    }
  });

  router.delete('/admin/submissions/:id', requireAdmin, async (req, res) => {
    const id = String(req.params.id || '');
    try {
      const list = await loadSubmissions();
      const idx = list.findIndex((s) => s.id === id);
      if (idx === -1) {
        return res.status(404).json({ error: 'Submission not found.' });
      }
      list.splice(idx, 1);
      await saveSubmissions(list);
      res.json({ ok: true });
    } catch (err) {
      console.error('Failed to delete submission:', err.message);
      res.status(500).json({ error: 'Failed to delete submission.' });
    }
  });

  return router;
}

module.exports = {
  applySecurityMiddleware,
  createApiRouter,
};
