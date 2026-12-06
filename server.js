const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';

app.set('trust proxy', 1);
app.disable('x-powered-by');

app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});

app.use(express.json({ limit: '32kb' }));

const DATA_DIR = path.join(__dirname, 'data');
const SUBMISSIONS_FILE = path.join(DATA_DIR, 'submissions.json');
const VALID_STATUSES = ['New', 'Contacted', 'In Progress', 'Completed', 'Archived'];

const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

const ADMIN_FALLBACK_SALT = '3c20c70de8a01b0a5f45f77b78df2ba6';
const ADMIN_FALLBACK_HASH =
  '5e194d9b02278cf2eaa5d2cf21c5309224732f241d7afc25693d641ffd42b35072607bbe5e47481d3079ad042edd505bd808d1b73f32d281759ea25c135b87c9';

const loginAttempts = new Map();
const RATE_WINDOW_MS = 5 * 60 * 1000;
const MAX_ATTEMPTS = 15;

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

function ensureStore() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!fs.existsSync(SUBMISSIONS_FILE)) {
    fs.writeFileSync(SUBMISSIONS_FILE, '[]', 'utf8');
  }
}

function loadSubmissions() {
  try {
    ensureStore();
    const raw = fs.readFileSync(SUBMISSIONS_FILE, 'utf8');
    const parsed = JSON.parse(raw);
    return Array.isArray(parsed) ? parsed : [];
  } catch (err) {
    console.error('Failed to read submissions file:', err.message);
    return [];
  }
}

let submissions = loadSubmissions();

function saveSubmissions() {
  ensureStore();
  const tmpFile = `${SUBMISSIONS_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(submissions, null, 2), 'utf8');
  fs.renameSync(tmpFile, SUBMISSIONS_FILE);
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

app.post('/api/submissions', (req, res) => {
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

  submissions.unshift(entry);
  try {
    saveSubmissions();
  } catch (err) {
    console.error('Failed to persist submission:', err.message);
    return res.status(500).json({ error: 'Unable to save submission right now.' });
  }

  res.status(201).json({ ok: true, id: entry.id });
});

app.post('/api/admin/login', async (req, res) => {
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

app.get('/api/admin/me', requireAdmin, (req, res) => {
  res.json({ ok: true, username: req.admin.sub });
});

app.get('/api/admin/submissions', requireAdmin, (req, res) => {
  const list = [...submissions].sort(
    (a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime()
  );
  const summary = {
    total: list.length,
    newCount: list.filter((s) => s.status === 'New').length,
    packageCount: list.filter((s) => s.packageName && s.packageName !== 'Not specified').length,
    completedCount: list.filter((s) => s.status === 'Completed').length,
  };
  res.json({ ok: true, submissions: list, summary });
});

app.patch('/api/admin/submissions/:id', requireAdmin, (req, res) => {
  const id = String(req.params.id || '');
  const status = cleanText(req.body && req.body.status, 40);
  if (!VALID_STATUSES.includes(status)) {
    return res.status(400).json({ error: 'Invalid status value.' });
  }

  const item = submissions.find((s) => s.id === id);
  if (!item) {
    return res.status(404).json({ error: 'Submission not found.' });
  }

  item.status = status;
  item.updatedAt = new Date().toISOString();
  try {
    saveSubmissions();
  } catch (err) {
    console.error('Failed to update submission:', err.message);
    return res.status(500).json({ error: 'Failed to update submission.' });
  }

  res.json({ ok: true, submission: item });
});

app.delete('/api/admin/submissions/:id', requireAdmin, (req, res) => {
  const id = String(req.params.id || '');
  const idx = submissions.findIndex((s) => s.id === id);
  if (idx === -1) {
    return res.status(404).json({ error: 'Submission not found.' });
  }

  submissions.splice(idx, 1);
  try {
    saveSubmissions();
  } catch (err) {
    console.error('Failed to delete submission:', err.message);
    return res.status(500).json({ error: 'Failed to delete submission.' });
  }

  res.json({ ok: true });
});

app.get(['/admin', '/admin/'], (req, res) => {
  res.sendFile(path.join(__dirname, 'admin.html'));
});

app.get(['/', '/index.html'], (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.use((req, res) => {
  if (req.path.startsWith('/api/')) {
    return res.status(404).json({ error: 'API endpoint not found.' });
  }
  res.status(404).sendFile(path.join(__dirname, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`Server listening on http://${HOST}:${PORT}`);
});
