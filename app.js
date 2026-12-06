const express = require('express');
const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Pool } = require('pg');

const VALID_STATUSES = ['New', 'Contacted', 'In Progress', 'Completed', 'Archived'];
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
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
let pgPool = null;
let pgSchemaPromise = null;

function getPgPool() {
  const connStr = process.env.DATABASE_URL || process.env.POSTGRES_URL || '';
  if (!connStr || connStr.includes('[YOUR-DATABASE-PASSWORD]')) return null;
  if (!pgPool) {
    const isLocal = connStr.includes('localhost') || connStr.includes('127.0.0.1');
    pgPool = new Pool({
      connectionString: connStr,
      max: 5,
      connectionTimeoutMillis: 10000,
      ssl: isLocal ? false : { rejectUnauthorized: false },
    });
    pgPool.on('error', (err) => {
      console.error('Unexpected PostgreSQL pool error:', err.message);
    });
  }
  return pgPool;
}

async function ensurePgTable(pool) {
  if (!pgSchemaPromise) {
    pgSchemaPromise = (async () => {
      await pool.query(`
        create table if not exists public.submissions (
          id uuid primary key default gen_random_uuid(),
          name text not null,
          contact text not null,
          service text not null default 'General Inquiry',
          package_name text not null default 'Not specified',
          details text not null default '',
          status text not null default 'New' check (status in ('New', 'Contacted', 'In Progress', 'Completed', 'Archived')),
          created_at timestamptz not null default now(),
          updated_at timestamptz
        );
      `);
      await pool.query(`
        create index if not exists submissions_created_at_idx on public.submissions (created_at desc);
      `);
      await pool.query(`
        alter table public.submissions enable row level security;
      `);
    })().catch((err) => {
      pgSchemaPromise = null;
      throw err;
    });
  }
  return pgSchemaPromise;
}

function getSupabaseConfig() {
  const url = process.env.SUPABASE_URL || process.env.NEXT_PUBLIC_SUPABASE_URL || '';
  const key = process.env.SUPABASE_SECRET_KEY || process.env.SUPABASE_SERVICE_ROLE_KEY || '';
  if (!url || !key) return null;
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'https:') return null;
    return { url: url.replace(/\/+$/, ''), key };
  } catch {
    return null;
  }
}

function mapDbRow(row) {
  return {
    id: row.id,
    name: row.name,
    contact: row.contact,
    service: row.service || 'General Inquiry',
    packageName: row.package_name || 'Not specified',
    details: row.details || '',
    status: row.status || 'New',
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : row.created_at,
    updatedAt: row.updated_at instanceof Date ? row.updated_at.toISOString() : (row.updated_at || undefined),
  };
}

async function supabaseFetch(sb, endpoint, options = {}) {
  const headers = Object.assign(
    {
      apikey: sb.key,
      Authorization: `Bearer ${sb.key}`,
      'Content-Type': 'application/json',
    },
    options.headers || {}
  );
  const res = await fetch(`${sb.url}/rest/v1/${endpoint}`, Object.assign({}, options, { headers }));
  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw new Error(`Supabase error (${res.status}): ${text.slice(0, 200)}`);
  }
  if (res.status === 204) return null;
  const raw = await res.text();
  return raw ? JSON.parse(raw) : null;
}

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

async function listSubmissions() {
  const pool = getPgPool();
  if (pool) {
    try {
      await ensurePgTable(pool);
      const result = await pool.query(
        'select id, name, contact, service, package_name, details, status, created_at, updated_at from public.submissions order by created_at desc'
      );
      return result.rows.map(mapDbRow);
    } catch (err) {
      console.warn('PostgreSQL query error:', err.message);
      if (!getSupabaseConfig()) throw err;
    }
  }

  const sb = getSupabaseConfig();
  if (sb) {
    const rows = await supabaseFetch(sb, 'submissions?select=*&order=created_at.desc');
    return Array.isArray(rows) ? rows.map(mapDbRow) : [];
  }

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

async function createSubmission(entry) {
  const pool = getPgPool();
  if (pool) {
    try {
      await ensurePgTable(pool);
      const result = await pool.query(
        `insert into public.submissions (id, name, contact, service, package_name, details, status, created_at)
         values ($1, $2, $3, $4, $5, $6, $7, $8)
         returning id, name, contact, service, package_name, details, status, created_at, updated_at`,
        [
          entry.id,
          entry.name,
          entry.contact,
          entry.service,
          entry.packageName,
          entry.details,
          entry.status,
          entry.createdAt,
        ]
      );
      return result.rows[0] ? mapDbRow(result.rows[0]) : entry;
    } catch (err) {
      console.warn('PostgreSQL insert error:', err.message);
      if (!getSupabaseConfig()) throw err;
    }
  }

  const sb = getSupabaseConfig();
  if (sb) {
    const rows = await supabaseFetch(sb, 'submissions', {
      method: 'POST',
      headers: { Prefer: 'return=representation' },
      body: JSON.stringify({
        id: entry.id,
        name: entry.name,
        contact: entry.contact,
        service: entry.service,
        package_name: entry.packageName,
        details: entry.details,
        status: entry.status,
        created_at: entry.createdAt,
      }),
    });
    return Array.isArray(rows) && rows[0] ? mapDbRow(rows[0]) : entry;
  }

  const list = await listSubmissions();
  list.unshift(entry);
  await saveFallbackList(list);
  return entry;
}

async function updateSubmissionStatus(id, status) {
  const pool = getPgPool();
  if (pool) {
    if (!UUID_RE.test(id)) return null;
    try {
      await ensurePgTable(pool);
      const result = await pool.query(
        `update public.submissions
         set status = $1, updated_at = now()
         where id = $2
         returning id, name, contact, service, package_name, details, status, created_at, updated_at`,
        [status, id]
      );
      return result.rows[0] ? mapDbRow(result.rows[0]) : null;
    } catch (err) {
      console.warn('PostgreSQL update error:', err.message);
      if (!getSupabaseConfig()) throw err;
    }
  }

  const sb = getSupabaseConfig();
  if (sb) {
    if (!UUID_RE.test(id)) return null;
    const rows = await supabaseFetch(sb, `submissions?id=eq.${encodeURIComponent(id)}`, {
      method: 'PATCH',
      headers: { Prefer: 'return=representation' },
      body: JSON.stringify({
        status,
        updated_at: new Date().toISOString(),
      }),
    });
    return Array.isArray(rows) && rows[0] ? mapDbRow(rows[0]) : null;
  }

  const list = await listSubmissions();
  const item = list.find((s) => s.id === id);
  if (!item) return null;
  item.status = status;
  item.updatedAt = new Date().toISOString();
  await saveFallbackList(list);
  return item;
}

async function deleteSubmissionById(id) {
  const pool = getPgPool();
  if (pool) {
    if (!UUID_RE.test(id)) return false;
    try {
      await ensurePgTable(pool);
      const result = await pool.query(
        'delete from public.submissions where id = $1 returning id',
        [id]
      );
      return result.rowCount > 0;
    } catch (err) {
      console.warn('PostgreSQL delete error:', err.message);
      if (!getSupabaseConfig()) throw err;
    }
  }

  const sb = getSupabaseConfig();
  if (sb) {
    if (!UUID_RE.test(id)) return false;
    const rows = await supabaseFetch(sb, `submissions?id=eq.${encodeURIComponent(id)}`, {
      method: 'DELETE',
      headers: { Prefer: 'return=representation' },
    });
    return Array.isArray(rows) && rows.length > 0;
  }

  const list = await listSubmissions();
  const idx = list.findIndex((s) => s.id === id);
  if (idx === -1) return false;
  list.splice(idx, 1);
  await saveFallbackList(list);
  return true;
}

async function saveFallbackList(list) {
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
      const saved = await createSubmission(entry);
      res.status(201).json({ ok: true, id: saved.id });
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
      const raw = await listSubmissions();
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
      const updated = await updateSubmissionStatus(id, status);
      if (!updated) {
        return res.status(404).json({ error: 'Submission not found.' });
      }
      res.json({ ok: true, submission: updated });
    } catch (err) {
      console.error('Failed to update submission:', err.message);
      res.status(500).json({ error: 'Failed to update submission.' });
    }
  });

  router.delete('/admin/submissions/:id', requireAdmin, async (req, res) => {
    const id = String(req.params.id || '');
    try {
      const deleted = await deleteSubmissionById(id);
      if (!deleted) {
        return res.status(404).json({ error: 'Submission not found.' });
      }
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
