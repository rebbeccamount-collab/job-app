// server.js — complete secure login app in one file (Railway + Postgres).
// Pages are served from here, so there are no other files to upload except
// package.json. Set your environment variables in the Railway dashboard.

const express = require('express');
const session = require('express-session');
const pgSession = require('connect-pg-simple')(session);
const rateLimit = require('express-rate-limit');
const helmet = require('helmet');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { Pool } = require('pg');

const app = express();
const PORT = process.env.PORT || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';
const APP_URL = process.env.APP_URL || 'http://localhost:' + PORT;
const sha256 = (s) => crypto.createHash('sha256').update(s).digest('hex');
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;

// ---------------------------------------------------------------------------
// Database (Postgres)
// ---------------------------------------------------------------------------
const pool = new Pool({
  connectionString: process.env.DATABASE_URL,
  ssl: process.env.DATABASE_SSL === 'true' ? { rejectUnauthorized: false } : false,
});

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id SERIAL PRIMARY KEY,
      email TEXT UNIQUE NOT NULL,
      password_hash TEXT NOT NULL,
      full_name TEXT NOT NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT now()
    );`);
  await pool.query(`
    CREATE TABLE IF NOT EXISTS password_resets (
      id SERIAL PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      token_hash TEXT NOT NULL,
      expires_at TIMESTAMPTZ NOT NULL
    );`);
}

// ---------------------------------------------------------------------------
// Email (prints link to logs if SMTP isn't configured)
// ---------------------------------------------------------------------------
async function sendResetEmail(toEmail, resetUrl) {
  if (!process.env.SMTP_HOST) {
    console.log('\n---- PASSWORD RESET (no SMTP configured) ----');
    console.log('  To:   ' + toEmail);
    console.log('  Link: ' + resetUrl);
    console.log('---------------------------------------------\n');
    return;
  }
  const nodemailer = require('nodemailer');
  const transport = nodemailer.createTransport({
    host: process.env.SMTP_HOST,
    port: Number(process.env.SMTP_PORT) || 587,
    secure: Number(process.env.SMTP_PORT) === 465,
    auth: process.env.SMTP_USER ? { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS } : undefined,
  });
  await transport.sendMail({
    from: process.env.MAIL_FROM || 'no-reply@example.com',
    to: toEmail,
    subject: 'Reset your password',
    text: 'Reset your password using this link (expires in 1 hour):\n\n' + resetUrl +
          '\n\nIf you did not request this, ignore this email.',
  });
}

// ---------------------------------------------------------------------------
// Middleware
// ---------------------------------------------------------------------------
if (IS_PROD) app.set('trust proxy', 1);
app.use(helmet());
app.use(express.urlencoded({ extended: false }));
app.use(express.json());

if (!process.env.SESSION_SECRET) {
  console.warn('WARNING: SESSION_SECRET not set. Set a long random value in Railway Variables.');
}
app.use(session({
  store: new pgSession({ pool, createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET || 'dev-only-insecure-secret-change-me',
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, secure: IS_PROD, sameSite: 'lax', maxAge: 1000 * 60 * 60 * 8 },
}));

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many attempts. Please try again in a few minutes.' },
});

function requireAuth(req, res, next) {
  if (req.session.userId) return next();
  return res.status(401).json({ error: 'Not authenticated' });
}

// ---------------------------------------------------------------------------
// HTML pages (shared shell + per-page body)
// ---------------------------------------------------------------------------
const STYLE =
  ':root{--bg:#0f172a;--card:#1e293b;--ink:#e2e8f0;--muted:#94a3b8;--brand:#3b82f6;--err:#f87171}' +
  '*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;' +
  'font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink);padding:1rem}' +
  '.card{width:100%;max-width:380px;background:var(--card);padding:2rem;border-radius:14px;box-shadow:0 10px 40px rgba(0,0,0,.4)}' +
  'h1{margin:0 0 .25rem;font-size:1.4rem}p.sub{margin:0 0 1.25rem;color:var(--muted);font-size:.9rem}' +
  'label{display:block;font-size:.8rem;color:var(--muted);margin:1rem 0 .35rem}' +
  'input{width:100%;padding:.7rem .8rem;border-radius:8px;border:1px solid #334155;background:#0b1220;color:var(--ink);font-size:1rem}' +
  'input:focus{outline:2px solid var(--brand);border-color:var(--brand)}' +
  'button{width:100%;margin-top:1.5rem;padding:.8rem;border:0;border-radius:8px;background:var(--brand);color:#fff;font-size:1rem;font-weight:600;cursor:pointer}' +
  'button:disabled{opacity:.6;cursor:default}.hint{font-size:.75rem;color:var(--muted);margin-top:.35rem}' +
  '.msg{margin-top:1rem;font-size:.85rem;min-height:1.2em}.msg.error{color:var(--err)}.msg.ok{color:#4ade80}' +
  '.foot{margin-top:1rem;font-size:.85rem;color:var(--muted);text-align:center}.foot a{color:var(--brand);text-decoration:none}';

function page(title, inner) {
  return '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"/>' +
    '<meta name="viewport" content="width=device-width, initial-scale=1.0"/>' +
    '<title>' + title + '</title><style>' + STYLE + '</style></head><body>' + inner + '</body></html>';
}

// Small client-side form poster, shared by the pages.
const POSTER =
  'function post(url,body,ok){var m=document.getElementById("msg"),b=document.getElementById("submit");' +
  'm.className="msg";m.textContent="";b.disabled=true;' +
  'fetch(url,{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify(body)})' +
  '.then(function(r){return r.json().then(function(d){return{ok:r.ok,d:d}})})' +
  '.then(function(x){if(x.ok){ok(x.d)}else{m.className="msg error";m.textContent=(x.d&&x.d.error)||"Something went wrong.";b.disabled=false}})' +
  '.catch(function(){m.className="msg error";m.textContent="Network error. Please try again.";b.disabled=false})}';

const LOGIN_PAGE = page('Sign in',
  '<form class="card" id="form">' +
  '<h1>Welcome back</h1><p class="sub">Sign in to your account</p>' +
  '<label for="email">Email</label><input id="email" type="email" autocomplete="email" required/>' +
  '<label for="password">Password</label><input id="password" type="password" autocomplete="current-password" required/>' +
  '<button type="submit" id="submit">Sign in</button><div class="msg" id="msg" role="status" aria-live="polite"></div>' +
  '<p class="foot"><a href="/forgot">Forgot password?</a></p>' +
  '<p class="foot">No account? <a href="/register">Create one</a></p></form>' +
  '<script>' + POSTER +
  'document.getElementById("form").addEventListener("submit",function(e){e.preventDefault();' +
  'post("/api/login",{email:email.value,password:password.value},function(){' +
  'var m=document.getElementById("msg");m.className="msg ok";m.textContent="Signed in. Redirecting...";' +
  'window.location.href="/dashboard"})});</script>');

const REGISTER_PAGE = page('Create account',
  '<form class="card" id="form">' +
  '<h1>Create your account</h1><p class="sub">Apply and track your job applications</p>' +
  '<label for="fullName">Full name</label><input id="fullName" type="text" autocomplete="name" required/>' +
  '<label for="email">Email</label><input id="email" type="email" autocomplete="email" required/>' +
  '<label for="password">Password</label><input id="password" type="password" autocomplete="new-password" minlength="10" required/>' +
  '<div class="hint">At least 10 characters.</div>' +
  '<button type="submit" id="submit">Create account</button><div class="msg" id="msg" role="status" aria-live="polite"></div>' +
  '<p class="foot">Already have an account? <a href="/login">Sign in</a></p></form>' +
  '<script>' + POSTER +
  'document.getElementById("form").addEventListener("submit",function(e){e.preventDefault();' +
  'post("/api/register",{fullName:fullName.value,email:email.value,password:password.value},function(){' +
  'var m=document.getElementById("msg");m.className="msg ok";m.textContent="Account created. Redirecting...";' +
  'window.location.href="/dashboard"})});</script>');

const FORGOT_PAGE = page('Forgot password',
  '<form class="card" id="form">' +
  '<h1>Forgot password?</h1><p class="sub">Enter your email and we will send a reset link.</p>' +
  '<label for="email">Email</label><input id="email" type="email" autocomplete="email" required/>' +
  '<button type="submit" id="submit">Send reset link</button><div class="msg" id="msg" role="status" aria-live="polite"></div>' +
  '<p class="foot"><a href="/login">Back to sign in</a></p></form>' +
  '<script>' + POSTER +
  'document.getElementById("form").addEventListener("submit",function(e){e.preventDefault();' +
  'post("/api/forgot-password",{email:email.value},function(){' +
  'var m=document.getElementById("msg");m.className="msg ok";' +
  'm.textContent="If that email is registered, a reset link is on its way."})});</script>');

const RESET_PAGE = page('Reset password',
  '<form class="card" id="form">' +
  '<h1>Set a new password</h1><p class="sub">Choose a new password for your account.</p>' +
  '<label for="password">New password</label><input id="password" type="password" autocomplete="new-password" minlength="10" required/>' +
  '<div class="hint">At least 10 characters.</div>' +
  '<button type="submit" id="submit">Update password</button><div class="msg" id="msg" role="status" aria-live="polite"></div>' +
  '<p class="foot"><a href="/login">Back to sign in</a></p></form>' +
  '<script>' + POSTER +
  'var token=new URLSearchParams(window.location.search).get("token");' +
  'if(!token){var m=document.getElementById("msg");m.className="msg error";' +
  'm.textContent="Missing reset token. Use the link from your email.";document.getElementById("submit").disabled=true}' +
  'document.getElementById("form").addEventListener("submit",function(e){e.preventDefault();' +
  'post("/api/reset-password",{token:token,password:password.value},function(){' +
  'var m=document.getElementById("msg");m.className="msg ok";m.textContent="Password updated. Redirecting...";' +
  'setTimeout(function(){window.location.href="/login"},1500)})});</script>');

const DASHBOARD_PAGE = page('Dashboard',
  '<div class="card"><h1>Your dashboard</h1><div id="content" class="foot" style="text-align:left">Loading...</div>' +
  '<button id="logout" style="background:#334155">Log out</button></div>' +
  '<script>' +
  'fetch("/api/me").then(function(r){if(!r.ok){window.location.href="/login";return}return r.json()})' +
  '.then(function(x){if(!x)return;var c=document.getElementById("content");' +
  'c.innerHTML="Signed in as <b style=\\"color:#e2e8f0\\">"+x.user.full_name+"</b><br>"+x.user.email+"<br>Member since "+x.user.created_at})' +
  '.catch(function(){window.location.href="/login"});' +
  'document.getElementById("logout").addEventListener("click",function(){' +
  'fetch("/api/logout",{method:"POST"}).then(function(){window.location.href="/login"})});</script>');

// ---------------------------------------------------------------------------
// Page routes
// ---------------------------------------------------------------------------
app.get('/', (req, res) => res.redirect('/login'));
app.get('/login', (req, res) => res.type('html').send(LOGIN_PAGE));
app.get('/register', (req, res) => res.type('html').send(REGISTER_PAGE));
app.get('/forgot', (req, res) => res.type('html').send(FORGOT_PAGE));
app.get('/reset', (req, res) => res.type('html').send(RESET_PAGE));
app.get('/dashboard', (req, res) => res.type('html').send(DASHBOARD_PAGE));

// ---------------------------------------------------------------------------
// API routes
// ---------------------------------------------------------------------------
app.post('/api/register', authLimiter, async (req, res) => {
  const { email, password, fullName } = req.body;
  if (!email || !password || !fullName) return res.status(400).json({ error: 'Name, email and password are required.' });
  if (!EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email address.' });
  if (password.length < 10) return res.status(400).json({ error: 'Password must be at least 10 characters.' });
  try {
    const existing = await pool.query('SELECT 1 FROM users WHERE email=$1', [email.toLowerCase().trim()]);
    if (existing.rowCount) return res.status(409).json({ error: 'Could not create account with those details.' });
    const passwordHash = await bcrypt.hash(password, 12);
    const { rows } = await pool.query(
      'INSERT INTO users (email, password_hash, full_name) VALUES ($1,$2,$3) RETURNING id',
      [email.toLowerCase().trim(), passwordHash, fullName.trim()]
    );
    req.session.userId = rows[0].id;
    return res.status(201).json({ ok: true });
  } catch (err) {
    console.error('register error:', err);
    return res.status(500).json({ error: 'Something went wrong. Please try again.' });
  }
});

app.post('/api/login', authLimiter, async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password are required.' });
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE email=$1', [email.toLowerCase().trim()]);
    const user = rows[0];
    const hash = user ? user.password_hash : '$2b$12$'.padEnd(60, '.');
    const match = await bcrypt.compare(password, hash);
    if (!user || !match) return res.status(401).json({ error: 'Invalid email or password.' });
    req.session.regenerate((err) => {
      if (err) { console.error('regenerate error:', err); return res.status(500).json({ error: 'Something went wrong.' }); }
      req.session.userId = user.id;
      return res.json({ ok: true });
    });
  } catch (err) {
    console.error('login error:', err);
    return res.status(500).json({ error: 'Something went wrong. Please try again.' });
  }
});

app.post('/api/forgot-password', authLimiter, async (req, res) => {
  const { email } = req.body;
  if (!email || !EMAIL_RE.test(email)) return res.status(400).json({ error: 'Please enter a valid email address.' });
  try {
    const { rows } = await pool.query('SELECT * FROM users WHERE email=$1', [email.toLowerCase().trim()]);
    const user = rows[0];
    if (user) {
      const token = crypto.randomBytes(32).toString('hex');
      const tokenHash = sha256(token);
      const expiresAt = new Date(Date.now() + 60 * 60 * 1000);
      await pool.query('DELETE FROM password_resets WHERE user_id=$1', [user.id]);
      await pool.query('INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES ($1,$2,$3)',
        [user.id, tokenHash, expiresAt]);
      await sendResetEmail(user.email, APP_URL + '/reset?token=' + token);
    }
    return res.json({ ok: true }); // same response regardless, so emails aren't revealed
  } catch (err) {
    console.error('forgot-password error:', err);
    return res.status(500).json({ error: 'Something went wrong. Please try again.' });
  }
});

app.post('/api/reset-password', authLimiter, async (req, res) => {
  const { token, password } = req.body;
  if (!token || !password) return res.status(400).json({ error: 'Missing token or password.' });
  if (password.length < 10) return res.status(400).json({ error: 'Password must be at least 10 characters.' });
  try {
    const { rows } = await pool.query(
      'SELECT * FROM password_resets WHERE token_hash=$1 AND expires_at > now()', [sha256(token)]);
    const record = rows[0];
    if (!record) return res.status(400).json({ error: 'This reset link is invalid or has expired.' });
    const passwordHash = await bcrypt.hash(password, 12);
    await pool.query('UPDATE users SET password_hash=$1 WHERE id=$2', [passwordHash, record.user_id]);
    await pool.query('DELETE FROM password_resets WHERE user_id=$1', [record.user_id]); // single-use
    return res.json({ ok: true });
  } catch (err) {
    console.error('reset-password error:', err);
    return res.status(500).json({ error: 'Something went wrong. Please try again.' });
  }
});

app.get('/api/me', requireAuth, async (req, res) => {
  const { rows } = await pool.query('SELECT id, email, full_name, created_at FROM users WHERE id=$1', [req.session.userId]);
  if (!rows[0]) return res.status(401).json({ error: 'Not authenticated' });
  res.json({ user: rows[0] });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => { res.clearCookie('connect.sid'); res.json({ ok: true }); });
});

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------
initDb()
  .then(() => app.listen(PORT, () => console.log('Auth server running at ' + APP_URL)))
  .catch((err) => { console.error('Failed to initialise database:', err); process.exit(1); });
