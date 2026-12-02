const express = require('express'), session = require('express-session');
const PgStore = require('connect-pg-simple')(session);
const { Pool } = require('pg'), bcrypt = require('bcryptjs'), crypto = require('crypto');
const helmet = require('helmet'), rateLimit = require('express-rate-limit'), path = require('path');
const { DATABASE_URL, SESSION_SECRET, DISCORD_CLIENT_ID, DISCORD_CLIENT_SECRET, OWNER_DISCORD_ID, BASE_URL, NODE_ENV, PORT = 3000 } = process.env;
if (!DATABASE_URL || !SESSION_SECRET) throw new Error('DATABASE_URL et SESSION_SECRET requis');
const prod = NODE_ENV === 'production';
const pool = new Pool({ connectionString: DATABASE_URL, ssl: DATABASE_URL.includes('localhost') ? false : { rejectUnauthorized: false } });
const q = (t, p) => pool.query(t, p);
const bannedIps = new Set();
const h = fn => (req, res, next) => fn(req, res, next).catch(next);
const clean = (s, max) => (typeof s === 'string' ? s.trim().slice(0, max) : '');

async function init() {
  await q(`
  CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, username TEXT NOT NULL, discord_id TEXT UNIQUE, password_hash TEXT, avatar TEXT,
    role TEXT NOT NULL DEFAULT 'user', banned BOOLEAN NOT NULL DEFAULT false, ban_reason TEXT, last_ip TEXT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE UNIQUE INDEX IF NOT EXISTS users_lname ON users(lower(username));
  CREATE TABLE IF NOT EXISTS threads(id SERIAL PRIMARY KEY, title TEXT NOT NULL, user_id INT NOT NULL REFERENCES users(id),
    deleted BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now(), last_post_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS posts(id SERIAL PRIMARY KEY, thread_id INT NOT NULL REFERENCES threads(id), user_id INT NOT NULL REFERENCES users(id),
    content TEXT NOT NULL, deleted BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS warnings(id SERIAL PRIMARY KEY, user_id INT NOT NULL REFERENCES users(id), by_user_id INT NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL, seen BOOLEAN NOT NULL DEFAULT false, created_at TIMESTAMPTZ NOT NULL DEFAULT now());
  CREATE TABLE IF NOT EXISTS ip_bans(ip TEXT PRIMARY KEY, reason TEXT, by_user_id INT, created_at TIMESTAMPTZ NOT NULL DEFAULT now());`);
  (await q('SELECT ip FROM ip_bans')).rows.forEach(r => bannedIps.add(r.ip));
}

const app = express();
app.set('trust proxy', 1);
app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: ["'self'"], imgSrc: ["'self'", 'https://cdn.discordapp.com'], styleSrc: ["'self'", "'unsafe-inline'"], scriptSrc: ["'self'"], upgradeInsecureRequests: null } } }));
app.use(express.json({ limit: '20kb' }));
app.use((req, res, next) => (bannedIps.has(req.ip) ? res.status(403).send('Accès refusé : adresse IP bannie.') : next()));
app.use(session({ store: new PgStore({ pool, createTableIfMissing: true }), secret: SESSION_SECRET, resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, secure: prod, sameSite: 'lax', maxAge: 30 * 864e5 } }));
app.use(h(async (req, res, next) => {
  req.user = null;
  if (req.session.uid) {
    req.user = (await q('SELECT * FROM users WHERE id=$1', [req.session.uid])).rows[0] || null;
    if (req.user && req.user.last_ip !== req.ip) q('UPDATE users SET last_ip=$1 WHERE id=$2', [req.ip, req.user.id]).catch(() => {});
  }
  next();
}));
app.use(express.static(path.join(__dirname, 'public')));

const isMod = u => u && (u.role === 'admin' || u.role === 'owner');
const auth = (req, res, next) => !req.user ? res.status(401).json({ error: 'Connexion requise' }) : req.user.banned ? res.status(403).json({ error: 'Compte banni' }) : next();
const mod = (req, res, next) => (isMod(req.user) ? next() : res.status(403).json({ error: 'Réservé à la modération' }));
const owner = (req, res, next) => (req.user.role === 'owner' ? next() : res.status(403).json({ error: 'Réservé au super-admin' }));
const authLimit = rateLimit({ windowMs: 15 * 60e3, max: 20 });
const postLimit = rateLimit({ windowMs: 60e3, max: 10 });

// ---------- Auth ----------
const redirectUri = () => `${BASE_URL}/auth/discord/callback`;
app.get('/auth/discord', (req, res) => {
  const state = (req.session.oauth = crypto.randomBytes(16).toString('hex'));
  res.redirect('https://discord.com/oauth2/authorize?' + new URLSearchParams({ client_id: DISCORD_CLIENT_ID, redirect_uri: redirectUri(), response_type: 'code', scope: 'identify', state }));
});
app.get('/auth/discord/callback', h(async (req, res) => {
  const { code, state } = req.query;
  if (!code || state !== req.session.oauth) return res.redirect('/#/login');
  delete req.session.oauth;
  const tr = await fetch('https://discord.com/api/oauth2/token', { method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ client_id: DISCORD_CLIENT_ID, client_secret: DISCORD_CLIENT_SECRET, grant_type: 'authorization_code', code, redirect_uri: redirectUri() }) });
  if (!tr.ok) return res.redirect('/#/login');
  const { access_token } = await tr.json();
  const d = await (await fetch('https://discord.com/api/users/@me', { headers: { Authorization: `Bearer ${access_token}` } })).json();
  const avatar = d.avatar ? `https://cdn.discordapp.com/avatars/${d.id}/${d.avatar}.png?size=64` : null;
  const role = d.id === OWNER_DISCORD_ID ? 'owner' : null;
  let { rows: [u] } = await q('SELECT id FROM users WHERE discord_id=$1', [d.id]);
  if (u) await q('UPDATE users SET avatar=$1,last_ip=$2,role=COALESCE($3,role) WHERE id=$4', [avatar, req.ip, role, u.id]);
  else {
    let name = String(d.username).replace(/[^a-zA-Z0-9_-]/g, '').slice(0, 20) || 'user';
    while ((await q('SELECT 1 FROM users WHERE lower(username)=lower($1)', [name])).rowCount) name = name.slice(0, 15) + '_' + crypto.randomInt(1000, 9999);
    ({ rows: [u] } = await q(`INSERT INTO users(username,discord_id,avatar,role,last_ip) VALUES($1,$2,$3,COALESCE($4,'user'),$5) RETURNING id`, [name, d.id, avatar, role, req.ip]));
  }
  req.session.uid = u.id;
  res.redirect('/');
}));
app.post('/auth/register', authLimit, h(async (req, res) => {
  const { username, password } = req.body;
  if (!/^[a-zA-Z0-9_-]{3,20}$/.test(username || '')) return res.status(400).json({ error: 'Pseudo invalide (3-20 car. : lettres, chiffres, _ -)' });
  if (typeof password !== 'string' || password.length < 8 || password.length > 72) return res.status(400).json({ error: 'Mot de passe : 8 à 72 caractères' });
  try {
    const { rows: [u] } = await q('INSERT INTO users(username,password_hash,last_ip) VALUES($1,$2,$3) RETURNING id', [username, await bcrypt.hash(password, 10), req.ip]);
    req.session.uid = u.id; res.json({ ok: true });
  } catch (e) { if (e.code === '23505') return res.status(409).json({ error: 'Pseudo déjà pris' }); throw e; }
}));
app.post('/auth/login', authLimit, h(async (req, res) => {
  const { username, password } = req.body;
  const { rows: [u] } = await q('SELECT * FROM users WHERE lower(username)=lower($1) AND password_hash IS NOT NULL', [String(username || '')]);
  if (!u || !(await bcrypt.compare(String(password || ''), u.password_hash))) return res.status(401).json({ error: 'Identifiants incorrects' });
  req.session.uid = u.id; res.json({ ok: true });
}));
app.post('/auth/logout', (req, res) => req.session.destroy(() => res.json({ ok: true })));

// ---------- Forum ----------
app.get('/api/me', h(async (req, res) => {
  if (!req.user) return res.json({ user: null });
  const { id, username, avatar, role, banned, ban_reason } = req.user;
  const w = await q('SELECT id,reason,created_at FROM warnings WHERE user_id=$1 AND NOT seen ORDER BY id', [id]);
  res.json({ user: { id, username, avatar, role, banned, ban_reason }, warnings: w.rows });
}));
app.post('/api/warnings/ack', auth, h(async (req, res) => { await q('UPDATE warnings SET seen=true WHERE user_id=$1', [req.user.id]); res.json({ ok: true }); }));
app.get('/api/threads', h(async (req, res) => res.json((await q(`SELECT t.id,t.title,t.last_post_at,u.username,
  (SELECT count(*) FROM posts p WHERE p.thread_id=t.id AND NOT p.deleted)::int AS posts
  FROM threads t JOIN users u ON u.id=t.user_id WHERE NOT t.deleted ORDER BY t.last_post_at DESC LIMIT 100`)).rows)));
app.get('/api/threads/:id', h(async (req, res) => {
  const id = +req.params.id;
  const { rows: [thread] } = await q('SELECT id,title FROM threads WHERE id=$1 AND NOT deleted', [id]);
  if (!thread) return res.status(404).json({ error: 'Sujet introuvable' });
  const { rows: posts } = await q(`SELECT p.id,p.created_at,p.deleted,CASE WHEN p.deleted THEN NULL ELSE p.content END AS content,
    u.id AS user_id,u.username,u.avatar,u.role,u.banned FROM posts p JOIN users u ON u.id=p.user_id WHERE p.thread_id=$1 ORDER BY p.id`, [id]);
  res.json({ thread, posts });
}));
app.post('/api/threads', auth, postLimit, h(async (req, res) => {
  const title = clean(req.body.title, 120), content = clean(req.body.content, 5000);
  if (title.length < 3 || !content) return res.status(400).json({ error: 'Titre (3+ car.) et message requis' });
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const { rows: [t] } = await c.query('INSERT INTO threads(title,user_id) VALUES($1,$2) RETURNING id', [title, req.user.id]);
    await c.query('INSERT INTO posts(thread_id,user_id,content) VALUES($1,$2,$3)', [t.id, req.user.id, content]);
    await c.query('COMMIT'); res.json({ id: t.id });
  } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
}));
app.post('/api/threads/:id/posts', auth, postLimit, h(async (req, res) => {
  const content = clean(req.body.content, 5000), id = +req.params.id;
  if (!content) return res.status(400).json({ error: 'Message vide' });
  if (!(await q('SELECT 1 FROM threads WHERE id=$1 AND NOT deleted', [id])).rowCount) return res.status(404).json({ error: 'Sujet introuvable' });
  await q('INSERT INTO posts(thread_id,user_id,content) VALUES($1,$2,$3)', [id, req.user.id, content]);
  await q('UPDATE threads SET last_post_at=now() WHERE id=$1', [id]);
  res.json({ ok: true });
}));

// ---------- Modération (admin + super-admin) ----------
app.delete('/api/posts/:id', auth, mod, h(async (req, res) => { await q('UPDATE posts SET deleted=true WHERE id=$1', [+req.params.id]); res.json({ ok: true }); }));
app.delete('/api/threads/:id', auth, mod, h(async (req, res) => { await q('UPDATE threads SET deleted=true WHERE id=$1', [+req.params.id]); res.json({ ok: true }); }));

async function target(req, res) {
  const { rows: [t] } = await q('SELECT * FROM users WHERE id=$1', [+req.params.id]);
  const err = !t ? [404, 'Utilisateur introuvable'] : t.id === req.user.id ? [400, 'Impossible sur soi-même']
    : (t.role === 'owner' || (t.role === 'admin' && req.user.role !== 'owner')) ? [403, 'Action interdite sur ce compte'] : null;
  if (err) { res.status(err[0]).json({ error: err[1] }); return null; }
  return t;
}
app.post('/api/users/:id/warn', auth, mod, h(async (req, res) => {
  const t = await target(req, res); if (!t) return;
  const reason = clean(req.body.reason, 300); if (!reason) return res.status(400).json({ error: 'Raison requise' });
  await q('INSERT INTO warnings(user_id,by_user_id,reason) VALUES($1,$2,$3)', [t.id, req.user.id, reason]); res.json({ ok: true });
}));
app.post('/api/users/:id/ban', auth, mod, h(async (req, res) => {
  const t = await target(req, res); if (!t) return;
  await q('UPDATE users SET banned=true, ban_reason=$1 WHERE id=$2', [clean(req.body.reason, 300), t.id]); res.json({ ok: true });
}));
app.post('/api/users/:id/unban', auth, mod, h(async (req, res) => {
  const t = await target(req, res); if (!t) return;
  await q('UPDATE users SET banned=false, ban_reason=NULL WHERE id=$1', [t.id]); res.json({ ok: true });
}));

// ---------- Super-admin uniquement ----------
app.post('/api/users/:id/ban-ip', auth, owner, h(async (req, res) => {
  const t = await target(req, res); if (!t) return;
  if (!t.last_ip) return res.status(400).json({ error: 'IP inconnue' });
  if (t.last_ip === req.user.last_ip) return res.status(400).json({ error: "Même IP que la tienne : refusé" });
  const reason = clean(req.body.reason, 300);
  await q('INSERT INTO ip_bans(ip,reason,by_user_id) VALUES($1,$2,$3) ON CONFLICT DO NOTHING', [t.last_ip, reason, req.user.id]);
  await q('UPDATE users SET banned=true, ban_reason=$1 WHERE id=$2', [reason, t.id]);
  bannedIps.add(t.last_ip); res.json({ ok: true });
}));
app.get('/api/ip-bans', auth, owner, h(async (req, res) => res.json((await q('SELECT ip,reason,created_at FROM ip_bans ORDER BY created_at DESC')).rows)));
app.delete('/api/ip-bans/:ip', auth, owner, h(async (req, res) => { await q('DELETE FROM ip_bans WHERE ip=$1', [req.params.ip]); bannedIps.delete(req.params.ip); res.json({ ok: true }); }));
app.post('/api/users/:id/role', auth, owner, h(async (req, res) => {
  const t = await target(req, res); if (!t) return;
  if (!['user', 'admin'].includes(req.body.role)) return res.status(400).json({ error: 'Rôle invalide' });
  await q('UPDATE users SET role=$1 WHERE id=$2', [req.body.role, t.id]); res.json({ ok: true });
}));

app.use((e, req, res, next) => { console.error(e); res.status(500).json({ error: 'Erreur serveur' }); });
init().then(() => app.listen(PORT, () => console.log('Forum sur le port', PORT))).catch(e => { console.error(e); process.exit(1); });
