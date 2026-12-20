// Бутылочка — сервер. Запуск: npm i express ws better-sqlite3 bcryptjs jsonwebtoken
// ADMIN_PASS=<сильный пароль> JWT_SECRET=<секрет> node server.js
const express = require("express"), http = require("http"), path = require("path"), fs = require("fs"), { WebSocketServer } = require("ws");
const Database = require("better-sqlite3"), bcrypt = require("bcryptjs"), jwt = require("jsonwebtoken");
const dataDir = process.env.DATA_DIR || path.join(__dirname, "data");
fs.mkdirSync(dataDir, { recursive: true });
const dbPath = process.env.DB_PATH || path.join(dataDir, "game.db");
const db = new Database(dbPath), SECRET = process.env.JWT_SECRET || "change-me";
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, nick TEXT UNIQUE, hash TEXT, gender TEXT, role TEXT DEFAULT 'user',
  tokens INTEGER DEFAULT 10, bonus INTEGER DEFAULT 0, banned_until INTEGER DEFAULT 0, ip TEXT, ua TEXT, device TEXT, last_seen INTEGER,
  name TEXT, birth TEXT, city TEXT);
CREATE TABLE IF NOT EXISTS gifts(id INTEGER PRIMARY KEY, emoji TEXT, price INTEGER);
CREATE TABLE IF NOT EXISTS words(word TEXT PRIMARY KEY);
CREATE TABLE IF NOT EXISTS requests(id INTEGER PRIMARY KEY, user_id INTEGER, qty INTEGER, status TEXT DEFAULT 'new');
CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY, v TEXT);
INSERT OR IGNORE INTO settings VALUES('token_price','50');`);
if (!db.prepare("SELECT 1 FROM users WHERE role='admin'").get())
  db.prepare("INSERT INTO users(nick,hash,role) VALUES('Админ',?, 'admin')").run(bcrypt.hashSync(process.env.ADMIN_PASS || "admin 1988", 10));

const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "2mb" }));
app.get("/health", (_, res) => res.json({ ok: true }));
// Serve the existing game UI. The browser page is currently a localStorage-based client.
app.use(express.static(__dirname, { index: false }));
app.get("/", (_, res) => res.sendFile(path.join(__dirname, "bottle.html")));
app.set("trust proxy", 1);
const ip = r => r.ip, now = () => Date.now();
const sign = u => jwt.sign({ id: u.id, role: u.role }, SECRET, { expiresIn: "7d" });
const auth = (roles) => (req, res, next) => {
  try { const p = jwt.verify((req.headers.authorization || "").slice(7), SECRET);
    const u = db.prepare("SELECT * FROM users WHERE id=?").get(p.id);
    if (!u || u.banned_until == -1 || u.banned_until > now()) return res.status(403).json({ error: "banned" });
    if (roles && !roles.includes(u.role)) return res.status(403).json({ error: "forbidden" });
    req.user = u; db.prepare("UPDATE users SET last_seen=? WHERE id=?").run(now(), u.id); next();
  } catch { res.status(401).json({ error: "auth" }); } };
const isAdmin = auth(["admin"]), isStaff = auth(["admin", "mod"]);

// --- фильтр слов ---
const bad = s => db.prepare("SELECT word FROM words").all().some(w => s.toLowerCase().includes(w.word));

// --- регистрация: максимум 3 на устройство (device_id с клиента) и 3 на IP ---
app.post("/api/register", (req, res) => {
  const { nick, password, gender, device } = req.body || {};
  if (!nick || !password || password.length < 6 || !device) return res.status(400).json({ error: "bad_input" });
  if (bad(nick)) return res.status(400).json({ error: "bad_word" });
  const n = db.prepare("SELECT COUNT(*) c FROM users WHERE device=?").get(device).c;
  const m = db.prepare("SELECT COUNT(*) c FROM users WHERE ip=?").get(ip(req)).c;
  if (n >= 3 || m >= 3) return res.status(429).json({ error: "limit" });
  try {
    const r = db.prepare("INSERT INTO users(nick,hash,gender,ip,ua,device,last_seen) VALUES(?,?,?,?,?,?,?)")
      .run(nick, bcrypt.hashSync(password, 10), gender, ip(req), req.headers["user-agent"], device, now()); // +10 жетонов по умолчанию
    res.json({ token: sign({ id: r.lastInsertRowid, role: "user" }) });
  } catch { res.status(409).json({ error: "taken" }); } });
app.post("/api/login", (req, res) => {
  const u = db.prepare("SELECT * FROM users WHERE nick=?").get(req.body.nick || "");
  if (!u || !bcrypt.compareSync(req.body.password || "", u.hash)) return res.status(401).json({ error: "bad" });
  if (u.banned_until == -1 || u.banned_until > now()) return res.status(403).json({ error: "banned", until: u.banned_until });
  db.prepare("UPDATE users SET ip=?, ua=? WHERE id=?").run(ip(req), req.headers["user-agent"], u.id);
  res.json({ token: sign(u) }); });

// --- пользователь ---
app.get("/api/me", auth(), (req, res) => { const { hash, ...u } = req.user; res.json(u); });
app.put("/api/me", auth(), (req, res) => { const { name, birth, city } = req.body;
  if ([name, city].some(x => x && bad(x))) return res.status(400).json({ error: "bad_word" });
  db.prepare("UPDATE users SET name=?,birth=?,city=? WHERE id=?").run(name, birth, city, req.user.id); res.json({ ok: 1 }); });
app.get("/api/gifts", auth(), (_, res) => res.json(db.prepare("SELECT * FROM gifts").all()));
app.post("/api/tokens/request", auth(), (req, res) => { db.prepare("INSERT INTO requests(user_id,qty) VALUES(?,?)").run(req.user.id, Math.max(1, +req.body.qty | 0)); res.json({ ok: 1 }); });
app.post("/api/bonus/exchange", auth(), (req, res) => {
  const r = db.prepare("UPDATE users SET bonus=bonus-10, tokens=tokens+1 WHERE id=? AND bonus>=10").run(req.user.id); res.json({ ok: r.changes }); });

// --- админка ---
const A = express.Router(); app.use("/api/admin", isStaff, A);
A.get("/users", (_, res) => res.json(db.prepare("SELECT id,nick,role,tokens,bonus,banned_until,ip,ua,device,last_seen FROM users").all())); // пароль не хранится и не отдаётся
A.post("/users/:id/ban", (req, res) => { const m = req.body.minutes; // 1 | -1 (навсегда) | 0 (снять)
  db.prepare("UPDATE users SET banned_until=? WHERE id=? AND role!='admin'").run(m == -1 ? -1 : m ? now() + m * 60000 : 0, req.params.id); res.json({ ok: 1 }); });
A.post("/users/:id/reset-password", isAdmin, (req, res) => { db.prepare("UPDATE users SET hash=? WHERE id=?").run(bcrypt.hashSync(req.body.password, 10), req.params.id); res.json({ ok: 1 }); });
A.post("/users/:id/role", isAdmin, (req, res) => { db.prepare("UPDATE users SET role=? WHERE id=? AND role!='admin'").run(req.body.role === "mod" ? "mod" : "user", req.params.id); res.json({ ok: 1 }); });
A.delete("/users/:id", isAdmin, (req, res) => { db.prepare("DELETE FROM users WHERE id=? AND role!='admin'").run(req.params.id); res.json({ ok: 1 }); });
A.get("/words", (_, res) => res.json(db.prepare("SELECT word FROM words").all().map(w => w.word)));
A.post("/words", (req, res) => { const w = (req.body.word || "").trim().toLowerCase(); if (w) db.prepare("INSERT OR IGNORE INTO words VALUES(?)").run(w); res.json({ ok: 1 }); });
A.delete("/words/:w", (req, res) => { db.prepare("DELETE FROM words WHERE word=?").run(req.params.w.toLowerCase()); res.json({ ok: 1 }); });
A.get("/requests", isAdmin, (_, res) => res.json(db.prepare("SELECT * FROM requests WHERE status='new'").all()));
A.post("/requests/:id/approve", isAdmin, (req, res) => { const r = db.prepare("SELECT * FROM requests WHERE id=? AND status='new'").get(req.params.id);
  if (r) { db.prepare("UPDATE users SET tokens=tokens+? WHERE id=?").run(r.qty, r.user_id); db.prepare("UPDATE requests SET status='ok' WHERE id=?").run(r.id); } res.json({ ok: 1 }); });
A.post("/price", isAdmin, (req, res) => { db.prepare("REPLACE INTO settings VALUES('token_price',?)").run(String(+req.body.price)); res.json({ ok: 1 }); });
A.post("/gifts", isAdmin, (req, res) => { db.prepare("INSERT INTO gifts(emoji,price) VALUES(?,?)").run(req.body.emoji, +req.body.price); res.json({ ok: 1 }); });
A.put("/gifts/:id", isAdmin, (req, res) => { db.prepare("UPDATE gifts SET price=? WHERE id=?").run(+req.body.price, req.params.id); res.json({ ok: 1 }); });
A.delete("/gifts/:id", isAdmin, (req, res) => { db.prepare("DELETE FROM gifts WHERE id=?").run(req.params.id); res.json({ ok: 1 }); });

// --- комнаты (WebSocket) ---
const server = http.createServer(app), wss = new WebSocketServer({ server, path: "/ws" });
const rooms = Array.from({ length: 31 }, () => new Set());
const send = (ws, o) => ws.readyState === 1 && ws.send(JSON.stringify(o));
const cast = (r, o) => rooms[r].forEach(c => send(c, o));
const leave = ws => { if (ws.room) { rooms[ws.room].delete(ws); cast(ws.room, { t: "left", nick: ws.user.nick }); ws.room = 0; } };
wss.on("connection", (ws, req) => {
  try { const p = jwt.verify(new URL(req.url, "http://x").searchParams.get("token"), SECRET);
    ws.user = db.prepare("SELECT * FROM users WHERE id=?").get(p.id); } catch { return ws.close(); }
  ws.on("message", raw => { let m; try { m = JSON.parse(raw); } catch { return; }
    const u = db.prepare("SELECT * FROM users WHERE id=?").get(ws.user.id);
    if (!u || u.banned_until == -1 || u.banned_until > now()) return ws.close();
    if (m.t === "join" && m.room >= 1 && m.room <= 30) { leave(ws); ws.room = m.room; rooms[m.room].add(ws);
      cast(m.room, { t: "joined", nick: u.nick }); send(ws, { t: "players", list: [...rooms[m.room]].map(c => c.user.nick) }); }
    if (!ws.room) return;
    if (m.t === "chat") { if (bad(m.text)) return send(ws, { t: "blocked" }); cast(ws.room, { t: "chat", nick: u.nick, mod: u.role !== "user", text: String(m.text).slice(0, 300) }); }
    if (m.t === "pm") { if (bad(m.text)) return send(ws, { t: "blocked" }); [...rooms[ws.room]].filter(c => c.user.nick === m.to).forEach(c => send(c, { t: "pm", from: u.nick, text: String(m.text).slice(0, 300) })); }
    if (m.t === "spin") { const others = [...rooms[ws.room]].filter(c => c !== ws); if (others.length) cast(ws.room, { t: "spin", from: u.nick, to: others[Math.floor(Math.random() * others.length)].user.nick, angle: Math.random() * 360 }); }
    if (m.t === "kiss") { db.prepare("UPDATE users SET bonus=bonus+1 WHERE id=?").run(u.id); cast(ws.room, { t: "kiss", from: u.nick, to: m.to }); }
    if (m.t === "gift") { const g = db.prepare("SELECT * FROM gifts WHERE id=?").get(m.gift);
      if (g && db.prepare("UPDATE users SET tokens=tokens-? WHERE id=? AND tokens>=?").run(g.price, u.id, g.price).changes) cast(ws.room, { t: "gift", from: u.nick, to: m.to, emoji: g.emoji }); else send(ws, { t: "nomoney" }); } });
  ws.on("close", () => leave(ws)); });
app.post("/api/admin/broadcast", isStaff, (req, res) => { wss.clients.forEach(c => send(c, { t: "broadcast", text: String(req.body.text).slice(0, 500) })); res.json({ ok: 1 }); });
app.get("/api/admin/rooms", isStaff, (_, res) => res.json(rooms.slice(1).map((s, i) => ({ room: i + 1, online: s.size }))));
const PORT = Number(process.env.PORT) || 3000;
server.listen(PORT, "0.0.0.0", () => console.log(`Bottle game server listening on ${PORT}; database: ${dbPath}`));
