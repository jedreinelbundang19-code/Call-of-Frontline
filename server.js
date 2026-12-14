const fs = require("fs");
const path = require("path");
const crypto = require("crypto");
const http = require("http");
const { WebSocketServer } = require("ws");

const SUPABASE_URL = (process.env.SUPABASE_URL || "").trim().replace(/\/+$/, "").replace(/\/rest\/v1$/i, "");
const SUPABASE_KEY = process.env.SUPABASE_KEY || "";
const USE_SUPABASE = Boolean(SUPABASE_URL && SUPABASE_KEY);

async function sbFetch(relPath, method = "GET", body = null, extraHeaders = {}) {
  const headers = {
    apikey: SUPABASE_KEY,
    Authorization: `Bearer ${SUPABASE_KEY}`,
    "Content-Type": "application/json",
    ...extraHeaders,
  };
  const res = await fetch(`${SUPABASE_URL}/rest/v1/${relPath}`, {
    method,
    headers,
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch (_) { data = text; }
  if (!res.ok) throw new Error(`Supabase ${res.status}: ${text}`);
  return data;
}

const DB_FILE = path.join(__dirname, "accounts_db.json");
let accountsDb = {};
try {
  if (fs.existsSync(DB_FILE)) {
    accountsDb = JSON.parse(fs.readFileSync(DB_FILE, "utf8")) || {};
  }
} catch (_) {
  accountsDb = {};
}
function saveDb() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(accountsDb, null, 2));
  } catch (e) {
    console.error("Failed saving accounts_db.json:", e);
  }
}
function readJsonBody(req, cb) {
  let body = "";
  req.on("data", (c) => {
    body += c;
    if (body.length > 1e6) req.destroy();
  });
  req.on("end", () => {
    try { cb(null, JSON.parse(body || "{}")); } catch (err) { cb(err); }
  });
}
function jsonRes(res, code, obj) {
  res.writeHead(code, {
    "Content-Type": "application/json",
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
  });
  res.end(JSON.stringify(obj));
}

const DEV_PIN_SALT = process.env.DEV_PIN_SALT || "CoF_DevPin_S4lt_2026";
const DEV_PIN_HASH = process.env.DEV_PIN_HASH || "2909c1658ce3dd133e9242b0f1ee11b522ace743b6e335197bcc771e23ddc9bf";
const ADMIN_PIN_SALT = process.env.ADMIN_PIN_SALT || "CoF_AdmPin_S4lt_2026";
const ADMIN_PIN_HASH = process.env.ADMIN_PIN_HASH || "063125ca31e4510650e8a7b18e873de92de33f15e7e979ae92cd0bca4cd71ddc";
const BAN_SIG_SALT = process.env.BAN_SIG_SALT || "CoF_BanSig_2026_4471";
const DEV_TOKEN_SECRET = process.env.DEV_TOKEN_SECRET || crypto.createHash("sha256").update(DEV_PIN_HASH + "|" + BAN_SIG_SALT).digest("hex");

function makeDevToken(role = "dev") {
  const issued = Date.now();
  const cleanRole = role === "admin" ? "admin" : "dev";
  const sig = crypto.createHmac("sha256", DEV_TOKEN_SECRET).update(`${issued}.${cleanRole}`).digest("hex");
  return `${issued}.${cleanRole}.${sig}`;
}

function verifyDevToken(tok, requiredRole = "") {
  const parts = String(tok || "").split(".");
  if (parts.length !== 3) return false;
  const [tsStr, role, sig] = parts;
  const issued = Number(tsStr);
  if (!Number.isFinite(issued) || issued <= 0) return false;
  if (Date.now() - issued > 1000 * 60 * 60 * 24 * 30) return false;
  if (role !== "dev" && role !== "admin") return false;
  if (requiredRole && role !== requiredRole) return false;
  const expected = crypto.createHmac("sha256", DEV_TOKEN_SECRET).update(`${tsStr}.${role}`).digest("hex");
  return sig === expected;
}

async function checkBetaAccess(rawKey, rawHwid) {
  const key = String(rawKey || "").trim().toUpperCase().slice(0, 40);
  const hwid = String(rawHwid || "").trim().slice(0, 64);
  if (!key || !hwid) return { ok: false, msg: "Beta key required." };
  if (USE_SUPABASE) {
    try {
      const rows = await sbFetch(`beta_keys?key_code=eq.${encodeURIComponent(key)}&select=key_code,hwid,active`);
      if (!rows || rows.length === 0) return { ok: false, msg: "Invalid beta key." };
      const row = rows[0];
      if (!row.active) return { ok: false, msg: "Beta key revoked." };
      const curHwid = String(row.hwid || "").trim();
      if (!curHwid || curHwid !== hwid) return { ok: false, msg: "Beta key not locked to this device." };
      return { ok: true };
    } catch (e) {
      return { ok: false, msg: "Beta verification failed." };
    }
  }
  const row = (accountsDb._beta_keys || {})[key];
  if (!row || !row.active || !row.hwid || row.hwid !== hwid) {
    return { ok: false, msg: "Invalid or device-mismatched beta key." };
  }
  return { ok: true };
}

const PORT = process.env.PORT || 8080;

const server = http.createServer((req, res) => {
  if (req.method === "OPTIONS") {
    return jsonRes(res, 200, { ok: true });
  }
  if (req.url === "/health") {
    return jsonRes(res, 200, { ok: true, online: wss.clients.size, db: USE_SUPABASE ? "supabase" : "local" });
  }
  if (req.url === "/api/leaderboard" && req.method === "GET") {
    if (USE_SUPABASE) {
      sbFetch("players?select=username,rank_xp,kills,wins,updated_at&order=rank_xp.desc&limit=100")
        .then((rows) => jsonRes(res, 200, { ok: true, rows: (rows || []).map((r) => ({ user: r.username, rank_xp: r.rank_xp || 0, kills: r.kills || 0, wins: r.wins || 0, updated_at: r.updated_at || 0 })) }))
        .catch((e) => jsonRes(res, 500, { ok: false, msg: e.message }));
      return;
    }
    const list = Object.values(accountsDb).map((a) => ({
      user: a.user,
      rank_xp: Number((a.data && a.data.rank_xp) || 0),
      kills: Number((a.data && a.data.stats && a.data.stats.kills) || 0),
      wins: Number((a.data && a.data.stats && a.data.stats.wins) || 0),
      updated_at: a.updated_at || 0,
    })).sort((a, b) => b.rank_xp - a.rank_xp).slice(0, 100);
    return jsonRes(res, 200, { ok: true, rows: list });
  }
  if (req.url === "/api/beta/verify" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      const key = String(b.key || "").trim().toUpperCase().slice(0, 40);
      const hwid = String(b.hwid || "").trim().slice(0, 64);
      const ign = String(b.ign || "").trim().toUpperCase().slice(0, 32);
      if (!key) return jsonRes(res, 400, { ok: false, msg: "Enter a beta key." });
      if (!hwid) return jsonRes(res, 400, { ok: false, msg: "Missing device ID." });
      const now = Date.now();
      if (USE_SUPABASE) {
        try {
          const rows = await sbFetch(`beta_keys?key_code=eq.${encodeURIComponent(key)}&select=key_code,hwid,ign,active,note,activated_at`);
          if (!rows || rows.length === 0) return jsonRes(res, 403, { ok: false, msg: "Invalid beta key." });
          const row = rows[0];
          if (!row.active) return jsonRes(res, 403, { ok: false, msg: "This beta key has been revoked." });
          const curHwid = String(row.hwid || "").trim();
          if (curHwid && curHwid !== hwid) {
            return jsonRes(res, 403, { ok: false, msg: "This beta key is already locked to another device." });
          }
          const patch = {
            hwid,
            ign: ign || row.ign || "",
            last_seen_at: now,
            activated_at: row.activated_at || now,
          };
          await sbFetch(`beta_keys?key_code=eq.${encodeURIComponent(key)}`, "PATCH", patch, { Prefer: "return=minimal" });
          return jsonRes(res, 200, { ok: true, msg: curHwid ? "Beta access verified." : "Beta key activated & locked to this device!" });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      accountsDb._beta_keys = accountsDb._beta_keys || {};
      const row = accountsDb._beta_keys[key];
      if (!row) return jsonRes(res, 403, { ok: false, msg: "Invalid beta key." });
      if (!row.active) return jsonRes(res, 403, { ok: false, msg: "This beta key has been revoked." });
      if (row.hwid && row.hwid !== hwid) {
        return jsonRes(res, 403, { ok: false, msg: "This beta key is already locked to another device." });
      }
      const wasOpen = !row.hwid;
      row.hwid = hwid;
      row.ign = ign || row.ign || "";
      row.last_seen_at = now;
      if (!row.activated_at) row.activated_at = now;
      saveDb();
      return jsonRes(res, 200, { ok: true, msg: wasOpen ? "Beta key activated & locked to this device!" : "Beta access verified." });
    });
  }
  if (req.url === "/api/beta/create" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      if (!verifyDevToken(b.dev_token, "dev")) return jsonRes(res, 403, { ok: false, msg: "Owner [DEV] access required." });
      const count = Math.max(1, Math.min(20, Number(b.count || 1)));
      const note = String(b.note || "").trim().slice(0, 48);
      const now = Date.now();
      const created = [];
      for (let i = 0; i < count; i++) {
        const r = crypto.randomBytes(4).toString("hex").toUpperCase();
        const code = `COF-BETA-${r.slice(0, 4)}-${r.slice(4, 8)}`;
        created.push({ key_code: code, hwid: "", ign: "", active: true, note, created_at: now, activated_at: 0, last_seen_at: 0 });
      }
      if (USE_SUPABASE) {
        try {
          await sbFetch("beta_keys", "POST", created, { Prefer: "return=minimal" });
          return jsonRes(res, 200, { ok: true, keys: created.map((k) => k.key_code) });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      accountsDb._beta_keys = accountsDb._beta_keys || {};
      for (const rec of created) accountsDb._beta_keys[rec.key_code] = rec;
      saveDb();
      return jsonRes(res, 200, { ok: true, keys: created.map((k) => k.key_code) });
    });
  }
  if (req.url === "/api/beta/list" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      if (!verifyDevToken(b.dev_token, "dev")) return jsonRes(res, 403, { ok: false, msg: "Owner [DEV] access required." });
      if (USE_SUPABASE) {
        try {
          const rows = await sbFetch("beta_keys?select=key_code,hwid,ign,active,note,created_at,activated_at,last_seen_at&order=created_at.desc&limit=100");
          return jsonRes(res, 200, { ok: true, rows: rows || [] });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      const rows = Object.values(accountsDb._beta_keys || {}).sort((a, b2) => (b2.created_at || 0) - (a.created_at || 0));
      return jsonRes(res, 200, { ok: true, rows });
    });
  }
  if (req.url === "/api/beta/action" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      if (!verifyDevToken(b.dev_token, "dev")) return jsonRes(res, 403, { ok: false, msg: "Owner [DEV] access required." });
      const key = String(b.key || "").trim().toUpperCase();
      const action = String(b.action || "");
      if (!key) return jsonRes(res, 400, { ok: false, msg: "Missing key" });
      const patch = action === "revoke" ? { active: false } : (action === "enable" ? { active: true } : (action === "unbind" ? { hwid: "", ign: "", activated_at: 0 } : null));
      if (!patch) return jsonRes(res, 400, { ok: false, msg: "Invalid action" });
      if (USE_SUPABASE) {
        try {
          await sbFetch(`beta_keys?key_code=eq.${encodeURIComponent(key)}`, "PATCH", patch, { Prefer: "return=minimal" });
          return jsonRes(res, 200, { ok: true });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      if (accountsDb._beta_keys && accountsDb._beta_keys[key]) {
        Object.assign(accountsDb._beta_keys[key], patch);
        saveDb();
      }
      return jsonRes(res, 200, { ok: true });
    });
  }
  if (req.url === "/api/dev-auth" && req.method === "POST") {
    return readJsonBody(req, (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      const pin = String(b.pin || "").trim();
      const hDev = crypto.createHash("sha256").update(pin + DEV_PIN_SALT).digest("hex");
      if (hDev === DEV_PIN_HASH) {
        return jsonRes(res, 200, { ok: true, role: "dev", token: makeDevToken("dev") });
      }
      const hAdm = crypto.createHash("sha256").update(pin + ADMIN_PIN_SALT).digest("hex");
      if (hAdm === ADMIN_PIN_HASH) {
        return jsonRes(res, 200, { ok: true, role: "admin", token: makeDevToken("admin") });
      }
      return jsonRes(res, 403, { ok: false, msg: "Invalid DEV / Admin code." });
    });
  }
  if (req.url === "/api/bans" && req.method === "GET") {
    if (USE_SUPABASE) {
      sbFetch("bans?select=ign,uid,ip,reason,by,ts,active,sig")
        .then((rows) => jsonRes(res, 200, { ok: true, rows: rows || [] }))
        .catch((e) => jsonRes(res, 500, { ok: false, msg: e.message }));
      return;
    }
    return jsonRes(res, 200, { ok: true, rows: Object.values(accountsDb._bans || {}) });
  }
  if (req.url === "/api/bans" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      const ign = String(b.ign || "").trim().toUpperCase().slice(0, 32);
      const uid = String(b.uid || "");
      const ip = String(b.ip || "");
      const reason = String(b.reason || "");
      const by = String(b.by || "");
      const ts = Number(b.ts || Date.now());
      const active = Boolean(b.active);
      const devToken = String(b.dev_token || "");
      if (!ign || !ts) return jsonRes(res, 400, { ok: false, msg: "Missing ban fields" });
      if (!verifyDevToken(devToken)) return jsonRes(res, 403, { ok: false, msg: "Unauthorized DEV token" });
      const sig = crypto.createHash("sha256")
        .update(`${ign}|${uid}|${ip}|${reason}|${ts}|${active ? 1 : 0}|${BAN_SIG_SALT}`)
        .digest("hex");
      const rec = { ign, uid, ip, reason, by, ts, active, sig };
      if (USE_SUPABASE) {
        try {
          await sbFetch("bans?on_conflict=ign", "POST", rec, { Prefer: "resolution=merge-duplicates,return=minimal" });
          return jsonRes(res, 200, { ok: true, rec });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      accountsDb._bans = accountsDb._bans || {};
      accountsDb._bans[ign] = rec;
      saveDb();
      return jsonRes(res, 200, { ok: true, rec });
    });
  }
  if (req.url === "/api/register" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      const bk = await checkBetaAccess(b.beta_key, b.hwid);
      if (!bk.ok) return jsonRes(res, 403, { ok: false, msg: bk.msg });
      const user = String(b.user || "").trim().toUpperCase().replace(/[^A-Z0-9_]/g, "").slice(0, 18);
      const pw = String(b.password || "");
      const hwid = String(b.hwid || "").trim().slice(0, 64);
      if (user.length < 3 || pw.length < 4) return jsonRes(res, 400, { ok: false, msg: "Invalid username or password" });
      const pwHash = crypto.createHash("sha256").update(`${user}|${pw}|CoF_Srv_2026`).digest("hex");
      const data = b.data || {};
      const now = Date.now();
      if (USE_SUPABASE) {
        try {
          if (hwid) {
            const devRows = await sbFetch(`players?hwid=eq.${encodeURIComponent(hwid)}&select=username`);
            if (devRows && devRows.length > 0) {
              return jsonRes(res, 409, { ok: false, msg: `This device already has an account (${devRows[0].username}). Only 1 account per device is allowed — please log in instead.` });
            }
          }
          const existing = await sbFetch(`players?username=eq.${encodeURIComponent(user)}&select=username`);
          if (existing && existing.length > 0) return jsonRes(res, 409, { ok: false, msg: "Username already exists" });
          const rowPayload = {
            username: user, pw_hash: pwHash, data,
            rank_xp: Number(data.rank_xp || 0),
            kills: Number((data.stats && data.stats.kills) || 0),
            wins: Number((data.stats && data.stats.wins) || 0),
            updated_at: now,
          };
          if (hwid) rowPayload.hwid = hwid;
          await sbFetch("players", "POST", rowPayload, { Prefer: "return=minimal" });
          return jsonRes(res, 200, { ok: true, user });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      if (hwid) {
        const devAcct = Object.values(accountsDb).find((a) => a && a.hwid && a.hwid === hwid);
        if (devAcct) {
          return jsonRes(res, 409, { ok: false, msg: `This device already has an account (${devAcct.user}). Only 1 account per device is allowed — please log in instead.` });
        }
      }
      if (accountsDb[user]) return jsonRes(res, 409, { ok: false, msg: "Username already exists" });
      accountsDb[user] = { user, pw_hash: pwHash, hwid, updated_at: now, data };
      saveDb();
      return jsonRes(res, 200, { ok: true, user });
    });
  }
  if (req.url === "/api/login" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      const bk = await checkBetaAccess(b.beta_key, b.hwid);
      if (!bk.ok) return jsonRes(res, 403, { ok: false, msg: bk.msg });
      const user = String(b.user || "").trim().toUpperCase().replace(/[^A-Z0-9_]/g, "").slice(0, 18);
      const pw = String(b.password || "");
      const pwHash = crypto.createHash("sha256").update(`${user}|${pw}|CoF_Srv_2026`).digest("hex");
      if (USE_SUPABASE) {
        try {
          const rows = await sbFetch(`players?username=eq.${encodeURIComponent(user)}&select=username,pw_hash,hwid,data,updated_at`);
          if (!rows || rows.length === 0) return jsonRes(res, 404, { ok: false, msg: "Account not found" });
          if (pwHash !== rows[0].pw_hash) return jsonRes(res, 403, { ok: false, msg: "Incorrect password" });
          const hwid = String(b.hwid || "").trim().slice(0, 64);
          if (hwid && !rows[0].hwid) {
            sbFetch(`players?username=eq.${encodeURIComponent(user)}`, "PATCH", { hwid }, { Prefer: "return=minimal" }).catch(() => {});
          }
          return jsonRes(res, 200, { ok: true, user, data: rows[0].data || {}, updated_at: rows[0].updated_at || 0 });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      const rec = accountsDb[user];
      if (!rec) return jsonRes(res, 404, { ok: false, msg: "Account not found" });
      if (pwHash !== rec.pw_hash) return jsonRes(res, 403, { ok: false, msg: "Incorrect password" });
      const hwid = String(b.hwid || "").trim().slice(0, 64);
      if (hwid && !rec.hwid) {
        rec.hwid = hwid;
        saveDb();
      }
      return jsonRes(res, 200, { ok: true, user, data: rec.data || {}, updated_at: rec.updated_at });
    });
  }
  if (req.url === "/api/save" && req.method === "POST") {
    return readJsonBody(req, async (err, b) => {
      if (err) return jsonRes(res, 400, { ok: false, msg: "Invalid JSON" });
      const bk = await checkBetaAccess(b.beta_key, b.hwid);
      if (!bk.ok) return jsonRes(res, 403, { ok: false, msg: bk.msg });
      const user = String(b.user || "").trim().toUpperCase().replace(/[^A-Z0-9_]/g, "").slice(0, 18);
      const pw = String(b.password || "");
      const pwHash = crypto.createHash("sha256").update(`${user}|${pw}|CoF_Srv_2026`).digest("hex");
      const data = b.data || {};
      const now = Date.now();
      if (USE_SUPABASE) {
        try {
          const rows = await sbFetch(`players?username=eq.${encodeURIComponent(user)}&select=username,pw_hash,rank_xp,kills,wins`);
          if (!rows || rows.length === 0) return jsonRes(res, 404, { ok: false, msg: "Account not found" });
          if (pwHash !== rows[0].pw_hash) return jsonRes(res, 403, { ok: false, msg: "Unauthorized" });
          const prevRxp = Number(rows[0].rank_xp || 0);
          const prevKills = Number(rows[0].kills || 0);
          const prevWins = Number(rows[0].wins || 0);
          const nextRxp = Math.max(0, Math.min(Number(data.rank_xp || 0), prevRxp + 300));
          const nextKills = Math.max(0, Math.min(Number((data.stats && data.stats.kills) || 0), prevKills + 180));
          const nextWins = Math.max(0, Math.min(Number((data.stats && data.stats.wins) || 0), prevWins + 15));
          await sbFetch(`players?username=eq.${encodeURIComponent(user)}`, "PATCH", {
            data,
            rank_xp: nextRxp,
            kills: nextKills,
            wins: nextWins,
            updated_at: now,
          }, { Prefer: "return=minimal" });
          return jsonRes(res, 200, { ok: true, updated_at: now });
        } catch (e) {
          return jsonRes(res, 500, { ok: false, msg: e.message });
        }
      }
      const rec = accountsDb[user];
      if (!rec) return jsonRes(res, 404, { ok: false, msg: "Account not found" });
      if (pwHash !== rec.pw_hash) return jsonRes(res, 403, { ok: false, msg: "Unauthorized" });
      rec.data = data;
      rec.updated_at = now;
      saveDb();
      return jsonRes(res, 200, { ok: true, updated_at: rec.updated_at });
    });
  }
  res.writeHead(200, { "Content-Type": "text/plain" });
  res.end(`Call of Frontline Online Server — ${wss.clients.size} online\n`);
});

const wss = new WebSocketServer({ server });

// Map<WebSocket, { id, room, peerId, info, queueMap }>
const clients = new Map();
// Map<string, { code, map, hostWs, players: Map<peerId, ws> }>
const rooms = new Map();
let queue = []; // array of { ws, map }
let nextClientId = 1;

function send(ws, obj) {
  if (ws && ws.readyState === 1) {
    ws.send(JSON.stringify(obj));
  }
}

function broadcastCount() {
  const n = wss.clients.size;
  for (const ws of wss.clients) {
    send(ws, { t: "count", n });
  }
}

function genCode() {
  const chars = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  let code = "";
  for (let i = 0; i < 4; i++) code += chars[Math.floor(Math.random() * chars.length)];
  return rooms.has(code) ? genCode() : code;
}

function getRoomPeersPayload(room) {
  const peers = {};
  for (const [pid, pws] of room.players.entries()) {
    const meta = clients.get(pws);
    if (meta) peers[String(pid)] = { ...meta.info, role: "player" };
  }
  if (room.spectators) {
    for (const [pid, sws] of room.spectators.entries()) {
      const meta = clients.get(sws);
      if (meta) peers[String(pid)] = { ...meta.info, role: "spectator" };
    }
  }
  return peers;
}

function broadcastRoomSync(room, skipWs = null) {
  const peers = getRoomPeersPayload(room);
  const msg = { t: "room_sync", code: room.code, map: room.map, allow_spectator: !!room.allowSpectator, peers };
  for (const [, pws] of room.players.entries()) {
    if (pws !== skipWs) send(pws, msg);
  }
  if (room.spectators) {
    for (const [, sws] of room.spectators.entries()) {
      if (sws !== skipWs) send(sws, msg);
    }
  }
}

function leaveRoomOrQueue(ws) {
  queue = queue.filter((q) => q.ws !== ws);
  const meta = clients.get(ws);
  if (!meta || !meta.room) return;
  const room = rooms.get(meta.room);
  if (room) {
    if (meta.role === "spectator") {
      if (room.spectators) room.spectators.delete(meta.peerId);
      broadcastRoomSync(room);
    } else {
      room.players.delete(meta.peerId);
      if (room.players.size === 0 || room.hostWs === ws) {
        for (const [, pws] of room.players.entries()) {
          const pm = clients.get(pws);
          if (pm) { pm.room = null; pm.peerId = 0; pm.role = "player"; }
          send(pws, { t: "room_closed", reason: "Opponent disconnected." });
        }
        if (room.spectators) {
          for (const [, sws] of room.spectators.entries()) {
            const sm = clients.get(sws);
            if (sm) { sm.room = null; sm.peerId = 0; sm.role = "player"; }
            send(sws, { t: "room_closed", reason: "Host closed the 1v1 room." });
          }
        }
        rooms.delete(room.code);
      } else {
        broadcastRoomSync(room);
      }
    }
  }
  meta.room = null;
  meta.peerId = 0;
  meta.role = "player";
}

function tryMatchQueue() {
  while (queue.length >= 2) {
    const a = queue.shift();
    const b = queue.shift();
    if (!clients.has(a.ws) || !clients.has(b.ws)) continue;
    const code = genCode();
    const chosenMap = a.map;
    const room = { code, map: chosenMap, hostWs: a.ws, players: new Map([[1, a.ws], [2, b.ws]]) };
    rooms.set(code, room);
    const ma = clients.get(a.ws);
    const mb = clients.get(b.ws);
    ma.room = code;
    ma.peerId = 1;
    mb.room = code;
    mb.peerId = 2;
    const peers = getRoomPeersPayload(room);
    send(a.ws, { t: "match_found", code, map: chosenMap, peer_id: 1, peers });
    send(b.ws, { t: "match_found", code, map: chosenMap, peer_id: 2, peers });
  }
}

wss.on("connection", (ws) => {
  clients.set(ws, { id: nextClientId++, room: null, peerId: 0, role: "player", info: { name: "OPERATOR", primary: 0, skin: 0, camo: 0, melee: 2, kills: 0 } });
  broadcastCount();

  ws.on("message", async (raw) => {
    let msg;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      return;
    }
    const meta = clients.get(ws);
    if (!meta) return;
    if (msg.t === "quick_match" || msg.t === "create_room" || msg.t === "join_room") {
      if (!meta.betaOk) {
        const bk = await checkBetaAccess(msg.beta_key, msg.hwid);
        if (!bk.ok) {
          send(ws, { t: "err", msg: bk.msg });
          return;
        }
        meta.betaOk = true;
      }
    }

    switch (msg.t) {
      case "ping":
        send(ws, { t: "pong", n: wss.clients.size, ts: msg.ts || 0 });
        break;

      case "quick_match": {
        leaveRoomOrQueue(ws);
        if (msg.info) meta.info = msg.info;
        queue.push({ ws, map: Number(msg.map) || 0 });
        send(ws, { t: "queued", n: wss.clients.size });
        tryMatchQueue();
        break;
      }

      case "cancel_queue":
        leaveRoomOrQueue(ws);
        send(ws, { t: "cancelled" });
        break;

      case "create_room": {
        leaveRoomOrQueue(ws);
        if (msg.info) meta.info = msg.info;
        const code = genCode();
        const mapId = Number(msg.map) || 0;
        const allowSpec = msg.allow_spectator !== undefined ? !!msg.allow_spectator : true;
        const room = { code, map: mapId, hostWs: ws, allowSpectator: allowSpec, started: false, matchCfg: null, players: new Map([[1, ws]]), spectators: new Map() };
        rooms.set(code, room);
        meta.room = code;
        meta.peerId = 1;
        meta.role = "player";
        send(ws, { t: "room_created", code, map: mapId, peer_id: 1, role: "player", allow_spectator: allowSpec, peers: getRoomPeersPayload(room) });
        break;
      }

      case "join_room": {
        leaveRoomOrQueue(ws);
        if (msg.info) meta.info = msg.info;
        const code = String(msg.code || "").trim().toUpperCase();
        const room = rooms.get(code);
        if (!room) {
          send(ws, { t: "err", msg: `Room ${code} not found.` });
          return;
        }
        const asSpec = !!msg.as_spectator;
        if (asSpec) {
          if (!room.allowSpectator) {
            send(ws, { t: "err", msg: `Room ${code} has Spectator slot disabled.` });
            return;
          }
          if (!room.spectators) room.spectators = new Map();
          if (room.spectators.size >= 1) {
            send(ws, { t: "err", msg: `Room ${code} spectator slot is full (1/1).` });
            return;
          }
          const pid = 3;
          room.spectators.set(pid, ws);
          meta.room = code;
          meta.peerId = pid;
          meta.role = "spectator";
          const peers = getRoomPeersPayload(room);
          send(ws, { t: "room_joined", code, map: room.map, peer_id: pid, role: "spectator", allow_spectator: !!room.allowSpectator, peers });
          broadcastRoomSync(room, ws);
          if (room.started && room.matchCfg) {
            send(ws, room.matchCfg);
          }
          break;
        }
        if (room.started) {
          send(ws, { t: "err", msg: `Match already in progress.${room.allowSpectator ? " Join as Spectator!" : ""}` });
          return;
        }
        if (room.players.size >= 2) {
          const hint = room.allowSpectator && (!room.spectators || room.spectators.size < 1) ? " Try Join as Spectator!" : "";
          send(ws, { t: "err", msg: `Room ${code} fighters full (2/2).${hint}` });
          return;
        }
        const pid = room.players.has(1) ? 2 : 1;
        room.players.set(pid, ws);
        meta.room = code;
        meta.peerId = pid;
        meta.role = "player";
        const peers = getRoomPeersPayload(room);
        send(ws, { t: "room_joined", code, map: room.map, peer_id: pid, role: "player", allow_spectator: !!room.allowSpectator, peers });
        broadcastRoomSync(room, ws);
        break;
      }

      case "start_match": {
        if (!meta.room) return;
        const room = rooms.get(meta.room);
        if (!room || room.hostWs !== ws) return;
        const payload = { t: "start_match", map: room.map, kills: Number(msg.kills) || 20, time: Number(msg.time) || 300 };
        room.started = true;
        room.matchCfg = payload;
        for (const [, pws] of room.players.entries()) send(pws, payload);
        if (room.spectators) {
          for (const [, sws] of room.spectators.entries()) send(sws, payload);
        }
        break;
      }

      case "relay": {
        if (!meta.room) return;
        const room = rooms.get(meta.room);
        if (!room) return;
        if (meta.role === "spectator" && msg.k !== "ping" && msg.k !== "pong") return;
        const out = { ...msg, sid: meta.peerId };
        if (msg.to !== undefined && msg.to !== null) {
          const tid = Number(msg.to);
          const target = room.players.get(tid) || (room.spectators ? room.spectators.get(tid) : null);
          if (target) send(target, out);
        } else {
          for (const [pid, pws] of room.players.entries()) {
            if (pid !== meta.peerId) send(pws, out);
          }
          if (room.spectators) {
            for (const [pid, sws] of room.spectators.entries()) {
              if (pid !== meta.peerId) send(sws, out);
            }
          }
        }
        break;
      }

      case "global_chat": {
        const out = { t: "global_chat", sender: msg.sender, is_dev: !!msg.is_dev, text: String(msg.text || "").slice(0, 140) };
        for (const clientWs of wss.clients) send(clientWs, out);
        break;
      }
    }
  });

  ws.on("close", () => {
    leaveRoomOrQueue(ws);
    clients.delete(ws);
    broadcastCount();
  });
});

server.listen(PORT, () => {
  console.log(`COF Online Server listening on port ${PORT}`);
});