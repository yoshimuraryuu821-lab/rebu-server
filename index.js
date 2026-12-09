import { DurableObject } from "cloudflare:workers";

const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // 32 karakter, tanpa I/O/0/1
const CODE_RE = /^[A-HJ-NP-Z2-9]{8}$/;
const MAX_MSG = 16384;            // byte per pesan
const RATE_LIMIT = 40;            // pesan/detik per koneksi (state host ~15/dtk)
const RATE_KICK = 120;            // lewat ini = putus
const LEVEL_COUNT = 30;
const IDLE_CHECK_MS = 5 * 60 * 1000;
const ROOM_MAX_MS = 3 * 60 * 60 * 1000; // umur maksimal room
const FIRST_JOIN_MS = 10 * 60 * 1000;   // room tanpa host terhubung dibuang

const hex = (n) => {
  const b = new Uint8Array(n);
  crypto.getRandomValues(b);
  return Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
};
const genCode = () => {
  const b = new Uint8Array(8);
  crypto.getRandomValues(b);
  let s = "";
  for (const x of b) s += ALPHABET[x % 32]; // 256 % 32 == 0 -> tidak bias
  return s;
};
const safeEq = (a, b) => {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
  let d = 0;
  for (let i = 0; i < a.length; i++) d |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return d === 0;
};

function allowedOrigins(env) {
  return (env.ALLOWED_ORIGINS || "").split(",").map((s) => s.trim()).filter(Boolean);
}
function originOk(req, env) {
  const list = allowedOrigins(env);
  if (!list.length) return true;
  return list.includes(req.headers.get("Origin") || "");
}
function cors(req, env) {
  const list = allowedOrigins(env);
  const o = req.headers.get("Origin") || "";
  return {
    "Access-Control-Allow-Origin": list.length ? (list.includes(o) ? o : "null") : "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Max-Age": "600",
    Vary: "Origin",
  };
}
const json = (obj, status, headers) =>
  new Response(JSON.stringify(obj), {
    status: status || 200,
    headers: { "content-type": "application/json", "cache-control": "no-store", ...(headers || {}) },
  });

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const ch = cors(req, env);
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: ch });

    if (url.pathname === "/health") return json({ ok: true, t: Date.now() }, 200, ch);

    if (url.pathname === "/create") {
      if (req.method !== "POST") return json({ error: "method" }, 405, ch);
      if (!originOk(req, env)) return json({ error: "origin" }, 403, ch);
      for (let i = 0; i < 4; i++) {
        const code = genCode();
        const stub = env.ROOM.get(env.ROOM.idFromName(code));
        const r = await stub.fetch("https://room/init", { method: "POST" });
        if (r.status === 409) continue; // kode bentrok, coba lagi
        if (!r.ok) break;
        const { token } = await r.json();
        return json({ code, token }, 200, ch);
      }
      return json({ error: "busy" }, 503, ch);
    }

    if (url.pathname === "/ws") {
      if (req.headers.get("Upgrade") !== "websocket") return new Response("Expected websocket", { status: 426 });
      if (!originOk(req, env)) return new Response("Forbidden", { status: 403 });
      const code = (url.searchParams.get("code") || "").toUpperCase();
      if (!CODE_RE.test(code)) return new Response("Bad code", { status: 400 });
      const stub = env.ROOM.get(env.ROOM.idFromName(code));
      return stub.fetch(req);
    }

    return new Response("Not found", { status: 404 });
  },
};

// ---- validasi & sanitasi pesan (dibangun ulang dari field yang diizinkan) ----
const BAD_KEYS = new Set(["__proto__", "constructor", "prototype"]);
function clean(v, depth) {
  // buang kunci berbahaya & batasi kedalaman
  if (depth > 6) return undefined;
  if (Array.isArray(v)) {
    if (v.length > 64) return undefined;
    const o = [];
    for (const x of v) {
      const c = clean(x, depth + 1);
      if (c === undefined && x !== undefined) return undefined;
      o.push(c);
    }
    return o;
  }
  if (v && typeof v === "object") {
    const o = {};
    for (const k of Object.keys(v)) {
      if (BAD_KEYS.has(k) || k.length > 32) return undefined;
      const c = clean(v[k], depth + 1);
      if (c === undefined && v[k] !== undefined) return undefined;
      o[k] = c;
    }
    return o;
  }
  if (typeof v === "number") return Number.isFinite(v) ? v : undefined;
  if (typeof v === "string") return v.length > 256 ? undefined : v;
  if (typeof v === "boolean" || v === null) return v;
  return undefined;
}
const name = (x) => String(x == null ? "" : x).replace(/[\u0000-\u001f<>&"']/g, "").trim().slice(0, 12) || "Pemain";
const avatar = (x) => (Number.isInteger(x) && x >= 0 && x < 100 ? x : 0);
const lvl = (x) => (Number.isInteger(x) && x >= 0 && x < LEVEL_COUNT ? x : null);
const num = (x, lim) => Number.isFinite(x) && Math.abs(x) < lim;

const HOST_TYPES = new Set(["welcome", "lobby", "go", "state"]);
const GUEST_TYPES = new Set(["hello", "swap", "input", "hand"]);

function sanitize(role, m, cid) {
  if (!m || typeof m !== "object" || Array.isArray(m)) return null;
  const t = m.type;
  if (typeof t !== "string" || t.length > 16) return null;
  if (!(role === "host" ? HOST_TYPES : GUEST_TYPES).has(t)) return null;
  switch (t) {
    case "hello":
      return { type: t, n: name(m.n), a: avatar(m.a) };
    case "welcome":
      return { type: t, h: cid, hn: name(m.hn), ha: avatar(m.ha) };
    case "lobby":
      return { type: t, hn: name(m.hn), ha: avatar(m.ha), swap: !!m.swap };
    case "swap":
      return { type: t, v: !!m.v };
    case "hand":
      return { type: t };
    case "input":
      if (typeof m.l !== "boolean" || typeof m.r !== "boolean" || typeof m.j !== "boolean") return null;
      return { type: t, l: m.l, r: m.r, j: m.j };
    case "go": {
      const level = lvl(m.level);
      if (level === null) return null;
      const ul = Number.isInteger(m.unlockedLevel) ? Math.max(0, Math.min(LEVEL_COUNT - 1, m.unlockedLevel)) : 0;
      return { type: t, swap: !!m.swap, level, unlockedLevel: ul };
    }
    case "state": {
      const level = lvl(m.level);
      if (level === null) return null;
      if (!Array.isArray(m.ch) || m.ch.length !== 2) return null;
      const ch = [];
      for (const c of m.ch) {
        if (!c || !num(c.x, 100000) || !num(c.y, 10000) || !Number.isFinite(c.dir) || typeof c.on !== "boolean") return null;
        ch.push({ x: c.x, y: c.y, dir: c.dir, on: c.on });
      }
      if (!m.S || typeof m.S !== "object" || Array.isArray(m.S) || !Array.isArray(m.S.box) || m.S.box.length > 64) return null;
      const S = clean(m.S, 0);
      if (S === undefined) return null;
      const ul = Number.isInteger(m.unlockedLevel) ? Math.max(0, Math.min(LEVEL_COUNT - 1, m.unlockedLevel)) : 0;
      return { type: t, level, unlockedLevel: ul, ch, S };
    }
  }
  return null;
}

// ---- satu Durable Object = satu room (maks 1 host + 1 guest) ----
export class Room extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.buckets = new WeakMap();
  }

  rejectWs(code, reason) {
    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    server.accept();
    server.close(code, reason);
    return new Response(null, { status: 101, webSocket: client });
  }

  async fetch(req) {
    const url = new URL(req.url);

    if (url.pathname === "/init") {
      if (await this.ctx.storage.get("hostToken")) return new Response("exists", { status: 409 });
      const token = hex(24);
      await this.ctx.storage.put({ hostToken: token, createdAt: Date.now() });
      await this.ctx.storage.setAlarm(Date.now() + FIRST_JOIN_MS);
      return json({ token });
    }

    // --- websocket ---
    const hostToken = await this.ctx.storage.get("hostToken");
    if (!hostToken) return this.rejectWs(4004, "room not found");

    const token = url.searchParams.get("token");
    let role;
    if (token) {
      if (!safeEq(token, hostToken)) return this.rejectWs(4001, "bad token");
      if (this.ctx.getWebSockets("host").length) return this.rejectWs(4003, "host already connected");
      role = "host";
    } else {
      if (!this.ctx.getWebSockets("host").length) return this.rejectWs(4004, "room not found");
      if (this.ctx.getWebSockets("guest").length) return this.rejectWs(4003, "room full");
      role = "guest";
    }

    const pair = new WebSocketPair();
    const [client, server] = Object.values(pair);
    const cid = hex(8);
    this.ctx.acceptWebSocket(server, [role]);
    server.serializeAttachment({ role, cid });
    server.send(JSON.stringify({ type: "ready", cid, role }));
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, msg) {
    if (typeof msg !== "string" || msg.length > MAX_MSG) {
      try { ws.close(1009, "message too large"); } catch (e) {}
      return;
    }
    // rate limit per koneksi
    const now = Date.now();
    let b = this.buckets.get(ws);
    if (!b || now - b.t >= 1000) { b = { t: now, c: 0 }; this.buckets.set(ws, b); }
    b.c++;
    if (b.c > RATE_KICK) { try { ws.close(1008, "rate limit"); } catch (e) {} return; }
    if (b.c > RATE_LIMIT) return;

    const att = ws.deserializeAttachment();
    if (!att) return;
    let m;
    try { m = JSON.parse(msg); } catch (e) { return; }
    const out = sanitize(att.role, m, att.cid);
    if (!out) return;
    out.f = att.cid; // identitas pengirim ditentukan SERVER

    const peers = this.ctx.getWebSockets(att.role === "host" ? "guest" : "host");
    const s = JSON.stringify(out);
    for (const p of peers) { try { p.send(s); } catch (e) {} }
  }

  async webSocketClose(ws) { await this.gone(ws); }
  async webSocketError(ws) { await this.gone(ws); }

  async gone(ws) {
    const att = ws.deserializeAttachment();
    try { ws.close(1000, "bye"); } catch (e) {}
    if (!att) return;
    if (att.role === "host") {
      // host pergi = room selesai
      for (const p of this.ctx.getWebSockets("guest")) {
        try { p.send(JSON.stringify({ type: "bye", f: att.cid })); p.close(4005, "host left"); } catch (e) {}
      }
      await this.ctx.storage.deleteAlarm();
      await this.ctx.storage.deleteAll();
    } else {
      for (const p of this.ctx.getWebSockets("host")) {
        try { p.send(JSON.stringify({ type: "bye", f: att.cid })); } catch (e) {}
      }
    }
  }

  async alarm() {
    const created = (await this.ctx.storage.get("createdAt")) || 0;
    const socks = this.ctx.getWebSockets();
    if (!socks.length || Date.now() - created > ROOM_MAX_MS) {
      for (const s of socks) { try { s.close(4006, "room expired"); } catch (e) {} }
      await this.ctx.storage.deleteAll();
      return;
    }
    await this.ctx.storage.setAlarm(Date.now() + IDLE_CHECK_MS);
  }
}
