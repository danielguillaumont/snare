// The relay protocol (docs/M25-relay.md §3), shared by the Cloudflare Worker and its tests.
// It must behave exactly like internal/relay in Go: both pass the same conformance suite.
//
// db is an adapter over SQLite: db.exec(sql, ...params) returns an array of row objects.

export const ANSWER_BODY = '{"status":"ok"}';
export const MAX_REQUEST_BYTES = 2048;
export const MAX_UA_BYTES = 256;
export const MAX_AUTH_BYTES = 1024;
export const DEFAULT_MAX_STORED = 2000;
export const DEFAULT_MAX_PER_DAY = 1000;
export const DEFAULT_MAX_PER_SOURCE = 100; // per client address (IPv6: per /64) per day
export const TTL_MS = 7 * 24 * 3600 * 1000;
export const MAX_BATCH = 500;

export const SCHEMA = [
  "CREATE TABLE IF NOT EXISTS envelopes (id INTEGER PRIMARY KEY AUTOINCREMENT, at INTEGER NOT NULL, body TEXT NOT NULL)",
  "CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL)",
  "CREATE TABLE IF NOT EXISTS sources (k TEXT PRIMARY KEY, day INTEGER NOT NULL, n INTEGER NOT NULL)",
];

// sourceKey is the address a per-source cap counts: IPv4 as is, IPv6 by its /64.
export function sourceKey(ip) {
  ip = (ip || "").split("%")[0];
  if (!ip.includes(":") || ip.includes(".")) return ip;
  const [l, r = ""] = ip.split("::");
  const left = l ? l.split(":") : [], right = ip.includes("::") && r ? r.split(":") : [];
  const all = [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right];
  return all.slice(0, 4).map((h) => parseInt(h || "0", 16).toString(16)).join(":") + "::/64";
}

export function answer() {
  return new Response(ANSWER_BODY, { status: 200, headers: { "Content-Type": "application/json" } });
}

// keep: under the URL path, or carrying a credential header.
export function keep(path, urlPath, headers) {
  return path.startsWith(urlPath) ||
    !!headers.get("Authorization") || !!headers.get("X-Api-Key") || !!headers.get("Api-Key");
}

// Byte-length cut, as in Go (envelope fields are cut on bytes, then made valid UTF-8 again).
function cut(s, n) {
  if (n <= 0) return "";
  const b = new TextEncoder().encode(s);
  if (b.length <= n) return s;
  return new TextDecoder().decode(b.slice(0, n)).replace(/�+$/, "");
}

function bytes(s) {
  return new TextEncoder().encode(s).length;
}

export function clip(e) {
  e = { ...e };
  e.method = cut(e.method, 16);
  e.host = cut(e.host, 255);
  let room = MAX_REQUEST_BYTES - bytes(e.method) - bytes(e.host);
  e.path = cut(e.path, room);
  e.query = cut(e.query, room - bytes(e.path));
  e.ua = cut(e.ua, MAX_UA_BYTES);
  room = MAX_AUTH_BYTES;
  for (const f of ["authorization", "x_api_key", "api_key"]) {
    e[f] = cut(e[f], room);
    room -= bytes(e[f]);
  }
  return e;
}

function meta(db, k) {
  const rows = db.exec("SELECT v FROM meta WHERE k = ?", k);
  return rows.length ? Number(rows[0].v) : 0;
}

function setMeta(db, k, v) {
  db.exec("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, v);
}

function expire(db, now) {
  db.exec("DELETE FROM envelopes WHERE at < ?", now - TTL_MS);
}

// add stores the envelope unless a cap is reached, then counts a drop. Returns whether stored.
export function add(db, e, now, caps) {
  expire(db, now);
  const day = Math.floor(now / 86400000);
  let count = meta(db, "day") === day ? meta(db, "day_count") : 0;
  const stored = Number(db.exec("SELECT COUNT(*) AS n FROM envelopes")[0].n);
  db.exec("DELETE FROM sources WHERE day <> ?", day);
  const src = sourceKey(e.ip);
  const row = db.exec("SELECT n FROM sources WHERE k = ?", src);
  const fromSrc = row.length ? Number(row[0].n) : 0;
  const kept = stored < caps.maxStored && count < caps.maxPerDay && fromSrc < (caps.maxPerSource ?? DEFAULT_MAX_PER_SOURCE);
  if (kept) {
    db.exec("INSERT INTO sources (k, day, n) VALUES (?, ?, 1) ON CONFLICT(k) DO UPDATE SET n = n + 1", src, day);
    const c = clip(e);
    const body = {
      id: 0, at: new Date(now).toISOString(), ip: c.ip, method: c.method, host: c.host, path: c.path,
    };
    for (const f of ["query", "ua", "authorization", "x_api_key", "api_key"]) {
      if (c[f]) body[f] = c[f];
    }
    db.exec("INSERT INTO envelopes (at, body) VALUES (?, ?)", now, JSON.stringify(body));
    count++;
  } else {
    setMeta(db, "dropped", meta(db, "dropped") + 1);
  }
  setMeta(db, "day", day);
  setMeta(db, "day_count", count);
  return kept;
}

// ack deletes the envelopes up to id, which the laptop has stored (docs/M27-hardening.md §2).
export function ack(db, id) {
  db.exec("DELETE FROM envelopes WHERE id <= ?", id);
}

export function after(db, cursor, limit, now) {
  expire(db, now);
  const envelopes = db.exec("SELECT id, body FROM envelopes WHERE id > ? ORDER BY id LIMIT ?", cursor, limit)
    .map((r) => ({ ...JSON.parse(r.body), id: Number(r.id) }));
  return { dropped: meta(db, "dropped"), envelopes };
}

// Constant-time string comparison.
export function same(a, b) {
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return d === 0;
}

export function validate(cfg) {
  const u = cfg.urlPath || "";
  if (u.length < 3 || !u.startsWith("/") || !u.endsWith("/")) throw new Error("URL_PATH must start and end with /");
  if (!/^\/[0-9a-f]{32}$/.test(cfg.pollPath || "")) throw new Error("POLL_PATH must be / and 32 hex characters");
  if ((cfg.key || "").length < 32) throw new Error("RELAY_KEY must be at least 32 characters");
}

// handle answers one request. store is { add(envelope) -> bool, ack(id), after(cursor) -> batch }.
export async function handle(request, cfg, store) {
  const url = new URL(request.url);
  if (request.body) await request.arrayBuffer().catch(() => {}); // bodies are never kept
  const auth = request.headers.get("Authorization") || "";
  const authed = request.method === "GET" && url.pathname === cfg.pollPath &&
    same(auth.startsWith("Bearer ") ? auth.slice(7) : auth, cfg.key);
  if (authed) {
    const a = url.searchParams.get("after");
    let cursor = 0;
    if (a !== null && a !== "") {
      if (!/^\d+$/.test(a)) {
        return new Response('{"error":"after must be an envelope id"}', { status: 400, headers: { "Content-Type": "application/json" } });
      }
      cursor = Number(a);
    }
    if (cursor > 0) await store.ack(cursor); // polling after an id acknowledges it
    const b = await store.after(cursor);
    return new Response(JSON.stringify({ url_path: cfg.urlPath, dropped: b.dropped, envelopes: b.envelopes }),
      { status: 200, headers: { "Content-Type": "application/json" } });
  }
  if (url.pathname !== cfg.pollPath && keep(url.pathname, cfg.urlPath, request.headers)) {
    await store.add({
      ip: request.headers.get("CF-Connecting-IP") || "",
      method: request.method, host: url.host, path: url.pathname, query: url.search.replace(/^\?/, ""),
      ua: request.headers.get("User-Agent") || "",
      authorization: request.headers.get("Authorization") || "",
      x_api_key: request.headers.get("X-Api-Key") || "",
      api_key: request.headers.get("Api-Key") || "",
    });
  }
  return answer();
}
