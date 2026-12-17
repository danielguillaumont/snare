// Unit tests for the Worker's protocol code, on Node's built-in SQLite: node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import * as core from "./core.js";

function memdb() {
  const d = new DatabaseSync(":memory:");
  const db = {
    exec: (q, ...p) => {
      const st = d.prepare(q);
      return /^\s*(SELECT)/i.test(q) ? st.all(...p) : (st.run(...p), []);
    },
  };
  for (const s of core.SCHEMA) db.exec(s);
  return db;
}

const caps = { maxStored: 5, maxPerDay: 3 };
const T0 = Date.UTC(2026, 11, 12, 10, 0, 0);

test("cursor, expiry and both caps", () => {
  const db = memdb();
  for (let i = 0; i < 4; i++) core.add(db, { path: "/p", method: "GET", host: "h", ip: "1" }, T0, caps);
  let b = core.after(db, 0, 100, T0);
  assert.equal(b.envelopes.length, 3);
  assert.equal(b.dropped, 1);
  const last = b.envelopes[2].id;
  assert.equal(core.after(db, last, 100, T0).envelopes.length, 0);

  const day2 = T0 + 24 * 3600e3;
  for (let i = 0; i < 3; i++) core.add(db, { path: "/q", method: "GET", host: "h", ip: "1" }, day2, caps);
  b = core.after(db, 0, 100, day2);
  assert.equal(b.envelopes.length, 5); // stored cap
  assert.equal(b.dropped, 2);

  const expiry = Date.UTC(2026, 11, 19, 10, 0, 1);
  assert.equal(core.after(db, 0, 100, expiry).envelopes.length, 2);
  core.add(db, { path: "/r", method: "GET", host: "h", ip: "1" }, expiry + 24 * 3600e3, caps);
  b = core.after(db, last, 100, expiry + 24 * 3600e3);
  assert.equal(b.envelopes.length, 1);
  assert.ok(b.envelopes[0].id > last, "ids are never reused");
  assert.equal(b.envelopes[0].path, "/r");
  assert.equal(b.envelopes[0].at, new Date(expiry + 24 * 3600e3).toISOString());
});

test("clip caps fields like the Go relay", () => {
  const e = core.clip({ method: "GET", host: "h", path: "/" + "p".repeat(3000), query: "q".repeat(3000),
    ua: "u".repeat(1000), authorization: "a".repeat(2000), x_api_key: "k", api_key: "k" });
  assert.ok(e.method.length + e.host.length + e.path.length + e.query.length <= core.MAX_REQUEST_BYTES);
  assert.ok(e.ua.length <= core.MAX_UA_BYTES);
  assert.ok(e.authorization.length + e.x_api_key.length + e.api_key.length <= core.MAX_AUTH_BYTES);
});

test("validate refuses fingerprintable or weak settings", () => {
  const good = { urlPath: "/api/v2/", pollPath: "/" + "ab".repeat(16), key: "k".repeat(32) };
  core.validate(good);
  for (const bad of [{ ...good, urlPath: "/" }, { ...good, pollPath: "/_snare/poll" }, { ...good, key: "short" }]) {
    assert.throws(() => core.validate(bad));
  }
});

test("handle: identical answers, prefilter, poll", async () => {
  const db = memdb();
  const cfg = { urlPath: "/api/v2/", pollPath: "/" + "ab".repeat(16), key: "k".repeat(32) };
  const store = { add: async (e) => core.add(db, e, T0, caps), ack: async (id) => core.ack(db, id), after: async (c) => core.after(db, c, 500, T0) };
  const base = "https://relay.example.net";
  const bodies = [];
  for (const [url, init] of [
    [base + "/api/v2/tok?layer=egress", { headers: { "User-Agent": "curl/8.5.0", "CF-Connecting-IP": "203.0.113.9" } }],
    [base + "/wp-login.php", {}],
    [base + cfg.pollPath, { headers: { Authorization: "Bearer wrong" } }],
    [base + "/v1/charges", { method: "POST", body: "SECRET=1", headers: { Authorization: "Bearer stolen" } }],
  ]) {
    const r = await core.handle(new Request(url, init), cfg, store);
    bodies.push([r.status, r.headers.get("Content-Type"), await r.text()]);
  }
  for (const b of bodies) assert.deepEqual(b, [200, "application/json", core.ANSWER_BODY]);
  const r = await core.handle(new Request(base + cfg.pollPath + "?after=0", { headers: { Authorization: "Bearer " + cfg.key } }), cfg, store);
  const b = await r.json();
  assert.equal(b.url_path, "/api/v2/");
  assert.equal(b.envelopes.length, 2);
  assert.equal(b.envelopes[0].ip, "203.0.113.9");
  assert.equal(b.envelopes[0].query, "layer=egress");
  assert.equal(b.envelopes[1].authorization, "Bearer stolen");
  assert.ok(!JSON.stringify(b).includes("SECRET"));
  const bad = await core.handle(new Request(base + cfg.pollPath + "?after=x", { headers: { Authorization: "Bearer " + cfg.key } }), cfg, store);
  assert.equal(bad.status, 400);
});

// docs/M27-hardening.md §2: the same cases as TestStoreAckDeletesAndPerSourceCap in Go.
test("acknowledged polls delete; one source can't fill the day", () => {
  const db = memdb();
  const c = { maxStored: 10, maxPerDay: 100, maxPerSource: 3 };
  for (let i = 0; i < 5; i++) core.add(db, { path: "/flood", ip: "198.51.100.7" }, T0, c);
  for (const ip of ["203.0.113.1", "2001:db8:1:2:aaaa::1", "2001:db8:1:2:bbbb::2", "2001:db8:1:3::1"]) {
    core.add(db, { path: "/hit", ip }, T0, c);
  }
  let b = core.after(db, 0, 100, T0);
  assert.equal(b.envelopes.length, 7);
  assert.equal(b.dropped, 2);
  for (let i = 0; i < 3; i++) core.add(db, { path: "/v6", ip: "2001:db8:1:2::" + "abc"[i] }, T0, c);
  b = core.after(db, 0, 100, T0);
  assert.equal(b.envelopes.length, 8);
  assert.equal(b.dropped, 4);
  const last = b.envelopes.at(-1).id;
  core.ack(db, last);
  assert.equal(core.after(db, 0, 100, T0).envelopes.length, 0);
  core.add(db, { path: "/next", ip: "192.0.2.50" }, T0, c);
  b = core.after(db, last, 100, T0);
  assert.equal(b.envelopes.length, 1);
  assert.ok(b.envelopes[0].id > last);
  assert.ok(core.add(db, { path: "/flood", ip: "198.51.100.7" }, T0 + 24 * 3600e3, c), "source cap resets daily");
});

test("sourceKey groups IPv6 by /64", () => {
  assert.equal(core.sourceKey("2001:db8:1:2::a"), core.sourceKey("2001:0db8:0001:0002:ffff::1"));
  assert.notEqual(core.sourceKey("2001:db8:1:2::a"), core.sourceKey("2001:db8:1:3::a"));
  assert.equal(core.sourceKey("::1"), "0:0:0:0::/64");
  assert.equal(core.sourceKey("203.0.113.1"), "203.0.113.1");
  assert.equal(core.sourceKey(""), "");
});
