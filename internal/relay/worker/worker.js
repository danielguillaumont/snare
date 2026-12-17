// Snare relay as a Cloudflare Worker (docs/M25-relay.md). One SQLite-backed Durable Object
// holds the envelopes: the free plan allows 100,000 rows written a day, where KV allows 1,000.
import { DurableObject } from "cloudflare:workers";
import * as core from "./core.js";

export class RelayStore extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.db = { exec: (q, ...p) => ctx.storage.sql.exec(q, ...p).toArray() };
    for (const s of core.SCHEMA) this.db.exec(s);
    this.caps = {
      maxStored: Number(env.MAX_STORED) || core.DEFAULT_MAX_STORED,
      maxPerDay: Number(env.MAX_PER_DAY) || core.DEFAULT_MAX_PER_DAY,
      maxPerSource: Number(env.MAX_PER_SOURCE) || core.DEFAULT_MAX_PER_SOURCE,
    };
  }

  async add(e) {
    return this.ctx.storage.transactionSync(() => core.add(this.db, e, Date.now(), this.caps));
  }

  async ack(id) {
    this.ctx.storage.transactionSync(() => core.ack(this.db, id));
  }

  async after(cursor) {
    return core.after(this.db, cursor, core.MAX_BATCH, Date.now());
  }
}

export default {
  async fetch(request, env) {
    const cfg = { urlPath: env.URL_PATH, pollPath: env.POLL_PATH, key: env.RELAY_KEY };
    try {
      core.validate(cfg);
    } catch {
      return core.answer(); // misconfigured: still say nothing
    }
    const stub = env.RELAY.get(env.RELAY.idFromName("relay"));
    return core.handle(request, cfg, { add: (e) => stub.add(e), ack: (id) => stub.ack(id), after: (c) => stub.after(c) });
  },
};
