// orca-bridge relay: the always-on half.
//
// Duet talks MCP to POST /mcp. The laptop keeps one outbound WebSocket open to
// /agent. While it is connected, tool calls are forwarded to it. While it is
// not, reads are answered from the last uploaded snapshot and proposals wait in
// a mailbox that is delivered when the laptop returns.
//
// The relay can never make the laptop do anything except run one of its own
// tools; the only write among those enqueues a proposal that still needs a
// human approval at the laptop.
//
// What Duet is told (tool list and instructions) is fixed at deploy time in
// manifest.json, generated with `orca-bridge manifest`. The laptop connection
// cannot change it.

import { DurableObject } from "cloudflare:workers";
import manifest from "./manifest.json";

const PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const CALL_TIMEOUT_MS = 6000;
const MAX_REQUEST_BYTES = 64 * 1024;
const MAX_SNAPSHOT_BYTES = 512 * 1024;
const MAX_MAILBOX = 20;
const MAX_TITLE = 120;
const MAX_BODY = 4000;
const MAX_AGENT_MESSAGE_BYTES = 1024 * 1024;
const TOOL_NAMES = new Set(manifest.tools.map((t) => t.name));

/** Drop control, bidi and invisible characters; keep newlines only when asked. */
const printable = (s, keepNewlines = false) =>
  String(s ?? "")
    .toWellFormed()
    .replace(/[\u2028\u2029]/g, "\n")
    .replace(keepNewlines ? /[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/g : /[\u0000-\u001f\u007f-\u009f]/g, keepNewlines ? "" : " ")
    .replace(/[\u00ad\u061c\u180e\ufeff\u200b-\u200f\u202a-\u202e\u2060-\u206f\ufff9-\ufffb]/g, "");
const ownerName = (s) => String(s ?? "").replace(/[^\p{L}\p{N} ._\-]/gu, "").trim().slice(0, 40);

const json = (body, status = 200, headers = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
const rpcError = (id, code, message) => ({ jsonrpc: "2.0", id: id ?? null, error: { code, message } });
const rpcResult = (id, result) => ({ jsonrpc: "2.0", id, result });
const text = (t) => ({ content: [{ type: "text", text: t }], isError: false });

async function sha256(s) {
  return crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
}
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

/** Constant-time comparison of a presented bearer token against a secret. */
async function authorized(request, secret) {
  if (!secret) return false;
  const header = request.headers.get("authorization") || "";
  if (!header.startsWith("Bearer ")) return false;
  const [a, b] = await Promise.all([sha256(header.slice(7)), sha256(secret)]);
  return crypto.subtle.timingSafeEqual(a, b);
}

function ago(ms) {
  const m = Math.max(0, Math.round(ms / 60000));
  if (m < 60) return `${m} min`;
  if (m < 48 * 60) return `${Math.round(m / 60)} h`;
  return `${Math.round(m / 1440)} d`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/healthz") return json({ ok: true });
    const hub = env.HUB.get(env.HUB.idFromName("hub"));

    if (url.pathname === "/agent") {
      if (!(await authorized(request, env.AGENT_TOKEN))) return json({ error: "unauthorized" }, 401);
      if (request.headers.get("upgrade") !== "websocket") return json({ error: "websocket required" }, 426);
      return hub.fetch(request);
    }

    if (url.pathname === "/mcp") {
      if (!(await authorized(request, env.CONNECTOR_TOKEN)))
        return json({ error: "unauthorized" }, 401, { "www-authenticate": "Bearer" });
      if (request.method !== "POST") return json({ error: "method not allowed" }, 405, { allow: "POST" });
      const raw = await request.text();
      if (raw.length > MAX_REQUEST_BYTES) return json(rpcError(null, -32600, "Request too large"), 413);
      let msg;
      try {
        msg = JSON.parse(raw);
      } catch {
        return json(rpcError(null, -32700, "Parse error"), 400);
      }
      if (!msg || typeof msg !== "object" || Array.isArray(msg) || msg.jsonrpc !== "2.0")
        return json(rpcError(null, -32600, "Invalid Request"), 400);
      if (typeof msg.method !== "string") return new Response(null, { status: 202 }); // a client response
      if (msg.id === undefined || msg.id === null) return new Response(null, { status: 202 }); // notification
      return json(await hub.handle(msg));
    }
    return json({ error: "not found" }, 404);
  },
};

export class Hub extends DurableObject {
  constructor(ctx, env) {
    super(ctx, env);
    this.pending = new Map(); // call id -> resolve
    this.sql = ctx.storage.sql;
    this.sql.exec(`CREATE TABLE IF NOT EXISTS kv (k TEXT PRIMARY KEY, v TEXT NOT NULL);
      CREATE TABLE IF NOT EXISTS mailbox (
        key TEXT PRIMARY KEY, ikey TEXT NOT NULL, title TEXT NOT NULL, details TEXT NOT NULL,
        project TEXT NOT NULL, created INTEGER NOT NULL);`);
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  get(k) {
    const row = this.sql.exec("SELECT v FROM kv WHERE k = ?", k).toArray()[0];
    return row ? JSON.parse(row.v) : null;
  }
  put(k, v) {
    this.sql.exec("INSERT INTO kv (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v", k, JSON.stringify(v));
  }
  mailbox() {
    return this.sql.exec("SELECT key, ikey, title, details, project, created FROM mailbox ORDER BY created").toArray();
  }
  agent() {
    return this.ctx.getWebSockets().find((ws) => ws.readyState === WebSocket.OPEN) ?? null;
  }

  // ---- laptop side ------------------------------------------------------

  async fetch() {
    for (const old of this.ctx.getWebSockets()) old.close(1012, "replaced by a newer connection");
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  sendMailbox(ws) {
    const items = this.mailbox();
    if (items.length) ws.send(JSON.stringify({ type: "mailbox", items }));
  }

  async webSocketMessage(ws, data) {
    if (typeof data !== "string" || data.length > MAX_AGENT_MESSAGE_BYTES) return;
    let m;
    try {
      m = JSON.parse(data);
    } catch {
      return;
    }
    if (!m || typeof m !== "object" || Array.isArray(m)) return;
    if (m.type === "result" && this.pending.has(m.id)) {
      this.pending.get(m.id)(typeof m.text === "string" ? m.text : null);
    } else if (m.type === "hello") {
      // Only a version label is taken from the laptop.
      const version = /^[\w.\-]{1,20}$/.test(String(m.version ?? "")) ? String(m.version) : "0";
      this.put("hello", { version });
      this.sendMailbox(ws);
    } else if (m.type === "snapshot") {
      if (data.length <= MAX_SNAPSHOT_BYTES && typeof m.now === "string" && Array.isArray(m.workspaces)) {
        const ok = (w) => w && typeof w.name === "string" && typeof w.hay === "string" && typeof w.text === "string";
        this.put("snapshot", { at: Date.now(), now: m.now, workspaces: m.workspaces.filter(ok) });
      }
      this.sendMailbox(ws); // retry anything the laptop could not take earlier
    } else if (m.type === "ack" && Array.isArray(m.keys)) {
      for (const key of m.keys) this.sql.exec("DELETE FROM mailbox WHERE key = ?", String(key));
    }
  }

  webSocketClose(ws) {
    // A replaced connection finishing its close must not cancel calls already sent on the new one.
    if (!this.ctx.getWebSockets().some((o) => o !== ws && o.readyState === WebSocket.OPEN)) this.dropPending();
    try {
      ws.close();
    } catch {}
  }
  webSocketError() {
    this.dropPending();
  }
  dropPending() {
    for (const resolve of this.pending.values()) resolve(null);
  }

  /** Ask the laptop to run a tool. Resolves to its text, or null if it is away. */
  async callAgent(tool, args) {
    const ws = this.agent();
    if (!ws) return null;
    const id = crypto.randomUUID();
    let timer;
    const answer = await new Promise((resolve) => {
      this.pending.set(id, resolve);
      timer = setTimeout(() => resolve(undefined), CALL_TIMEOUT_MS);
      try {
        ws.send(JSON.stringify({ type: "call", id, tool, args }));
      } catch {
        resolve(null);
      }
    });
    clearTimeout(timer);
    this.pending.delete(id);
    if (answer === undefined) {
      console.warn(`call ${tool} timed out after ${CALL_TIMEOUT_MS} ms; dropping the socket`);
      // Half-open socket (laptop asleep): drop it so later calls answer offline at once.
      try {
        ws.close(1011, "call timed out");
      } catch {}
      return null;
    }
    return answer;
  }

  // ---- Duet side --------------------------------------------------------

  async handle(msg) {
    const hello = this.get("hello") ?? {};
    const owner = ownerName(this.env.OWNER) || "el usuario";
    switch (msg.method) {
      case "initialize": {
        const asked = msg.params?.protocolVersion;
        return rpcResult(msg.id, {
          protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : PROTOCOL_VERSIONS[0],
          capabilities: { tools: {} },
          serverInfo: { name: "orca-bridge", version: String(hello.version || "0") },
          instructions: manifest.instructions.replaceAll("{owner}", owner),
        });
      }
      case "ping":
        return rpcResult(msg.id, {});
      case "tools/list":
        return rpcResult(msg.id, { tools: manifest.tools });
      case "tools/call": {
        const name = msg.params?.name;
        const args = msg.params?.arguments ?? {};
        if (typeof name !== "string" || !TOOL_NAMES.has(name)) return rpcError(msg.id, -32602, "Unknown tool");
        if (!args || typeof args !== "object" || Array.isArray(args)) return rpcError(msg.id, -32602, "Invalid arguments");
        const live = await this.callAgent(name, args);
        return rpcResult(msg.id, text(live ?? (await this.offline(name, args, owner))));
      }
      default:
        return rpcError(msg.id, -32601, `Method not found: ${msg.method}`);
    }
  }

  async offline(name, args, owner) {
    const AWAY = `el computador de ${owner} está apagado o dormido`;
    const snap = this.get("snapshot");
    const stamp = snap
      ? `ÚLTIMA FOTO, de hace ${ago(Date.now() - snap.at)}: ${AWAY}. Los tiempos «hace…» de abajo se cuentan desde esa foto.`
      : "";
    switch (name) {
      case "orca_now":
        return snap ? `${stamp}\n\n${snap.now}` : `Sin datos: ${AWAY} y todavía no hay ninguna foto guardada.`;

      case "orca_workspace": {
        if (!snap) return `Sin datos: ${AWAY} y todavía no hay ninguna foto guardada.`;
        const q = String(args.name ?? "").trim().toLowerCase().slice(0, 120);
        if (!q) return "Falta el nombre del workspace.";
        let hits = snap.workspaces.filter((w) => w.name === q);
        if (!hits.length) hits = snap.workspaces.filter((w) => String(w.hay).includes(q));
        if (!hits.length) return "No hay ningún workspace que coincida en la última foto. Usa orca_now para ver los nombres.";
        const more = hits.length > 3 ? `\n… ${hits.length - 3} coincidencias más; sé más específico.` : "";
        return `${stamp}\n\n${hits.slice(0, 3).map((w) => w.text).join("\n")}${more}`;
      }

      case "orca_history_search":
        return `El historial de sesiones solo vive en ese computador y ${AWAY}. Vuelve a intentarlo más tarde.`;

      case "orca_propose_task": {
        const norm = (s) => String(s ?? "").split(/\s+/).filter(Boolean).join(" ");
        const title = norm(printable(args.title)).slice(0, MAX_TITLE);
        const details = printable(args.details, true).trim().slice(0, MAX_BODY);
        const project = norm(printable(args.project)).slice(0, 80);
        const ikey = String(args.idempotency_key ?? "").trim().slice(0, 200);
        if (!title || !details) return "No se encoló: faltan el título o los detalles.";
        const key = ikey ? `k:${hex(await sha256(ikey))}` : `c:${hex(await sha256(`${title}\n${norm(details)}\n${project}`))}`;
        if (this.sql.exec("SELECT 1 FROM mailbox WHERE key = ?", key).toArray().length)
          return `Ya estaba en el buzón (no se duplicó). ${AWAY[0].toUpperCase()}${AWAY.slice(1)}; se entregará cuando vuelva. Nada se ha ejecutado.`;
        if (this.mailbox().length >= MAX_MAILBOX)
          return `No se encoló: el buzón ya tiene ${MAX_MAILBOX} propuestas esperando a que vuelva el computador de ${owner}.`;
        this.sql.exec(
          "INSERT INTO mailbox (key, ikey, title, details, project, created) VALUES (?, ?, ?, ?, ?, ?)",
          key, ikey, title, details, project, Date.now());
        return `Guardada en el buzón: ${AWAY}. Se entregará a su cola cuando vuelva. Nada se ha ejecutado y seguirá necesitando su aprobación.`;
      }

      case "orca_proposals": {
        const items = this.mailbox();
        const head = `El computador de ${owner} no responde ahora, así que no se ve el estado de las propuestas ya entregadas.`;
        if (!items.length) return `${head} No hay propuestas esperando en el buzón.`;
        return `${head}\nEn el buzón, sin entregar todavía (${items.length}):\n${items
          .map((p) => `- ${p.title} · hace ${ago(Date.now() - p.created)}`)
          .join("\n")}`;
      }
      default:
        return `No disponible: ${AWAY}.`;
    }
  }
}
