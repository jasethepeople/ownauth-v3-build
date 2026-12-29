#!/usr/bin/env bun
/*
 * OwnAuth backup service for Foundry (tailnet-only).
 *
 * Stores ONE encrypted vault envelope per paired device, opaquely — the
 * server never holds the vault password and cannot decrypt anything.
 *
 * Endpoints:
 *   POST /pair     { pairing_code, recovery_code_hash } -> { device_id, token }
 *   POST /backup   Authorization: Bearer <token>; body = vault envelope -> 200
 *   POST /restore  { recovery_code, device_id? }        -> { blob, device_id, token }
 *   GET  /health                                        -> { ok, devices, time }
 *
 * Run:      bun server/server.js serve
 * Pair:     bun server/server.js pair      (prints a 10-minute, single-use code)
 *
 * Environment:
 *   OWNAUTH_DATA_DIR      where state and blobs live   (default ./data)
 *   OWNAUTH_BIND          listen address               (default 127.0.0.1; tailnet/loopback only)
 *   OWNAUTH_PORT          listen port                  (default 8940)
 *   TELEGRAM_BOT_TOKEN    Telegram alert bot token     (optional; alerts log to console if unset)
 *   TELEGRAM_CHAT_ID      Telegram chat id             (optional)
 *
 * Secrets policy: blobs, tokens, pairing codes and recovery codes are never
 * written to the log. Tokens, pairing codes and recovery codes are stored
 * only as hashes. The blob itself is ciphertext made on the phone.
 */
import http from "node:http";
import crypto from "node:crypto";
import net from "node:net";
import fs from "node:fs";
import path from "node:path";
import https from "node:https";

const SEVEN_DAYS_MS = 7 * 24 * 60 * 60 * 1000;
const PAIRING_TTL_MS = 10 * 60 * 1000;
const ENVELOPE_MAGIC = "ownauth-vault-v1";
const CODE_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"; // no I, L, O, 0, 1
const RESTORE_MAX_FAILURES = 5;          // failed /restore attempts ...
const RESTORE_LOCKOUT_MS = 60 * 60 * 1000; // ... per hour per client IP, then lockout
const FAILING_UPLOAD_ALERT_AT = 5;       // server-side rejected-upload streak that triggers one alert

/* ---------- small helpers ---------- */
const sha256 = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
const timingSafeEq = (a, b) => {
  const ab = Buffer.from(String(a));
  const bb = Buffer.from(String(b));
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
};
function randomCode(groups, len) {
  let out = "";
  for (let g = 0; g < groups; g++) {
    if (g) out += "-";
    for (let i = 0; i < len; i++) out += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
  }
  return out;
}
export function verifyRecoveryHash(code, rec) {
  try {
    const salt = Buffer.from(rec.salt, "base64");
    const derived = crypto.pbkdf2Sync(String(code).normalize("NFKC"), salt, rec.iterations, 32, "sha256");
    return timingSafeEq(derived.toString("base64"), rec.hash);
  } catch {
    return false;
  }
}

/* ---------- allowed bind addresses: loopback + private/tailnet ranges ---------- */
export function bindAllowed(addr) {
  if (addr === "localhost") return true;
  if (net.isIP(addr) === 4) {
    const o = addr.split(".").map(Number);
    if (o[0] === 127) return true;               // loopback
    if (o[0] === 10) return true;                // RFC1918
    if (o[0] === 192 && o[1] === 168) return true;
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true; // Tailscale CGNAT range
    return false;
  }
  if (net.isIP(addr) === 6) {
    const a = addr.toLowerCase();
    return a === "::1" || a.startsWith("fd");    // loopback / ULA (tailnet)
  }
  return false;
}

/* ---------- persistence ---------- */
function loadData(dataDir) {
  fs.mkdirSync(path.join(dataDir, "blobs"), { recursive: true });
  const statePath = path.join(dataDir, "state.json");
  let state = { devices: [] };
  try { state = JSON.parse(fs.readFileSync(statePath, "utf8")); } catch { /* first run */ }
  state.devices ||= [];
  return { statePath, state };
}
function saveState(statePath, state) {
  const tmp = statePath + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, statePath);
}
const blobPath = (dataDir, id) => path.join(dataDir, "blobs", id.replace(/[^A-Za-z0-9_-]/g, "") + ".blob");

/* ---------- Telegram (the three quiet alerts; nothing else, ever) ---------- */
async function defaultNotify(text, env) {
  const { botToken, chatId } = env;
  if (!botToken || !chatId) {
    console.log(`[alert, telegram not configured] ${text}`);
    return;
  }
  const payload = JSON.stringify({ chat_id: chatId, text });
  await new Promise((resolve) => {
    const req = https.request({
      hostname: "api.telegram.org", path: `/bot${botToken}/sendMessage`, method: "POST",
      headers: { "content-type": "application/json", "content-length": Buffer.byteLength(payload) },
      timeout: 10000,
    }, (res) => { res.resume(); res.on("end", resolve); res.on("close", resolve); });
    req.on("error", () => resolve());
    req.write(payload);
    req.end();
  });
}

/* ---------- pending pairing codes (hashed on disk; plaintext never stored) ---------- */
function pendingPairingPath(dataDir) { return path.join(dataDir, "pending-pairing.json"); }
function writePendingPairing(dataDir, code) {
  fs.writeFileSync(pendingPairingPath(dataDir), JSON.stringify({
    code_sha256: sha256(code), expires_at: Date.now() + PAIRING_TTL_MS,
  }));
}
function takePendingPairing(dataDir, code) {
  const p = pendingPairingPath(dataDir);
  let pend = null;
  try { pend = JSON.parse(fs.readFileSync(p, "utf8")); } catch { return false; }
  if (!pend || pend.expires_at < Date.now()) return false;
  if (!timingSafeEq(pend.code_sha256, sha256(code))) return false;
  fs.writeFileSync(p, "{}"); // single use
  return true;
}
export function createPairingCode(dataDir) {
  fs.mkdirSync(dataDir, { recursive: true });
  const code = randomCode(2, 5); // e.g. K3M7P-QW9RT — short, owner types it once
  writePendingPairing(dataDir, code);
  return code;
}

/* ---------- the server ---------- */
export function createServer(opts = {}) {
  const dataDir = opts.dataDir || process.env.OWNAUTH_DATA_DIR || path.join(process.cwd(), "data");
  const bind = opts.bind !== undefined ? opts.bind : (process.env.OWNAUTH_BIND || "127.0.0.1");
  const port = Number(opts.port !== undefined ? opts.port : (process.env.OWNAUTH_PORT || 8940));
  const telegram = { botToken: process.env.TELEGRAM_BOT_TOKEN, chatId: process.env.TELEGRAM_CHAT_ID };
  const notify = opts.notify || ((text) => defaultNotify(text, telegram));
  const watchIntervalMs = opts.watchIntervalMs !== undefined ? opts.watchIntervalMs : 24 * 60 * 60 * 1000;
  const now = opts.now || (() => Date.now());

  const { statePath, state } = loadData(dataDir);
  const restoreFailures = new Map(); // ip -> { count, firstAt, lockoutUntil } (memory only)

  function save() { saveState(statePath, state); }

  function deviceByToken(token) {
    if (!token) return null;
    const h = sha256(token);
    return state.devices.find((d) => d.token_hash && timingSafeEq(d.token_hash, h)) || null;
  }

  async function checkSilence() {
    const t = now();
    for (const d of state.devices) {
      const lastBackup = d.blob_updated_at || d.created_at;
      if (t - lastBackup > SEVEN_DAYS_MS && !d.silent_alert_sent) {
        d.silent_alert_sent = true;
        save();
        await notify(`OwnAuth: no backup from your phone in 7 days — open the app once while on your home network.`);
      }
    }
  }
  let watchTimer = null;
  function startWatcher() {
    if (watchIntervalMs > 0) watchTimer = setInterval(checkSilence, watchIntervalMs);
    if (watchTimer && typeof watchTimer.unref === "function") watchTimer.unref();
  }
  function stopWatcher() { if (watchTimer) clearInterval(watchTimer); watchTimer = null; }

  if (opts.bind !== undefined && !bindAllowed(opts.bind)) {
    throw new Error(`refusing to bind ${opts.bind}: tailnet/loopback only`);
  }

  const server = http.createServer(async (req, res) => {
    const ip = req.socket.remoteAddress || "unknown";
    const done = (status, obj) => {
      res.writeHead(status, {
        "content-type": "application/json",
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, POST, OPTIONS",
        "access-control-allow-headers": "content-type, authorization",
      });
      if (status >= 400) console.log(`${new Date().toISOString()} ${req.method} ${req.url} -> ${status}`);
      res.end(JSON.stringify(obj || { ok: status < 400 }));
    };
    try {
      const url = new URL(req.url, "http://localhost");      if (req.method === "OPTIONS") return done(204);
      if (req.method === "GET" && url.pathname === "/health") {
        return done(200, { ok: true, devices: state.devices.length, time: new Date(now()).toISOString() });
      }

      if (req.method === "POST" && url.pathname === "/pair") {
        const body = await readJson(req);
        if (!body || !takePendingPairing(dataDir, String(body.pairing_code || ""))) {
          return done(400, { error: "invalid or expired pairing code" });
        }
        const rec = body.recovery_code_hash;
        if (!rec || rec.alg !== "PBKDF2-SHA-256" || !rec.salt || !rec.hash || !Number.isInteger(rec.iterations) || rec.iterations < 100000) {
          return done(400, { error: "invalid recovery code hash" });
        }
        const deviceId = "dev-" + crypto.randomBytes(8).toString("hex");
        const token = crypto.randomBytes(24).toString("base64url");
        state.devices.push({
          device_id: deviceId, token_hash: sha256(token),
          recovery_code_hash: { alg: rec.alg, iterations: rec.iterations, salt: rec.salt, hash: rec.hash },
          created_at: now(), blob_updated_at: null, last_seen: now(),
          silent_alert_sent: false, rejected_uploads: 0, failure_alert_sent: false,
          restore_device_ids: [],
        });
        save();
        console.log(`${new Date().toISOString()} pair -> 200 device=${deviceId}`);
        return done(200, { device_id: deviceId, token });
      }

      if (req.method === "POST" && url.pathname === "/backup") {
        const dev = deviceByToken(bearer(req));
        if (!dev) return done(401, { error: "unknown device token" });
        const raw = await readRaw(req, 2 * 1024 * 1024);
        let env;
        try { env = JSON.parse(raw.toString("utf8")); } catch { return done(400, { error: "not an envelope" }); }
        if (!env || env.magic !== ENVELOPE_MAGIC) {
          await svc_rejectedUpload(dev);
          return done(400, { error: "not an envelope" });
        }
        fs.writeFileSync(blobPath(dataDir, dev.device_id), raw);
        dev.blob_updated_at = now();
        dev.last_seen = now();
        dev.rejected_uploads = 0;
        dev.failure_alert_sent = false;
        dev.silent_alert_sent = false; // backup arrived: the 7-day alert re-arms
        save();
        console.log(`${new Date().toISOString()} backup -> 200 device=${dev.device_id}`);
        return done(200, { ok: true });
      }

      if (req.method === "POST" && url.pathname === "/restore") {
        const rl = restoreFailures.get(ip) || { count: 0, firstAt: now(), lockoutUntil: 0 };
        if (rl.lockoutUntil > now()) return done(429, { error: "too many attempts; try again later" });
        const body = await readJson(req);
        const code = body && body.recovery_code;
        const claimedDeviceId = body && body.device_id;
        if (typeof code !== "string" || !code.trim()) {
          bumpRestoreFailure(rl, ip);
          return done(400, { error: "missing recovery code" });
        }
        const dev = state.devices.find((d) => d.recovery_code_hash && verifyRecoveryHash(code.trim(), d.recovery_code_hash));
        if (!dev) {
          bumpRestoreFailure(rl, ip);
          return done(403, { error: "recovery code not accepted" });
        }
        const blobFile = blobPath(dataDir, dev.device_id);
        if (!fs.existsSync(blobFile)) return done(404, { error: "no backup stored for this recovery code" });
        // a device id never seen before on this record: one Telegram message, immediately
        if (claimedDeviceId && !dev.restore_device_ids.includes(claimedDeviceId) && claimedDeviceId !== dev.device_id) {
          dev.restore_device_ids.push(claimedDeviceId);
          save();
          await notify("OwnAuth: a restore was requested from a new device.");
        }
        // rebind: the restoring device becomes the record's device and gets a fresh token
        const newToken = crypto.randomBytes(24).toString("base64url");
        dev.token_hash = sha256(newToken);
        dev.last_seen = now();
        dev.rejected_uploads = 0;
        save();
        restoreFailures.delete(ip);
        console.log(`${new Date().toISOString()} restore -> 200 device=${dev.device_id}`);
        return done(200, {
          blob: JSON.parse(fs.readFileSync(blobFile, "utf8")),
          device_id: dev.device_id,
          token: newToken,
        });
      }

      return done(404, { error: "not found" });
    } catch (err) {
      console.log(`${new Date().toISOString()} error ${err.message}`);
      return done(500, { error: "internal error" });
    }
  });

  async function svc_rejectedUpload(dev) { // repeated rejected uploads: one quiet alert
    dev.rejected_uploads = (dev.rejected_uploads || 0) + 1;
    if (dev.rejected_uploads >= FAILING_UPLOAD_ALERT_AT && !dev.failure_alert_sent) {
      dev.failure_alert_sent = true;
      save();
      await notify("OwnAuth: your phone has repeatedly failed to back up. Check the app.");
    } else save();
  }

  function bumpRestoreFailure(rl, ip) {
    const t = now();
    if (t - rl.firstAt > 60 * 60 * 1000) { rl.count = 0; rl.firstAt = t; }
    rl.count += 1;
    if (rl.count >= RESTORE_MAX_FAILURES) rl.lockoutUntil = t + RESTORE_LOCKOUT_MS;
    restoreFailures.set(ip, rl);
  }

  server.on("request", () => {});
  return {
    server, dataDir, state, statePath,
    save, checkSilence, startWatcher, stopWatcher, bindAllowed,
    resetRestoreFailures: () => restoreFailures.clear(),
    close: () => new Promise((r) => { stopWatcher(); server.close(r); }),
  };
}

function bearer(req) {
  const h = req.headers.authorization || "";
  return h.startsWith("Bearer ") ? h.slice(7) : null;
}
function readJson(req) {
  return readRaw(req, 1024 * 1024).then((raw) => {
    try { return JSON.parse(raw.toString("utf8")); } catch { return null; }
  });
}
function readRaw(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on("data", (c) => {
      size += c.length;
      if (size > limit) { reject(new Error("body too large")); req.destroy(); return; }
      chunks.push(c);
    });
    req.on("end", () => resolve(Buffer.concat(chunks)));
    req.on("error", reject);
  });
}

/* ---------- CLI ---------- */
function assertBind() {
  const bind = process.env.OWNAUTH_BIND || "127.0.0.1";
  if (!bindAllowed(bind)) {
    console.error(`Refusing to bind ${bind}: OwnAuth serves your tailnet/loopback only.`);
    process.exit(2);
  }
  return bind;
}
const isMain = import.meta.main || (process.argv[1] && process.argv[1].endsWith("server.js"));
if (isMain) {
  const cmd = process.argv[2] || "serve";
  const dataDir = process.env.OWNAUTH_DATA_DIR || path.join(process.cwd(), "data");
  if (cmd === "pair") {
    const code = createPairingCode(dataDir);
    console.log(`Pairing code: ${code}`);
    console.log("Valid for 10 minutes, single use. Enter it in OwnAuth -> Backup & settings -> Pair this device.");
  } else if (cmd === "serve") {
    const bind = assertBind();
    const port = Number(process.env.OWNAUTH_PORT || 8940);
    const svc = createServer({ dataDir, bind, port });
    svc.startWatcher();
    svc.server.listen(port, bind, () => {
      console.log(`OwnAuth backup service on http://${bind}:${port} (data: ${svc.dataDir})`);
      if (!process.env.TELEGRAM_BOT_TOKEN || !process.env.TELEGRAM_CHAT_ID) {
        console.log("Telegram alerts are not configured (TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID); alerts will print to this console.");
      }
    });
  } else {
    console.error("usage: server.js [serve|pair]");
    process.exit(2);
  }
}
