// opencode-peer — peer-to-peer task delegation between OpenCode servers.
//
// Install on every node with a shared package, e.g. in opencode.json:
//   {
//     "package": "/path/to/opencode-peer",
//     "options": {
//       "name": "this-node",
//       "peers": {
//         "other": {
//           "url": "http://other-host:49374",
//           "passwordFile": "/path/to/secret",
//           "directory": "/default/remote/workdir",
//           "agent": "build"
//         }
//       }
//     }
//   }
//
// Tools: peer_list, peer_task, peer_continue, peer_broadcast, peer_result, peer_tasks,
//        peer_upload, peer_download, peer_interrupt, peer_discover.
// Version 0.3: multi-turn threads, file transfer, interruption, discovery.

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import dgram from "node:dgram";

const DEFAULT_TIMEOUT_MS = 180_000;
const POLL_FALLBACK_MS = 1_500;
const MAX_TASK_CHARS = 100_000;
const MAX_STORED_REPLY = 100_000;
const MAX_FILE_BYTES = 50 * 1024 * 1024;
const FILE_TIMEOUT_MS = 120_000;
const DISCOVERY_PORT = 49375;
const DISCOVERY_INTERVAL_MS = 30_000;
const DISCOVERY_TTL_MS = 120_000;
const TASK_PREFIX = "task:";
const EVENT_PATH =
  "/api/event?types=session.idle&types=session.execution.succeeded&types=session.execution.failed";
const WAKE_EVENT_TYPES = new Set(["session.idle", "session.execution.succeeded", "session.execution.failed"]);

// Permission profiles applied as session-level rules on the remote OpenCode
// server (later matching rule wins, on top of the remote agent's base rules).
const PROFILES = {
  readonly: [
    { action: "*", resource: "*", effect: "deny" },
    { action: "read", resource: "*", effect: "allow" },
    { action: "glob", resource: "*", effect: "allow" },
    { action: "grep", resource: "*", effect: "allow" },
    { action: "webfetch", resource: "*", effect: "allow" },
    { action: "websearch", resource: "*", effect: "allow" },
    { action: "question", resource: "*", effect: "allow" },
    { action: "skill", resource: "*", effect: "allow" },
  ],
  standard: [
    { action: "edit", resource: "*", effect: "deny" },
    { action: "subagent", resource: "*", effect: "deny" },
  ],
  full: [],
};

function normalizeRules(profileName, peerName, extra) {
  if (!Object.prototype.hasOwnProperty.call(PROFILES, profileName)) {
    throw new Error(`unknown profile "${profileName}" for peer "${peerName}" (use readonly, standard, full)`);
  }
  const rules = [...PROFILES[profileName]];
  if (Array.isArray(extra)) {
    for (const rule of extra) {
      if (
        !rule ||
        typeof rule !== "object" ||
        typeof rule.action !== "string" ||
        typeof rule.resource !== "string" ||
        !["allow", "deny", "ask"].includes(rule.effect)
      ) {
        throw new Error(`invalid permission rule for peer "${peerName}": ${JSON.stringify(rule)}`);
      }
      rules.push({ action: rule.action, resource: rule.resource, effect: rule.effect });
    }
  }
  return rules;
}

function readPassword(peer) {
  if (peer.passwordFile) return fs.readFileSync(peer.passwordFile, "utf8").trim();
  if (peer.passwordEnv) return (process.env[peer.passwordEnv] ?? "").trim();
  if (peer.password) return String(peer.password);
  return "";
}

function baseUrl(peer) {
  return String(peer.url).replace(/\/+$/, "");
}

function authHeaders(peer, extra) {
  const headers = { accept: "application/json", ...extra };
  const password = readPassword(peer);
  if (password) headers.authorization = "Basic " + Buffer.from(`opencode:${password}`).toString("base64");
  return headers;
}

async function api(peer, path, { method = "GET", body, signal, timeoutMs = 30_000, headers: extraHeaders } = {}) {
  const headers = authHeaders(peer, extraHeaders);
  if (body !== undefined) headers["content-type"] = "application/json";
  const timeout = AbortSignal.timeout(timeoutMs);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response;
  try {
    response = await fetch(baseUrl(peer) + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      signal: combined,
    });
  } catch (error) {
    throw new Error(`peer request ${method} ${path} failed: ${error instanceof Error ? error.message : error}`);
  }
  const text = await response.text();
  if (!response.ok) {
    let detail = text.slice(0, 300);
    try {
      const parsed = JSON.parse(text);
      detail = parsed?.error?.message ?? parsed?.message ?? detail;
    } catch {}
    throw new Error(`peer ${method} ${path} returned HTTP ${response.status}: ${detail}`);
  }
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

async function apiRaw(peer, requestPath, { method = "GET", body, signal, timeoutMs = FILE_TIMEOUT_MS, headers: extraHeaders } = {}) {
  const headers = authHeaders(peer, { accept: "*/*", ...extraHeaders });
  if (body !== undefined) headers["content-type"] = "application/octet-stream";
  const timeout = AbortSignal.timeout(timeoutMs);
  const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
  let response;
  try {
    response = await fetch(baseUrl(peer) + requestPath, { method, headers, body, signal: combined });
  } catch (error) {
    throw new Error(`peer request ${method} ${requestPath} failed: ${error instanceof Error ? error.message : error}`);
  }
  if (!response.ok) {
    const text = await response.text();
    let detail = text.slice(0, 300);
    try {
      const parsed = JSON.parse(text);
      detail = parsed?.error?.message ?? parsed?.message ?? detail;
    } catch {}
    throw new Error(`peer ${method} ${requestPath} returned HTTP ${response.status}: ${detail}`);
  }
  const declared = Number(response.headers.get("content-length") || 0);
  if (declared > MAX_FILE_BYTES) {
    try {
      await response.body?.cancel();
    } catch {}
    throw new Error(`file is too large (${declared} bytes, limit ${MAX_FILE_BYTES})`);
  }
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > MAX_FILE_BYTES) throw new Error(`file is too large (${bytes.length} bytes, limit ${MAX_FILE_BYTES})`);
  return bytes;
}

function expandLocalPath(p) {
  let s = String(p ?? "");
  if (s === "~") s = os.homedir();
  else if (s.startsWith("~/")) s = path.join(os.homedir(), s.slice(2));
  return path.resolve(s);
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(1)} MB`;
}

function ipv4ToInt(ip) {
  const parts = String(ip).split(".").map(Number);
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) throw new Error("bad ipv4");
  return ((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3]) >>> 0;
}

function intToIpv4(value) {
  return [value >>> 24, (value >>> 16) & 255, (value >>> 8) & 255, value & 255].join(".");
}

function discoveryGroupId(key) {
  return key.subarray(0, 8).toString("hex");
}

function encryptDiscoveryPacket(key, payload) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([cipher.update(JSON.stringify(payload), "utf8"), cipher.final()]);
  return {
    v: 1,
    type: "announce",
    group: discoveryGroupId(key),
    nonce: iv.toString("base64"),
    tag: cipher.getAuthTag().toString("base64"),
    data: data.toString("base64"),
  };
}

function decryptDiscoveryPacket(key, packet) {
  const iv = Buffer.from(String(packet.nonce || ""), "base64");
  const tag = Buffer.from(String(packet.tag || ""), "base64");
  const data = Buffer.from(String(packet.data || ""), "base64");
  if (iv.length !== 12 || tag.length !== 16 || data.length === 0) throw new Error("bad discovery packet");
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);
  const clear = Buffer.concat([decipher.update(data), decipher.final()]);
  return JSON.parse(clear.toString("utf8"));
}

function sleep(ms, signal) {
  return new Promise((resolve, reject) => {
    if (signal?.aborted) return reject(signal.reason ?? new Error("aborted"));
    const onAbort = () => {
      clearTimeout(timer);
      reject(signal.reason ?? new Error("aborted"));
    };
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function getMessages(peer, sessionID, signal) {
  const all = [];
  let cursor;
  for (let page = 0; page < 50; page++) {
    // OpenCode rejects cursor combined with order/limit, so only the first page carries them.
    const query = cursor ? `?cursor=${encodeURIComponent(cursor)}` : "?order=asc&limit=200";
    const res = await api(peer, `/api/session/${encodeURIComponent(sessionID)}/message${query}`, { signal });
    all.push(...(res?.data ?? []));
    cursor = res?.cursor?.next;
    if (!cursor) break;
  }
  return all;
}

function findUserIndex(messages, messageID) {
  if (messageID) {
    const byID = messages.findIndex((m) => m.id === messageID);
    if (byID !== -1) return byID;
  }
  for (let i = messages.length - 1; i >= 0; i--) {
    if (messages[i]?.type === "user") return i;
  }
  return -1;
}

function outcomeAfter(messages, userIndex) {
  if (userIndex === -1) return { state: "pending" };
  let idle;
  for (let i = userIndex + 1; i < messages.length; i++) {
    if (messages[i]?.type === "idle") {
      idle = messages[i];
      break;
    }
  }
  if (!idle) return { state: "pending" };
  const texts = [];
  for (let i = userIndex + 1; i < messages.length; i++) {
    const m = messages[i];
    if (m?.type === "idle") break;
    if (m?.type !== "assistant") continue;
    for (const part of m.content ?? []) {
      if (part?.type === "text" && part.text) texts.push(part.text);
    }
  }
  return {
    state: idle.outcome === "succeeded" ? "done" : idle.outcome ?? "failed",
    outcome: idle.outcome,
    error: idle.error,
    text: texts.join("\n\n").trim(),
  };
}

// --- Event-driven wait -----------------------------------------------------

async function openEventStream(peer, signal) {
  const response = await fetch(baseUrl(peer) + EVENT_PATH, {
    headers: authHeaders(peer, { accept: "text/event-stream" }),
    signal,
  });
  if (!response.ok || !response.body) {
    throw new Error(`event stream returned HTTP ${response.status}`);
  }
  return response.body.getReader();
}

async function waitForMatchingEvent(reader, sessionID) {
  const decoder = new TextDecoder();
  let buffer = "";
  while (true) {
    const { value, done } = await reader.read();
    if (done) return false;
    buffer += decoder.decode(value, { stream: true }).replace(/\r\n/g, "\n");
    let boundary;
    while ((boundary = buffer.indexOf("\n\n")) !== -1) {
      const block = buffer.slice(0, boundary);
      buffer = buffer.slice(boundary + 2);
      const dataLines = block
        .split("\n")
        .filter((line) => line.startsWith("data:"))
        .map((line) => line.slice(5).trimStart());
      if (dataLines.length === 0) continue;
      try {
        const event = JSON.parse(dataLines.join("\n"));
        if (WAKE_EVENT_TYPES.has(event?.type) && event?.data?.sessionID === sessionID) return true;
      } catch {}
    }
  }
}

// Fallback for servers without the event stream: long-poll the wait endpoint,
// or as a last resort sleep briefly before re-reading messages.
async function fallbackWake(peer, sessionID, deadline, signal) {
  const remaining = deadline - Date.now();
  if (remaining <= 0) return;
  const controller = new AbortController();
  const onAbort = () => controller.abort();
  signal?.addEventListener("abort", onAbort, { once: true });
  const timer = setTimeout(() => controller.abort(), remaining);
  try {
    const response = await fetch(baseUrl(peer) + `/api/experimental/session/${encodeURIComponent(sessionID)}/wait`, {
      method: "POST",
      headers: authHeaders(peer),
      signal: controller.signal,
    });
    if (response.ok || response.status === 204) return;
    if (response.status === 404 || response.status === 405 || response.status === 400) {
      // Endpoint unavailable: fall through to a short sleep.
    } else {
      return;
    }
  } catch {
    // Timed out or network hiccup: caller will re-check and decide.
    if (signal?.aborted) return;
  } finally {
    clearTimeout(timer);
    signal?.removeEventListener("abort", onAbort);
  }
  const left = deadline - Date.now();
  if (left > 0 && !signal?.aborted) {
    try {
      await sleep(Math.min(POLL_FALLBACK_MS, left), signal);
    } catch {}
  }
}

async function checkOutcome(peer, sessionID, messageID, signal) {
  const messages = await getMessages(peer, sessionID, signal);
  return outcomeAfter(messages, findUserIndex(messages, messageID));
}

async function waitForOutcome(peer, sessionID, messageID, timeoutMs, signal) {
  const deadline = Date.now() + timeoutMs;
  let outcome = await checkOutcome(peer, sessionID, messageID, signal);
  if (outcome.state !== "pending") return outcome;

  let streamUnavailable = false;
  while (Date.now() < deadline) {
    if (signal?.aborted) throw signal.reason ?? new Error("aborted");
    const remaining = deadline - Date.now();
    const controller = new AbortController();
    let timedOut = false;
    const onExternalAbort = () => controller.abort();
    signal?.addEventListener("abort", onExternalAbort, { once: true });
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, remaining);
    let reader;
    try {
      if (!streamUnavailable) {
        try {
          reader = await openEventStream(peer, controller.signal);
        } catch (error) {
          if (signal?.aborted) throw error;
          if (timedOut) return { state: "pending" };
          streamUnavailable = true;
        }
      }
      if (!reader) {
        if (timedOut) return { state: "pending" };
        await fallbackWake(peer, sessionID, deadline, signal);
        outcome = await checkOutcome(peer, sessionID, messageID, signal);
        if (outcome.state !== "pending") return outcome;
        continue;
      }
      // The stream is connected now. Re-check messages to close the race where
      // the session finished between the previous check and connecting.
      outcome = await checkOutcome(peer, sessionID, messageID, signal);
      if (outcome.state !== "pending") return outcome;
      let matched = false;
      try {
        matched = await waitForMatchingEvent(reader, sessionID);
      } catch (error) {
        if (signal?.aborted) throw error;
        if (timedOut) return { state: "pending" };
        matched = false;
      }
      if (signal?.aborted) throw signal.reason ?? new Error("aborted");
      if (timedOut) return { state: "pending" };
      // Matched event (or stream closed): re-read messages for the authoritative outcome.
      outcome = await checkOutcome(peer, sessionID, messageID, signal);
      if (outcome.state !== "pending") return outcome;
      if (!matched) await sleep(Math.min(500, Math.max(0, deadline - Date.now())), signal).catch(() => {});
    } finally {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onExternalAbort);
      try {
        controller.abort();
      } catch {}
      reader?.cancel?.().catch?.(() => {});
    }
  }
  return { state: "pending" };
}

// --- Formatting / storage --------------------------------------------------

function formatOutcome(peerName, sessionID, outcome, taskID) {
  const tag = taskID ? `, task ${taskID}` : "";
  if (outcome.state === "done") {
    return `Remote task finished on ${peerName} (session ${sessionID}${tag}).\n\nRemote reply:\n${outcome.text || "(empty reply)"}`;
  }
  if (outcome.state === "pending") {
    return `Remote task on ${peerName} (session ${sessionID}${tag}) is still running. Call peer_result with this peer and sessionID, or taskID, to fetch the reply later.`;
  }
  const err = outcome.error ? `: ${outcome.error.message ?? JSON.stringify(outcome.error)}` : "";
  return `Remote task on ${peerName} (session ${sessionID}${tag}) ended with outcome "${outcome.outcome ?? outcome.state}"${err}.`;
}

function statusForOutcome(outcome) {
  if (outcome.state === "done") return "done";
  if (outcome.state === "pending") return "running";
  return outcome.state; // failed / interrupted
}

function truncate(text, max) {
  if (typeof text !== "string" || text.length <= max) return text;
  return text.slice(0, max) + "\n...(truncated)";
}

function newTaskID() {
  return `peer_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 8)}`;
}

export default {
  id: "opencode-peer",
  async setup(ctx) {
    const options = ctx.options ?? {};
    const selfName = String(options.name || "opencode");
    const peers = options.peers && typeof options.peers === "object" ? options.peers : {};
    const maxHops = Number.isInteger(options.maxHops) ? options.maxHops : 2;
    const defaultProfile = String(options.defaultProfile || "standard");
    // Optional collaboration rules (string or array); [] disables. Appended to all
    // tool descriptions, shown by peer_list, and forwarded in remote task prompts.
    const ruleSource = Array.isArray(options.rules)
      ? options.rules
      : typeof options.rules === "string"
        ? [options.rules]
        : [];
    const peerRules = ruleSource.map((rule) => String(rule ?? "").trim()).filter(Boolean);
    const ruleList = peerRules.map((rule, i) => `${i + 1}. ${rule}`).join("\n");
    const ruleSummary = peerRules.length ? `\n\nPeer rules (always follow):\n${ruleList}` : "";
    const remoteRules = peerRules.length ? `\n\n[peer-rules from=${selfName}]\n${ruleList}\n[/peer-rules]` : "";

    // sessionID -> number of hops this session's inbound task has already travelled
    const sessionHops = new Map();
    // last known prompt message id per peer:session (fast path; storage is authoritative)
    const promptMessages = new Map();

    // --- Discovery (LAN UDP broadcast encrypted with a shared group secret) ---
    const discoveryOptions = options.discovery && typeof options.discovery === "object" ? options.discovery : {};
    const discoveryDisabled = discoveryOptions.enabled === false;
    const discoveryHasSecret = Boolean(discoveryOptions.groupSecret || discoveryOptions.groupSecretFile);
    const discoveryPort = Number.isInteger(discoveryOptions.port) ? discoveryOptions.port : DISCOVERY_PORT;
    const discoveryIntervalMs = Number.isInteger(discoveryOptions.intervalMs)
      ? Math.max(5000, discoveryOptions.intervalMs)
      : DISCOVERY_INTERVAL_MS;
    const discoveryTtlMs = Number.isInteger(discoveryOptions.ttlMs) ? discoveryOptions.ttlMs : DISCOVERY_TTL_MS;
    const discoveryProfile = String(discoveryOptions.profile || "standard");
    // name -> ephemeral peer config learned from signed UDP announces
    const discoveredPeers = new Map();
    let discoverySocket = null;
    let discoveryKey = null;
    let discoveryCleanup = null;

    function pruneDiscovered() {
      const now = Date.now();
      for (const [name, peer] of discoveredPeers) {
        if (!peer.lastSeen || now - peer.lastSeen > discoveryTtlMs) discoveredPeers.delete(name);
      }
    }

    function readOwnServicePassword() {
      const file = discoveryOptions.servicePasswordFile
        ? expandLocalPath(discoveryOptions.servicePasswordFile)
        : path.join(os.homedir(), ".config", "opencode", "service.json");
      try {
        const parsed = JSON.parse(fs.readFileSync(file, "utf8"));
        return typeof parsed?.password === "string" ? parsed.password : "";
      } catch {
        return "";
      }
    }

    function localServiceUrls() {
      if (Array.isArray(discoveryOptions.urls) && discoveryOptions.urls.length > 0) {
        return discoveryOptions.urls.map(String);
      }
      const port = Number.isInteger(discoveryOptions.serverPort) ? discoveryOptions.serverPort : 49374;
      const urls = [];
      for (const list of Object.values(os.networkInterfaces())) {
        for (const ni of list || []) {
          if ((ni.family !== "IPv4" && ni.family !== 4) || ni.internal) continue;
          if (String(ni.address).startsWith("169.254.")) continue;
          urls.push(`http://${ni.address}:${port}`);
        }
      }
      return [...new Set(urls)];
    }

    function discoveryBroadcastTargets() {
      const targets = new Set(["255.255.255.255"]);
      for (const list of Object.values(os.networkInterfaces())) {
        for (const ni of list || []) {
          if ((ni.family !== "IPv4" && ni.family !== 4) || ni.internal) continue;
          if (String(ni.address).startsWith("169.254.")) continue;
          try {
            const ip = ipv4ToInt(ni.address);
            const mask = ipv4ToInt(ni.netmask);
            targets.add(intToIpv4((ip | (~mask >>> 0)) >>> 0));
          } catch {}
        }
      }
      if (Array.isArray(discoveryOptions.unicastTo)) {
        for (const host of discoveryOptions.unicastTo) targets.add(String(host));
      }
      return [...targets];
    }

    function buildDiscoveryAnnounce(key) {
      const password = readOwnServicePassword();
      if (!password) return null;
      const urls = localServiceUrls();
      if (urls.length === 0) return null;
      const advertiseDirectory = discoveryOptions.directory
        ? expandLocalPath(discoveryOptions.directory)
        : os.homedir();
      return encryptDiscoveryPacket(key, {
        kind: "announce",
        name: selfName,
        urls,
        directory: advertiseDirectory,
        password,
        profile: discoveryProfile,
        version: String(ctx.app?.version ?? ""),
        sentAt: Date.now(),
      });
    }

    function handleDiscoveryPacket(raw, rinfo, key) {
      let packet;
      try {
        packet = JSON.parse(raw.toString("utf8"));
      } catch {
        return;
      }
      if (!packet || packet.v !== 1 || packet.group !== discoveryGroupId(key)) return;
      if (packet.type === "discover") {
        const announce = buildDiscoveryAnnounce(key);
        if (!announce || !discoverySocket) return;
        try {
          const buf = Buffer.from(JSON.stringify(announce));
          discoverySocket.send(buf, 0, buf.length, rinfo.port, rinfo.address, () => {});
        } catch {}
        return;
      }
      if (packet.type !== "announce") return;
      let payload;
      try {
        payload = decryptDiscoveryPacket(key, packet);
      } catch {
        return;
      }
      if (!payload || payload.kind !== "announce" || typeof payload.name !== "string") return;
      if (payload.name === selfName) return;
      if (!Array.isArray(payload.urls) || payload.urls.length === 0) return;
      if (typeof payload.password !== "string" || !payload.password) return;
      const urls = payload.urls.map(String);
      // Prefer the URL whose host is the sender's source address (the interface that reached us).
      let url = urls.find((u) => {
        try {
          return new URL(u).hostname === rinfo.address;
        } catch {
          return false;
        }
      });
      if (!url) url = urls[0];
      discoveredPeers.set(payload.name, {
        url,
        urls,
        password: payload.password,
        directory: typeof payload.directory === "string" && payload.directory ? payload.directory : undefined,
        profile: typeof payload.profile === "string" && payload.profile ? payload.profile : discoveryProfile,
        version: typeof payload.version === "string" ? payload.version : undefined,
        discovered: true,
        lastSeen: Date.now(),
      });
    }

    function sendDiscoveryDiscover() {
      if (!discoverySocket || !discoveryKey) return;
      try {
        const buf = Buffer.from(
          JSON.stringify({ v: 1, type: "discover", group: discoveryGroupId(discoveryKey) }),
        );
        for (const target of discoveryBroadcastTargets()) {
          discoverySocket.send(buf, 0, buf.length, discoveryPort, target, () => {});
        }
      } catch (error) {
        console.error(`[opencode-peer] discovery send failed: ${error instanceof Error ? error.message : error}`);
      }
    }

    function sendDiscoveryAnnounce() {
      if (!discoverySocket || !discoveryKey) return;
      try {
        const announce = buildDiscoveryAnnounce(discoveryKey);
        if (!announce) return;
        const buf = Buffer.from(JSON.stringify(announce));
        for (const target of discoveryBroadcastTargets()) {
          discoverySocket.send(buf, 0, buf.length, discoveryPort, target, () => {});
        }
      } catch (error) {
        console.error(`[opencode-peer] announce failed: ${error instanceof Error ? error.message : error}`);
      }
    }

    function startDiscovery() {
      if (discoveryDisabled || !discoveryHasSecret) return;
      try {
        const secret = discoveryOptions.groupSecret
          ? String(discoveryOptions.groupSecret)
          : fs.readFileSync(expandLocalPath(discoveryOptions.groupSecretFile), "utf8").trim();
        if (!secret) throw new Error("discovery group secret is empty");
        const key = crypto.createHash("sha256").update(secret, "utf8").digest();
        const socket = dgram.createSocket({ type: "udp4", reuseAddr: true });
        socket.on("message", (msg, rinfo) => handleDiscoveryPacket(msg, rinfo, key));
        socket.on("error", (error) => {
          console.error(`[opencode-peer] discovery socket error: ${error instanceof Error ? error.message : error}`);
        });
        socket.bind(discoveryPort, "0.0.0.0", () => {
          try {
            socket.setBroadcast(true);
          } catch {}
          discoverySocket = socket;
          discoveryKey = key;
          const announce = buildDiscoveryAnnounce(key);
          if (announce) {
            try {
              const buf = Buffer.from(JSON.stringify(announce));
              for (const target of discoveryBroadcastTargets()) {
                socket.send(buf, 0, buf.length, discoveryPort, target, () => {});
              }
            } catch {}
          }
          sendDiscoveryDiscover();
        });
        const timer = setInterval(sendDiscoveryAnnounce, discoveryIntervalMs);
        discoveryCleanup = () => {
          clearInterval(timer);
          try {
            socket.close();
          } catch {}
          if (discoverySocket === socket) discoverySocket = null;
        };
      } catch (error) {
        console.error(`[opencode-peer] discovery disabled: ${error instanceof Error ? error.message : error}`);
      }
    }

    function peerFor(name) {
      pruneDiscovered();
      const peer = peers[name] ?? discoveredPeers.get(name);
      if (!peer || typeof peer !== "object") {
        const discovered = [...discoveredPeers.keys()];
        const extra = discovered.length ? `; discovered: ${discovered.join(", ")}` : "";
        throw new Error(`unknown peer "${name}". Configured peers: ${Object.keys(peers).join(", ") || "(none)"}${extra}`);
      }
      return peer;
    }

    function policyForPeer(name) {
      const peer = peerFor(name);
      const profileName = String(peer.profile || defaultProfile);
      return { profile: profileName, rules: normalizeRules(profileName, name, peer.permissions) };
    }

    function taskKey(peerName, sessionID) {
      return `${TASK_PREFIX}${peerName}:${sessionID}`;
    }

    async function saveTask(record) {
      try {
        const clean = JSON.parse(JSON.stringify(record));
        await ctx.storage.set(taskKey(clean.peer, clean.sessionID), clean);
      } catch (error) {
        console.error(`[opencode-peer] failed to persist task: ${error instanceof Error ? error.message : error}`);
      }
    }

    async function loadTask(peerName, sessionID) {
      try {
        const value = await ctx.storage.get(taskKey(peerName, sessionID));
        return value && typeof value === "object" ? value : undefined;
      } catch {
        return undefined;
      }
    }

    async function allTasks() {
      const tasks = [];
      let after;
      for (let page = 0; page < 20; page++) {
        const res = await ctx.storage.scan({ prefix: TASK_PREFIX, limit: 500, ...(after ? { after } : {}) });
        for (const entry of res?.entries ?? []) {
          if (entry?.value && typeof entry.value === "object") tasks.push(entry.value);
        }
        after = res?.next;
        if (!after) break;
      }
      return tasks;
    }

    await ctx.session.hook("prompt", (event) => {
      const match = /^\[peer-(?:task|followup) from=([^\s\]]+) hops=(\d+)\]/.exec(event.prompt?.text ?? "");
      if (!match) return;
      sessionHops.set(event.sessionID, Number(match[2]));
    });

    async function executeOnPeer(peerName, task, opts) {
      const peer = peerFor(peerName);
      const existingRecord = opts.record;
      const followUp = Boolean(opts.sessionID);
      let sessionID = opts.sessionID;
      const taskID = existingRecord?.taskID ?? opts.taskID ?? newTaskID();
      const startedAt = Date.now();
      let promptMessageID;
      let profileName = existingRecord?.profile ?? String(peer.profile || defaultProfile);
      let title = existingRecord?.title ?? opts.title;
      try {
        if (!followUp) {
          const policy = policyForPeer(peerName);
          profileName = policy.profile;
          title = String(title || `[peer:${selfName}] ${task.slice(0, 60)}`).slice(0, 120);
          const createBody = {
            title,
            location: peer.directory ? { directory: peer.directory } : undefined,
            agent: peer.agent,
          };
          if (policy.rules.length > 0) createBody.permissions = policy.rules;
          const created = await api(peer, "/api/session", {
            method: "POST",
            signal: opts.signal,
            body: createBody,
          });
          sessionID = created?.data?.id;
          if (!sessionID) {
            return { ok: false, peer: peerName, taskID, content: "peer_task: remote server did not return a session id." };
          }
        } else {
          title = String(title || `[peer:${selfName}] follow-up`).slice(0, 120);
        }

        const marker = followUp ? "peer-followup" : "peer-task";
        const guidance = followUp
          ? "(Follow-up via opencode-peer in the same remote thread. Use your existing context from earlier turns; do not delegate onwards unless it is essential.)"
          : "(Delegated via opencode-peer. Do the work yourself with your local tools. Do not delegate this task onwards unless it is essential.)";
        const promptText = `[${marker} from=${selfName} hops=${opts.hops}]\n${task}\n\n${guidance}${remoteRules}`;
        const sent = await api(peer, `/api/session/${encodeURIComponent(sessionID)}/prompt`, {
          method: "POST",
          signal: opts.signal,
          body: {
            text: promptText,
            metadata: { peer: { from: selfName, hops: opts.hops, kind: followUp ? "followup" : "task" } },
          },
        });
        promptMessageID = sent?.data?.id;
        if (promptMessageID) promptMessages.set(`${peerName}:${sessionID}`, promptMessageID);

        const baseRecord = {
          ...(existingRecord ?? {}),
          taskID,
          peer: peerName,
          sessionID,
          promptMessageID,
          title,
          task: task.slice(0, 2_000),
          status: "running",
          profile: profileName,
          hops: opts.hops,
          createdAt: existingRecord?.createdAt ?? startedAt,
          updatedAt: startedAt,
          turnStartedAt: startedAt,
          elapsedMs: 0,
          turns: (existingRecord?.turns ?? 0) + 1,
          reply: "",
          error: undefined,
        };
        await saveTask(baseRecord);

        const outcome = await waitForOutcome(peer, sessionID, promptMessageID, opts.timeoutMs, opts.signal);
        const elapsedMs = Date.now() - startedAt;
        const record = {
          ...baseRecord,
          status: statusForOutcome(outcome),
          updatedAt: Date.now(),
          elapsedMs,
          reply: truncate(outcome.text ?? "", MAX_STORED_REPLY),
          error: outcome.error ? outcome.error.message ?? JSON.stringify(outcome.error) : undefined,
        };
        await saveTask(record);
        return {
          ok: true,
          peer: peerName,
          taskID,
          sessionID,
          title,
          elapsedMs,
          outcome,
          content: formatOutcome(peerName, sessionID, outcome, taskID),
        };
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (sessionID) {
          await saveTask({
            ...(existingRecord ?? {}),
            taskID,
            peer: peerName,
            sessionID,
            promptMessageID,
            title,
            task: task.slice(0, 2_000),
            status: "failed",
            profile: profileName,
            hops: opts.hops,
            createdAt: existingRecord?.createdAt ?? startedAt,
            updatedAt: Date.now(),
            turnStartedAt: startedAt,
            elapsedMs: Date.now() - startedAt,
            turns: existingRecord?.turns ?? 1,
            reply: "",
            error: message,
          });
        }
        const suffix = sessionID ? ` (remote session ${sessionID}, task ${taskID})` : "";
        return {
          ok: false,
          peer: peerName,
          taskID,
          sessionID,
          elapsedMs: Date.now() - startedAt,
          content: `peer_task failed on ${peerName}${suffix}: ${message}`,
        };
      }
    }

    function checkHops(context) {
      const hops = (sessionHops.get(context.sessionID) ?? 0) + 1;
      if (hops > maxHops) {
        return {
          hops,
          error: `Delegation depth limit reached (maxHops=${maxHops}). Complete the task locally instead of forwarding it again.`,
        };
      }
      return { hops };
    }

    function parseTimeout(value, fallbackMs) {
      return typeof value === "number" && value > 0 ? Math.min(value * 1000, 3_600_000) : fallbackMs;
    }

    await ctx.tool.transform((editor) => {
      const add = (definition) => editor.add({ ...definition, description: `${definition.description ?? ""}${ruleSummary}` });
      add({
        name: "peer_list",
        description:
          "List configured and discovered OpenCode peer nodes and check which are reachable (their version, profile and URL). Discovered peers are marked [discovered].",
        input: { type: "object", properties: {}, additionalProperties: false },
        async execute(_input, context) {
          pruneDiscovered();
          const names = [...new Set([...Object.keys(peers), ...discoveredPeers.keys()])].sort();
          if (names.length === 0) return { content: "No peers configured or discovered for opencode-peer." };
          const lines = await Promise.all(
            names.map(async (name) => {
              const configured = Boolean(peers[name]);
              const peer = peers[name] ?? discoveredPeers.get(name);
              const profile = String(peer.profile || defaultProfile);
              const tag = configured ? "" : " [discovered]";
              try {
                const info = await api(peer, "/api/info", { signal: context.signal, timeoutMs: 8000 });
                return `- ${name}${tag}: reachable, OpenCode ${info?.version ?? "?"}, profile=${profile}, ${baseUrl(peer)}`;
              } catch (error) {
                return `- ${name}${tag}: unavailable, profile=${profile} (${error instanceof Error ? error.message : error})`;
              }
            }),
          );
          const rulesLine = peerRules.length ? `\nRules:\n${ruleList}` : "";
          return { content: `This node: ${selfName}\nPeers:\n${lines.join("\n")}${rulesLine}` };
        },
      });

      add({
        name: "peer_discover",
        description:
          "Broadcast a discovery request on the local network (UDP, authenticated-encrypted with the shared discovery group secret) and list OpenCode peers that answer. Discovered peers are cached and become usable by peer_task/peer_continue/peer_result/peer_interrupt/peer_upload/peer_download/peer_broadcast without editing config; periodic announces keep them fresh. Only catches nodes on the same L2 network unless discovery.unicastTo is configured.",
        input: {
          type: "object",
          properties: {
            timeoutSeconds: { type: "number", description: "How long to collect replies (default 2 seconds)" },
          },
          additionalProperties: false,
        },
        async execute(input, context) {
          if (discoveryDisabled || !discoveryHasSecret) {
            return {
              content:
                "peer_discover: discovery is not enabled. Configure options.discovery.groupSecretFile with the same secret on every node.",
            };
          }
          if (!discoverySocket) {
            return {
              content:
                "peer_discover: discovery listener is not ready (check the group secret file, service password and port).",
            };
          }
          try {
            const timeoutMs = Math.min(parseTimeout(input.timeoutSeconds, 2000), 15_000);
            const started = Date.now();
            sendDiscoveryDiscover();
            await sleep(timeoutMs, context.signal);
            pruneDiscovered();
            const names = [...discoveredPeers.keys()].sort();
            if (names.length === 0) {
              return { content: `No discovery replies within ${(timeoutMs / 1000).toFixed(1)}s.` };
            }
            const lines = names.map((name) => {
              const p = discoveredPeers.get(name);
              const tag = peers[name] ? " (also configured)" : "";
              const urls = Array.isArray(p.urls) && p.urls.length ? p.urls.join(", ") : p.url;
              const ver = p.version ? `, OpenCode ${p.version}` : "";
              return `- ${name}${tag}: ${urls}, directory=${p.directory ?? "?"}, profile=${p.profile ?? discoveryProfile}, using ${p.url}${ver}`;
            });
            return {
              content: `Discovered ${names.length} peer(s) in ${((Date.now() - started) / 1000).toFixed(1)}s:\n${lines.join("\n")}`,
            };
          } catch (error) {
            return { content: `peer_discover failed: ${error instanceof Error ? error.message : error}` };
          }
        },
      });

      add({
        name: "peer_task",
        description:
          "Delegate a self-contained task to another OpenCode node and wait for its final reply. The remote node uses its own model, tools and files; it does not see this conversation, so include all needed context in the task text. Long tasks may time out and return a taskID/sessionID that can be checked with peer_result. This starts a fresh remote session; to ask follow-ups in the same thread, use peer_continue with the returned taskID.",
        input: {
          type: "object",
          properties: {
            peer: { type: "string", description: "Peer name from peer_list" },
            task: { type: "string", description: "Self-contained task description, including all context the remote agent needs" },
            title: { type: "string", description: "Optional short title for the remote session" },
            timeoutSeconds: {
              type: "number",
              description: `How long to wait before returning a pending handle (default ${DEFAULT_TIMEOUT_MS / 1000})`,
            },
          },
          required: ["peer", "task"],
          additionalProperties: false,
        },
        async execute(input, context) {
          const task = String(input.task ?? "").trim();
          if (!task) return { content: "peer_task: task must not be empty." };
          if (task.length > MAX_TASK_CHARS) return { content: `peer_task: task is too long (max ${MAX_TASK_CHARS} chars).` };
          if (!peers[input.peer]) {
            try {
              peerFor(input.peer);
            } catch (error) {
              return { content: `peer_task: ${error instanceof Error ? error.message : error}` };
            }
          }
          const hopCheck = checkHops(context);
          if (hopCheck.error) return { content: `peer_task refused: ${hopCheck.error}` };
          const result = await executeOnPeer(input.peer, task, {
            title: input.title,
            timeoutMs: parseTimeout(input.timeoutSeconds, DEFAULT_TIMEOUT_MS),
            signal: context.signal,
            hops: hopCheck.hops,
          });
          return { content: result.content };
        },
      });

      add({
        name: "peer_continue",
        description:
          "Send a follow-up message to an existing remote peer session (multi-turn thread) and wait for the reply. The remote agent keeps its earlier conversation context, so you can ask follow-ups, clarifications or next steps without re-sending background. Identify the thread by taskID (returned by peer_task/peer_broadcast/peer_result) or by peer+sessionID. The session keeps the permission profile it was created with.",
        input: {
          type: "object",
          properties: {
            task: { type: "string", description: "Follow-up message for the remote agent" },
            taskID: { type: "string", description: "Task id of the existing remote thread (preferred)" },
            peer: { type: "string", description: "Peer name (required when only sessionID is given)" },
            sessionID: { type: "string", description: "Remote session id of the existing thread" },
            timeoutSeconds: {
              type: "number",
              description: `How long to wait before returning a pending handle (default ${DEFAULT_TIMEOUT_MS / 1000})`,
            },
          },
          required: ["task"],
          additionalProperties: false,
        },
        async execute(input, context) {
          const task = String(input.task ?? "").trim();
          if (!task) return { content: "peer_continue: task must not be empty." };
          if (task.length > MAX_TASK_CHARS) return { content: `peer_continue: task is too long (max ${MAX_TASK_CHARS} chars).` };
          let record;
          if (input.taskID) {
            const tasks = await allTasks();
            record = tasks.find((t) => t.taskID === input.taskID);
            if (!record) return { content: `peer_continue: unknown taskID ${input.taskID}.` };
          }
          const peerName = record?.peer ?? input.peer;
          const sessionID = record?.sessionID ?? input.sessionID;
          if (!peerName || !sessionID) return { content: "peer_continue: provide taskID, or both peer and sessionID." };
          try {
            peerFor(peerName);
          } catch (error) {
            return { content: `peer_continue: ${error instanceof Error ? error.message : error}` };
          }
          if (!record) record = await loadTask(peerName, sessionID);
          const hopCheck = checkHops(context);
          if (hopCheck.error) return { content: `peer_continue refused: ${hopCheck.error}` };
          const result = await executeOnPeer(peerName, task, {
            record,
            sessionID,
            timeoutMs: parseTimeout(input.timeoutSeconds, DEFAULT_TIMEOUT_MS),
            signal: context.signal,
            hops: hopCheck.hops,
          });
          return { content: result.content };
        },
      });

      add({
        name: "peer_broadcast",
        description:
          "Send the same self-contained task to several OpenCode peers in parallel (default: all configured peers) and aggregate the replies into one comparison. Partial failures and per-peer timeouts do not abort the others; each peer gets its own fresh remote session.",
        input: {
          type: "object",
          properties: {
            task: { type: "string", description: "Self-contained task description sent to every selected peer" },
            peers: {
              type: "array",
              items: { type: "string" },
              description: "Peer names to target; omit to use all configured peers",
            },
            title: { type: "string", description: "Optional short title for the remote sessions" },
            timeoutSeconds: {
              type: "number",
              description: `Per-peer wait timeout before returning a pending handle (default ${DEFAULT_TIMEOUT_MS / 1000})`,
            },
          },
          required: ["task"],
          additionalProperties: false,
        },
        async execute(input, context) {
          const task = String(input.task ?? "").trim();
          if (!task) return { content: "peer_broadcast: task must not be empty." };
          if (task.length > MAX_TASK_CHARS) return { content: `peer_broadcast: task is too long (max ${MAX_TASK_CHARS} chars).` };
          const targets = Array.isArray(input.peers) && input.peers.length > 0 ? [...new Set(input.peers.map(String))] : Object.keys(peers);
          if (targets.length === 0) return { content: "peer_broadcast: no peers configured." };
          const hopCheck = checkHops(context);
          if (hopCheck.error) return { content: `peer_broadcast refused: ${hopCheck.error}` };

          const startedAt = Date.now();
          const timeoutMs = parseTimeout(input.timeoutSeconds, DEFAULT_TIMEOUT_MS);
          pruneDiscovered();
          const known = [];
          const unknown = [];
          for (const name of targets) {
            if (peers[name] || discoveredPeers.has(name)) known.push(name);
            else unknown.push(name);
          }
          const settled = await Promise.all(
            known.map((name) =>
              executeOnPeer(name, task, {
                title: input.title,
                timeoutMs,
                signal: context.signal,
                hops: hopCheck.hops,
              }),
            ),
          );
          const elapsedMs = Date.now() - startedAt;
          const done = settled.filter((r) => r.outcome?.state === "done").length;
          const pending = settled.filter((r) => r.outcome?.state === "pending").length;
          const failed = settled.length - done - pending + unknown.length;

          const lines = [];
          lines.push(
            `Broadcast finished on ${known.length + unknown.length} peers in ${(elapsedMs / 1000).toFixed(1)}s (done: ${done}, pending: ${pending}, failed: ${failed}).`,
          );
          for (const r of settled) {
            const secs = (r.elapsedMs / 1000).toFixed(1);
            if (r.ok && r.outcome?.state === "done") {
              lines.push("", `## ${r.peer} — done (${secs}s, session ${r.sessionID}, task ${r.taskID})`, r.outcome.text || "(empty reply)");
            } else if (r.ok && r.outcome?.state === "pending") {
              lines.push(
                "",
                `## ${r.peer} — pending (timeout after ${secs}s, session ${r.sessionID}, task ${r.taskID})`,
                "Still running; call peer_result with taskID or peer+sessionID to fetch the reply later.",
              );
            } else {
              lines.push("", `## ${r.peer} — failed (${secs}s)`, r.content);
            }
          }
          for (const name of unknown) {
            lines.push("", `## ${name} — failed`, `Unknown peer "${name}". Run peer_discover or call peer_list to see available peers.`);
          }
          return { content: lines.join("\n") };
        },
      });

      add({
        name: "peer_result",
        description:
          "Fetch the reply of a previously started peer_task/peer_broadcast that returned pending, using its taskID (preferred) or peer+sessionID. With timeoutSeconds it waits for completion; otherwise it returns current status immediately.",
        input: {
          type: "object",
          properties: {
            taskID: { type: "string", description: "Task id returned by peer_task or peer_broadcast" },
            peer: { type: "string", description: "Peer name (required when only sessionID is given)" },
            sessionID: { type: "string", description: "Remote session id returned by peer_task or peer_broadcast" },
            timeoutSeconds: { type: "number", description: "Optional wait time; 0 or omitted returns current status immediately" },
          },
          additionalProperties: false,
        },
        async execute(input, context) {
          try {
            let record;
            if (input.taskID) {
              const tasks = await allTasks();
              record = tasks.find((t) => t.taskID === input.taskID);
              if (!record) return { content: `peer_result: unknown taskID ${input.taskID}.` };
            }
            const peerName = record?.peer ?? input.peer;
            const sessionID = record?.sessionID ?? input.sessionID;
            if (!peerName) return { content: "peer_result: provide taskID, or both peer and sessionID." };
            if (!sessionID) return { content: "peer_result: provide taskID, or both peer and sessionID." };
            const peer = peerFor(peerName);

            // Already finished according to persisted state: answer directly.
            if (record && record.status !== "running" && record.status !== "pending") {
              const cached = {
                state: record.status,
                outcome: record.status,
                error: record.error ? { message: record.error } : undefined,
                text: record.reply ?? "",
              };
              return { content: formatOutcome(peerName, sessionID, cached, record.taskID) };
            }

            const timeoutMs = parseTimeout(input.timeoutSeconds, 0);
            const messageID = record?.promptMessageID ?? promptMessages.get(`${peerName}:${sessionID}`);
            let outcome;
            if (timeoutMs === 0) {
              outcome = await checkOutcome(peer, sessionID, messageID, context.signal);
            } else {
              outcome = await waitForOutcome(peer, sessionID, messageID, timeoutMs, context.signal);
            }

            const taskID = record?.taskID ?? newTaskID();
            if (record || outcome.state !== "pending") {
              const updated = {
                ...(record ?? {
                  taskID,
                  peer: peerName,
                  sessionID,
                  promptMessageID: messageID,
                  title: "",
                  task: "",
                  hops: 0,
                  createdAt: Date.now(),
                }),
                status: statusForOutcome(outcome),
                updatedAt: Date.now(),
                reply: truncate(outcome.text ?? "", MAX_STORED_REPLY),
                error: outcome.error ? outcome.error.message ?? JSON.stringify(outcome.error) : undefined,
              };
              if (record) updated.elapsedMs = Date.now() - (record.turnStartedAt ?? record.createdAt ?? Date.now());
              await saveTask(updated);
            }
            return { content: formatOutcome(peerName, sessionID, outcome, taskID) };
          } catch (error) {
            return { content: `peer_result failed: ${error instanceof Error ? error.message : error}` };
          }
        },
      });

      add({
        name: "peer_interrupt",
        description:
          "Stop the running agent in a remote peer session (task interruption). Identify the thread by taskID or peer+sessionID. Returns whether a remote execution was interrupted and updates the persisted task record if one exists.",
        input: {
          type: "object",
          properties: {
            taskID: { type: "string", description: "Task id of the remote thread to interrupt" },
            peer: { type: "string", description: "Peer name (required when only sessionID is given)" },
            sessionID: { type: "string", description: "Remote session id to interrupt" },
          },
          additionalProperties: false,
        },
        async execute(input, context) {
          try {
            let record;
            if (input.taskID) {
              const tasks = await allTasks();
              record = tasks.find((t) => t.taskID === input.taskID);
              if (!record) return { content: `peer_interrupt: unknown taskID ${input.taskID}.` };
            }
            const peerName = record?.peer ?? input.peer;
            const sessionID = record?.sessionID ?? input.sessionID;
            if (!peerName || !sessionID) return { content: "peer_interrupt: provide taskID, or both peer and sessionID." };
            const peer = peerFor(peerName);
            const res = await api(peer, `/api/session/${encodeURIComponent(sessionID)}/interrupt`, {
              method: "POST",
              signal: context.signal,
              timeoutMs: 15_000,
            });
            const interrupted = res?.interrupted ?? res?.data?.interrupted;
            const parts = [
              `Interrupt requested for ${peerName} session ${sessionID}: interrupted=${interrupted === undefined ? "unknown" : String(interrupted)}.`,
            ];
            if (record) {
              const messageID = record.promptMessageID ?? promptMessages.get(`${peerName}:${sessionID}`);
              const outcome = await waitForOutcome(peer, sessionID, messageID, 5_000, context.signal);
              const now = Date.now();
              const updated = {
                ...record,
                status: statusForOutcome(outcome),
                updatedAt: now,
                elapsedMs: now - (record.turnStartedAt ?? record.createdAt ?? now),
                reply: outcome.state === "pending" ? record.reply ?? "" : truncate(outcome.text ?? "", MAX_STORED_REPLY),
                error: outcome.error ? outcome.error.message ?? JSON.stringify(outcome.error) : undefined,
              };
              await saveTask(updated);
              parts.push(`Task ${record.taskID} is now [${updated.status}].`);
            }
            return { content: parts.join(" ") };
          } catch (error) {
            return { content: `peer_interrupt failed: ${error instanceof Error ? error.message : error}` };
          }
        },
      });

      add({
        name: "peer_upload",
        description:
          "Copy one local file to a remote OpenCode node using its filesystem API (binary-safe, no model involved). Default destination is <remote directory>/opencode-peer-inbox/<filename>; pass remotePath to choose an absolute path or a path relative to the peer's configured directory. Max 50 MB. Use the returned remote path in peer_task/peer_continue when the remote agent should read the file.",
        input: {
          type: "object",
          properties: {
            peer: { type: "string", description: "Peer name from peer_list" },
            localPath: { type: "string", description: "Local file path (absolute or ~/...)" },
            remotePath: { type: "string", description: "Optional destination on the remote node (absolute, relative to peer directory, or a directory ending in /)" },
            timeoutSeconds: { type: "number", description: "Optional upload timeout (default 120)" },
          },
          required: ["peer", "localPath"],
          additionalProperties: false,
        },
        async execute(input, context) {
          try {
            const peer = peerFor(input.peer);
            const localAbs = expandLocalPath(input.localPath);
            let stat;
            try {
              stat = fs.statSync(localAbs);
            } catch {
              return { content: `peer_upload: local file not found: ${localAbs}` };
            }
            if (!stat.isFile()) return { content: `peer_upload: not a regular file: ${localAbs}` };
            if (stat.size > MAX_FILE_BYTES) {
              return { content: `peer_upload: file is too large (${formatBytes(stat.size)}, limit ${formatBytes(MAX_FILE_BYTES)}).` };
            }
            const basename = path.basename(localAbs);
            let remotePath = String(input.remotePath ?? "").trim();
            if (!remotePath) remotePath = path.posix.join(peer.directory || "/tmp", "opencode-peer-inbox", basename);
            else if (remotePath.endsWith("/")) remotePath = path.posix.join(remotePath, basename);
            else if (!remotePath.startsWith("/")) remotePath = path.posix.join(peer.directory || "/", remotePath);
            remotePath = path.posix.resolve(remotePath);

            const data = fs.readFileSync(localAbs);
            const started = Date.now();
            const timeoutMs = Math.min(parseTimeout(input.timeoutSeconds, FILE_TIMEOUT_MS), 600_000);
            const resBuf = await apiRaw(peer, `/api/experimental/fs/write?path=${encodeURIComponent(remotePath)}`, {
              method: "POST",
              body: data,
              signal: context.signal,
              timeoutMs,
            });
            let savedPath = remotePath;
            try {
              const parsed = JSON.parse(resBuf.toString("utf8"));
              if (parsed?.data?.path) savedPath = parsed.data.path;
            } catch {}
            return {
              content: `Uploaded ${localAbs} (${formatBytes(data.length)}) to ${input.peer}:${savedPath} in ${((Date.now() - started) / 1000).toFixed(1)}s.`,
            };
          } catch (error) {
            return { content: `peer_upload failed: ${error instanceof Error ? error.message : error}` };
          }
        },
      });

      add({
        name: "peer_download",
        description:
          "Copy one file from a remote OpenCode node to this local machine using its filesystem API (binary-safe, no model involved). remotePath is absolute or relative to the peer's configured directory. Default local destination is ~/.local/share/opencode/peer-downloads/<peer>/<filename>; pass localPath to choose another path. Max 50 MB.",
        input: {
          type: "object",
          properties: {
            peer: { type: "string", description: "Peer name from peer_list" },
            remotePath: { type: "string", description: "Remote file path (absolute or relative to peer directory)" },
            localPath: { type: "string", description: "Optional local destination file or directory" },
            timeoutSeconds: { type: "number", description: "Optional download timeout (default 120)" },
          },
          required: ["peer", "remotePath"],
          additionalProperties: false,
        },
        async execute(input, context) {
          try {
            const peer = peerFor(input.peer);
            const rawRemote = String(input.remotePath ?? "").trim();
            if (!rawRemote) return { content: "peer_download: remotePath must not be empty." };
            const remoteAbs = path.posix.resolve(peer.directory || "/", rawRemote);
            if (remoteAbs.endsWith("/")) return { content: "peer_download: remotePath must name a file, not a directory." };
            const remoteDir = path.posix.dirname(remoteAbs);
            const basename = path.posix.basename(remoteAbs);
            const started = Date.now();
            const timeoutMs = Math.min(parseTimeout(input.timeoutSeconds, FILE_TIMEOUT_MS), 600_000);
            const query = new URLSearchParams({ "location[directory]": remoteDir });
            const data = await apiRaw(peer, `/api/fs/read/${encodeURIComponent(basename)}?${query}`, {
              signal: context.signal,
              timeoutMs,
            });
            let localPath = String(input.localPath ?? "").trim();
            if (!localPath) {
              localPath = path.join(os.homedir(), ".local", "share", "opencode", "peer-downloads", String(input.peer), basename);
            } else {
              if (localPath.endsWith("/") || localPath.endsWith(path.sep)) localPath = path.join(localPath, basename);
              localPath = expandLocalPath(localPath);
              if (fs.existsSync(localPath) && fs.statSync(localPath).isDirectory()) localPath = path.join(localPath, basename);
            }
            fs.mkdirSync(path.dirname(localPath), { recursive: true });
            fs.writeFileSync(localPath, data);
            return {
              content: `Downloaded ${input.peer}:${remoteAbs} (${formatBytes(data.length)}) to ${localPath} in ${((Date.now() - started) / 1000).toFixed(1)}s.`,
            };
          } catch (error) {
            return { content: `peer_download failed: ${error instanceof Error ? error.message : error}` };
          }
        },
      });

      add({
        name: "peer_tasks",
        description: "List persisted peer tasks (status, peer, session, elapsed time, reply preview) recorded by this OpenCode node.",
        input: {
          type: "object",
          properties: {
            peer: { type: "string", description: "Only show tasks for this peer" },
            status: { type: "string", description: "Only show tasks with this status (running, done, failed, interrupted)" },
            limit: { type: "number", description: "Maximum number of tasks to show (default 20, max 100)" },
          },
          additionalProperties: false,
        },
        async execute(input) {
          try {
            let tasks = await allTasks();
            if (input.peer) tasks = tasks.filter((t) => t.peer === input.peer);
            if (input.status) tasks = tasks.filter((t) => t.status === input.status);
            tasks.sort((a, b) => (b.createdAt ?? 0) - (a.createdAt ?? 0));
            const limit = Math.min(Math.max(1, Number.isInteger(input.limit) ? input.limit : 20), 100);
            const total = tasks.length;
            tasks = tasks.slice(0, limit);
            if (tasks.length === 0) return { content: "No peer tasks recorded." };
            const lines = tasks.map((t) => {
              const when = t.createdAt ? new Date(t.createdAt).toISOString() : "?";
              const secs = t.elapsedMs != null ? `${(t.elapsedMs / 1000).toFixed(1)}s` : "-";
              const preview = String(t.reply || t.error || t.task || "").replace(/\s+/g, " ").slice(0, 100);
              return `- ${t.taskID} [${t.status}] ${t.peer} profile=${t.profile ?? "?"} turns=${t.turns ?? 1} session=${t.sessionID} ${when} ${secs} "${preview}"`;
            });
            return { content: `Showing ${tasks.length} of ${total} task(s):\n${lines.join("\n")}` };
          } catch (error) {
            return { content: `peer_tasks failed: ${error instanceof Error ? error.message : error}` };
          }
        },
      });
    });

    startDiscovery();
    return () => {
      try {
        discoveryCleanup?.();
      } catch {}
    };
  },
};
