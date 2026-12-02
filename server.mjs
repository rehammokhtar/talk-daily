import http from "node:http";
import { readFile, stat } from "node:fs/promises";
import { mkdir, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { timingSafeEqual, randomBytes, randomUUID, createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { spawn } from "node:child_process";
import os from "node:os";

const root = path.dirname(fileURLToPath(import.meta.url));
const host = process.env.HOST || "127.0.0.1";
const port = Number(process.env.PORT || 8000);
const apiKey = process.env.OPENAI_API_KEY || "";
const accessToken = process.env.APP_ACCESS_TOKEN || "";
const model = process.env.OPENAI_MODEL || "gpt-6-luna";
const authRoot = process.env.LOCALAPPDATA
  ? path.join(process.env.LOCALAPPDATA, "Talk Daily")
  : path.join(os.homedir(), ".config", "talk-daily");
const authFile = path.join(authRoot, "chatgpt-session.json");
const authEndpoint = "https://auth.openai.com/api/accounts/oauth/token";
const resource = "https://api.openai.com/v1";
let pendingOAuth = null;
let cachedDiscovery = null;
let cachedModels = { until: 0, items: [] };
let refreshInFlight = null;
const requestWindows = new Map();

if (!new Set(["127.0.0.1", "localhost", "::1"]).has(host) && !accessToken) {
  throw new Error("Set APP_ACCESS_TOKEN before binding this server to a network interface.");
}

const mime = {
  ".html": "text/html; charset=utf-8",
  ".webmanifest": "application/manifest+json; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".json": "application/json; charset=utf-8",
  ".md": "text/markdown; charset=utf-8"
};

function send(res, status, data, headers = {}) {
  res.writeHead(status, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...headers });
  res.end(JSON.stringify(data));
}

function sameToken(a, b) {
  const left = Buffer.from(a || "");
  const right = Buffer.from(b || "");
  return left.length === right.length && timingSafeEqual(left, right);
}

function allowRequest(req) {
  const now = Date.now();
  const ip = req.socket.remoteAddress || "unknown";
  const current = (requestWindows.get(ip) || []).filter(time => now - time < 60_000);
  if (current.length >= 30) return false;
  current.push(now);
  requestWindows.set(ip, current);
  return true;
}

function isLoopbackAddress(address = "") {
  return address === "127.0.0.1" || address === "::1" || address === "::ffff:127.0.0.1";
}

function requireLocal(req, res) {
  if (!isLoopbackAddress(req.socket.remoteAddress)) {
    send(res, 403, { error: { code: "local_only" } });
    return false;
  }
  return true;
}

async function runPowerShell(script, input) {
  return await new Promise((resolve, reject) => {
    const child = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], { windowsHide: true, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "", stderr = "";
    child.stdout.setEncoding("utf8"); child.stderr.setEncoding("utf8");
    child.stdout.on("data", chunk => { stdout += chunk; });
    child.stderr.on("data", chunk => { stderr += chunk; });
    child.on("error", reject);
    child.on("close", code => code === 0 ? resolve(stdout.trim()) : reject(new Error(stderr.trim() || "Windows credential protection failed")));
    child.stdin.end(input);
  });
}

async function protectAuth(value) {
  const json = JSON.stringify(value);
  if (process.platform === "win32") {
    const script = "$b=[Convert]::FromBase64String([Console]::In.ReadToEnd()); $p=[Text.Encoding]::UTF8.GetString($b); $s=ConvertTo-SecureString $p -AsPlainText -Force; $s | ConvertFrom-SecureString";
    return { platform: "windows-dpapi", data: await runPowerShell(script, Buffer.from(json).toString("base64")) };
  }
  return { platform: "file-permissions", data: json };
}

async function unprotectAuth(record) {
  if (record.platform === "windows-dpapi" && process.platform === "win32") {
    const script = "$s=ConvertTo-SecureString ([Console]::In.ReadToEnd()); $p=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); try { $v=[Runtime.InteropServices.Marshal]::PtrToStringBSTR($p); [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($v)) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($p) }";
    return JSON.parse(Buffer.from(await runPowerShell(script, record.data), "base64").toString("utf8"));
  }
  if (record.platform === "file-permissions") return JSON.parse(record.data);
  throw new Error("Stored ChatGPT credentials cannot be decrypted on this device.");
}

async function readAuth() {
  try { return await unprotectAuth(JSON.parse(await readFile(authFile, "utf8"))); }
  catch (error) { if (error.code === "ENOENT") return { hostId: `urn:uuid:${randomUUID()}`, clientId: "" }; throw error; }
}

async function writeAuth(auth) {
  await mkdir(authRoot, { recursive: true, mode: 0o700 });
  const record = await protectAuth(auth);
  const temp = `${authFile}.${randomUUID()}.tmp`;
  await writeFile(temp, JSON.stringify(record), { mode: 0o600 });
  await rename(temp, authFile);
}

async function getOpenIdConfig() {
  if (cachedDiscovery && cachedDiscovery.until > Date.now()) return cachedDiscovery.data;
  const response = await fetch("https://auth.openai.com/.well-known/openid-configuration", { signal: AbortSignal.timeout(15000) });
  if (!response.ok) throw new Error("Could not load OpenAI sign-in configuration.");
  const data = await response.json();
  if (data.issuer !== "https://auth.openai.com" || !data.jwks_uri) throw new Error("Unexpected OpenAI sign-in configuration.");
  cachedDiscovery = { data, until: Date.now() + 3600_000 };
  return data;
}

function decodeJwtPart(value) { return JSON.parse(Buffer.from(value, "base64url").toString("utf8")); }

async function validateIdToken(token, clientId, expectedNonce) {
  const parts = token.split(".");
  if (parts.length !== 3) throw new Error("Invalid ID token.");
  const header = decodeJwtPart(parts[0]);
  const claims = decodeJwtPart(parts[1]);
  if (header.alg !== "RS256" || !header.kid) throw new Error("Unsupported ID token signature.");
  const config = await getOpenIdConfig();
  const jwksResponse = await fetch(config.jwks_uri, { signal: AbortSignal.timeout(15000) });
  if (!jwksResponse.ok) throw new Error("Could not verify ChatGPT sign-in.");
  const jwks = await jwksResponse.json();
  const jwk = (jwks.keys || []).find(key => key.kid === header.kid && (!key.use || key.use === "sig") && (!key.alg || key.alg === "RS256"));
  if (!jwk) throw new Error("Unknown ID token signing key.");
  const valid = verifySignature("RSA-SHA256", Buffer.from(`${parts[0]}.${parts[1]}`), createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(parts[2], "base64url"));
  const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
  if (!valid || claims.iss !== config.issuer || !audience.includes(clientId) || !claims.sub || !claims.exp || claims.exp <= Math.floor(Date.now() / 1000) || claims.nonce !== expectedNonce) {
    throw new Error("ChatGPT identity validation failed.");
  }
  return claims;
}

async function callbackPage(res, message, success = false) {
  const color = success ? "#067647" : "#b42318";
  const safe = message.replace(/[&<>\"']/g, char => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;" })[char]);
  res.writeHead(success ? 200 : 400, { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
  res.end(`<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>Talk Daily</title><body style="font:16px system-ui;max-width:34rem;margin:15vh auto;padding:1.5rem;color:#182230"><h2 style="color:${color}">${safe}</h2><p>You can close this tab and return to Talk Daily.</p></body>`);
}

async function startChatGPTSignIn(res) {
  if (pendingOAuth) return send(res, 409, { error: { code: "signin_in_progress" } });
  let listener;
  try {
    const auth = await readAuth();
    const config = await getOpenIdConfig();
    const state = randomBytes(32).toString("base64url");
    const nonce = randomBytes(32).toString("base64url");
    const verifier = randomBytes(32).toString("base64url");
    const challenge = createHash("sha256").update(verifier).digest("base64url");
    listener = http.createServer();
    await new Promise((resolve, reject) => { listener.once("error", reject); listener.listen(0, "127.0.0.1", resolve); });
    const callbackPort = listener.address().port;
    const redirectUri = `http://127.0.0.1:${callbackPort}/auth/callback`;
    const clientId = auth.clientId || "dynamic_agent_client";
    const authorization = new URL(config.authorization_endpoint);
    for (const [key, value] of Object.entries({ client_id: clientId, response_type: "code", redirect_uri: redirectUri, scope: "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct", resource, state, nonce, code_challenge_method: "S256", code_challenge: challenge, ext_agent_host_id: auth.hostId })) authorization.searchParams.set(key, value);
    if (!auth.clientId) authorization.searchParams.set("agent_name_hint", "Talk Daily");
    else if (auth.idToken) authorization.searchParams.set("id_token_hint", auth.idToken);
    else if (auth.email) authorization.searchParams.set("login_hint", auth.email);
    pendingOAuth = { state, nonce, verifier, redirectUri, clientId: auth.clientId, auth, listener, expires: Date.now() + 10 * 60_000 };
    const timeout = setTimeout(() => { if (pendingOAuth?.listener === listener) pendingOAuth = null; listener.close(); }, 10 * 60_000);
    timeout.unref?.();
    listener.on("request", async (req, callbackRes) => {
      const callbackUrl = new URL(req.url, redirectUri);
      const pending = pendingOAuth;
      if (callbackUrl.pathname !== "/auth/callback" || !pending || pending.listener !== listener || Date.now() > pending.expires || callbackUrl.searchParams.get("state") !== pending.state) {
        await callbackPage(callbackRes, "Sign-in could not be verified. Return to Talk Daily and try again.");
        return;
      }
      try {
        if (callbackUrl.searchParams.has("error")) throw new Error(callbackUrl.searchParams.get("error") === "access_denied" ? "Sign-in was cancelled or ChatGPT plan use was not enabled." : "ChatGPT sign-in was declined.");
        const code = callbackUrl.searchParams.get("code");
        const issuedClientId = pending.clientId || callbackUrl.searchParams.get("client_id");
        if (!code || !issuedClientId || issuedClientId === "dynamic_agent_client") throw new Error("ChatGPT did not finish registering Talk Daily.");
        if (pending.clientId && callbackUrl.searchParams.get("client_id") && callbackUrl.searchParams.get("client_id") !== pending.clientId) throw new Error("ChatGPT returned a different account registration.");
        const form = new URLSearchParams({ grant_type: "authorization_code", client_id: issuedClientId, code, code_verifier: pending.verifier, redirect_uri: pending.redirectUri, resource });
        const tokenResponse = await fetch(authEndpoint, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form, signal: AbortSignal.timeout(30000) });
        const tokens = await tokenResponse.json().catch(() => ({}));
        if (!tokenResponse.ok) throw new Error("ChatGPT could not complete sign-in. Try Continue with ChatGPT again.");
        const scopes = String(tokens.scope || "").split(/\s+/).filter(Boolean);
        if (!scopes.includes("chatgpt.tokens.use.direct") || !tokens.id_token || !tokens.access_token || !tokens.refresh_token) throw new Error("Allow Talk Daily to use your ChatGPT plan, then try again.");
        const identity = await validateIdToken(tokens.id_token, issuedClientId, pending.nonce);
        if (pending.auth.subject && pending.auth.subject !== identity.sub) throw new Error("The signed-in account differs from the saved Talk Daily account. Disconnect it first to use another account.");
        const updated = { ...pending.auth, clientId: issuedClientId, subject: identity.sub, email: identity.email || pending.auth.email || "", idToken: tokens.id_token, accessToken: tokens.access_token, refreshToken: tokens.refresh_token, expiresAt: Date.now() + Math.max(60, Number(tokens.expires_in) || 3600) * 1000, scopes };
        await writeAuth(updated);
        cachedModels = { until: 0, items: [] };
        await callbackPage(callbackRes, "ChatGPT connected to Talk Daily", true);
      } catch (error) {
        await callbackPage(callbackRes, error.message || "ChatGPT sign-in failed.");
      } finally {
        pendingOAuth = null;
        listener.close();
      }
    });
    send(res, 200, { authorizationUrl: authorization.toString() });
  } catch (error) {
    pendingOAuth = null;
    if (listener?.listening) listener.close();
    send(res, 503, { error: { code: "signin_unavailable", message: error.message || "Sign-in is unavailable." } });
  }
}

async function getAccessToken(auth) {
  if (auth.accessToken && auth.expiresAt > Date.now() + 60_000) return auth.accessToken;
  if (!auth.clientId || !auth.refreshToken) return "";
  if (refreshInFlight) return await refreshInFlight;
  refreshInFlight = (async () => {
    const form = new URLSearchParams({ grant_type: "refresh_token", client_id: auth.clientId, refresh_token: auth.refreshToken, resource });
    const response = await fetch(authEndpoint, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form, signal: AbortSignal.timeout(30000) });
    const data = await response.json().catch(() => ({}));
    if (!response.ok || !data.access_token) { auth.accessToken = ""; auth.refreshToken = ""; await writeAuth(auth); return ""; }
    auth.accessToken = data.access_token;
    auth.refreshToken = data.refresh_token || auth.refreshToken;
    auth.expiresAt = Date.now() + Math.max(60, Number(data.expires_in) || 3600) * 1000;
    await writeAuth(auth);
    return auth.accessToken;
  })();
  try { return await refreshInFlight; } finally { refreshInFlight = null; }
}

async function listChatGPTModels(res) {
  const auth = await readAuth();
  const accessToken = await getAccessToken(auth);
  if (!accessToken) return send(res, 401, { error: { code: "chatgpt_not_connected" } });
  if (cachedModels.until > Date.now()) return send(res, 200, { models: cachedModels.items, email: auth.email || "" });
  const upstream = await fetch(`${resource}/models`, { headers: { Authorization: `Bearer ${accessToken}` }, signal: AbortSignal.timeout(30000) });
  if (!upstream.ok) return send(res, upstream.status === 429 ? 429 : 502, { error: { code: upstream.status === 429 ? "rate_limited" : "models_unavailable" } });
  const body = await upstream.json();
  const models = (body.models || []).filter(item => item.visibility === "list" && item.slug).map(item => ({ slug: item.slug, name: item.display_name || item.slug }));
  cachedModels = { items: models, until: Date.now() + 5 * 60_000 };
  send(res, 200, { models, email: auth.email || "" });
}

async function chatGPTResponse(req, res) {
  if (req.method !== "POST") return send(res, 405, { error: { code: "method_not_allowed" } }, { Allow: "POST" });
  if (accessToken && !sameToken(req.headers["x-app-token"], accessToken)) return send(res, 401, { error: { code: "app_token" } });
  if (!allowRequest(req)) return send(res, 429, { error: { code: "rate_limited" } });
  let data;
  try { data = await readJson(req); } catch (error) { return send(res, error.status || 400, { error: { code: "invalid_request" } }); }
  if (!Array.isArray(data.messages) || data.messages.length < 1 || data.messages.length > 40) return send(res, 400, { error: { code: "invalid_request" } });
  const messages = data.messages;
  if (messages.some(item => !["system", "developer", "user", "assistant"].includes(item.role) || typeof item.content !== "string" || item.content.length > 20000)) return send(res, 400, { error: { code: "invalid_request" } });
  const auth = await readAuth();
  const access = await getAccessToken(auth);
  if (!access) return send(res, 401, { error: { code: "chatgpt_not_connected" } });
  const instructions = messages.filter(item => item.role === "system" || item.role === "developer").map(item => item.content).join("\n\n");
  const input = messages.filter(item => item.role !== "system" && item.role !== "developer").map(item => ({ role: item.role, content: item.content }));
  if (!input.length) return send(res, 400, { error: { code: "invalid_request" } });
  const selectedModel = String(data.model || "");
  if (!selectedModel || !cachedModels.items.some(item => item.slug === selectedModel)) return send(res, 400, { error: { code: "bad_model" } });
  try {
    const upstream = await fetch(`${resource}/responses`, {
      method: "POST",
      headers: { Authorization: `Bearer ${access}`, "Content-Type": "application/json" },
      body: JSON.stringify({ model: selectedModel, ...(instructions ? { instructions } : {}), input, store: false, stream: true }),
      signal: AbortSignal.timeout(120000)
    });
    if (!upstream.ok) {
      if (upstream.status === 401) { auth.expiresAt = 0; await writeAuth(auth); }
      return send(res, upstream.status === 429 ? 429 : upstream.status === 401 ? 401 : upstream.status === 403 ? 403 : 502, { error: { code: upstream.status === 429 ? "chatgpt_plan_limit" : upstream.status === 401 ? "chatgpt_reconnect" : upstream.status === 403 ? "chatgpt_plan_limit" : "chatgpt_upstream" } });
    }
    const streamText = await upstream.text();
    let text = "", completed = false, failed = false, failureCode = "";
    for (const part of streamText.split(/\r?\n\r?\n/)) {
      const line = part.split(/\r?\n/).find(entry => entry.startsWith("data: "));
      if (!line) continue;
      try {
        const event = JSON.parse(line.slice(6));
        if (event.type === "response.output_text.delta") text += event.delta || "";
        if (event.type === "response.completed") completed = true;
        if (["response.failed", "response.incomplete", "error"].includes(event.type)) {
          failed = true;
          failureCode = event.response?.error?.code || event.error?.code || event.code || "";
        }
      } catch {}
    }
    if (failed && /usage|quota|limit|rate/i.test(failureCode)) return send(res, 429, { error: { code: "chatgpt_plan_limit" } });
    if (!completed || failed || !text) return send(res, 502, { error: { code: "chatgpt_stream_failed" } });
    send(res, 200, { output_text: text });
  } catch { send(res, 502, { error: { code: "upstream_unreachable" } }); }
}

async function signOutChatGPT(res) {
  const auth = await readAuth();
  let revoked = !auth.refreshToken;
  if (auth.refreshToken && auth.clientId) {
    try {
      const config = await getOpenIdConfig();
      const form = new URLSearchParams({ token: auth.refreshToken, token_type_hint: "refresh_token", client_id: auth.clientId });
      const response = await fetch(config.revocation_endpoint, { method: "POST", headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: form, signal: AbortSignal.timeout(15000) });
      revoked = response.ok;
    } catch {}
  }
  delete auth.subject; delete auth.email; delete auth.idToken; delete auth.accessToken; delete auth.refreshToken; delete auth.expiresAt; delete auth.scopes;
  await writeAuth(auth);
  cachedModels = { until: 0, items: [] };
  send(res, 200, { connected: false, revoked });
}

async function readJson(req) {
  let body = "";
  for await (const chunk of req) {
    body += chunk;
    if (body.length > 100_000) throw Object.assign(new Error("Request too large"), { status: 413 });
  }
  try { return JSON.parse(body); }
  catch { throw Object.assign(new Error("Invalid JSON"), { status: 400 }); }
}

async function chatCompletion(req, res) {
  if (req.method !== "POST") return send(res, 405, { error: { code: "method_not_allowed" } }, { Allow: "POST" });
  if (accessToken && !sameToken(req.headers["x-app-token"], accessToken)) return send(res, 401, { error: { code: "app_token" } });
  if (!allowRequest(req)) return send(res, 429, { error: { code: "rate_limited" } });
  if (!apiKey) return send(res, 503, { error: { code: "server_not_configured" } });

  let data;
  try { data = await readJson(req); }
  catch (error) { return send(res, error.status || 400, { error: { code: "invalid_request", message: error.message } }); }

  if (!Array.isArray(data.messages) || data.messages.length < 1 || data.messages.length > 40) {
    return send(res, 400, { error: { code: "invalid_request", message: "messages must contain 1–40 entries" } });
  }
  const messages = data.messages.map(message => ({ role: message.role, content: message.content }));
  if (messages.some(message => !["system", "developer", "user", "assistant"].includes(message.role) || typeof message.content !== "string" || message.content.length > 20_000)) {
    return send(res, 400, { error: { code: "invalid_request", message: "Unsupported message format" } });
  }

  const payload = {
    model,
    messages,
    reasoning_effort: "none",
    temperature: 0.8,
    max_completion_tokens: 1200
  };
  if (data.response_format?.type === "json_object") payload.response_format = { type: "json_object" };

  try {
    const upstream = await fetch("https://api.openai.com/v1/chat/completions", {
      method: "POST",
      headers: { Authorization: `Bearer ${apiKey}`, "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(90_000)
    });
    const text = await upstream.text();
    if (upstream.status === 401 || upstream.status === 403) return send(res, 502, { error: { code: "openai_auth" } });
    if (upstream.status === 429) return send(res, 429, { error: { code: "rate_limited" } });
    if (upstream.status === 404) return send(res, 404, { error: { code: "bad_model" } });
    if (!upstream.ok) return send(res, 502, { error: { code: "openai_error" } });
    res.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
    res.end(text);
  } catch (error) {
    send(res, 502, { error: { code: "upstream_unreachable" } });
  }
}

async function serveStatic(req, res, pathname) {
  if (req.method !== "GET" && req.method !== "HEAD") return send(res, 405, { error: { code: "method_not_allowed" } }, { Allow: "GET, HEAD" });
  const requested = pathname === "/" ? "/index.html" : decodeURIComponent(pathname);
  const file = path.resolve(root, `.${requested}`);
  if (file !== root && !file.startsWith(root + path.sep)) return send(res, 403, { error: { code: "forbidden" } });
  try {
    const info = await stat(file);
    if (!info.isFile()) return send(res, 404, { error: { code: "not_found" } });
    const bytes = await readFile(file);
    res.writeHead(200, {
      "Content-Type": mime[path.extname(file).toLowerCase()] || "application/octet-stream",
      "Content-Length": bytes.length,
      "Cache-Control": path.extname(file) === ".html" ? "no-cache" : "public, max-age=3600",
      "X-Content-Type-Options": "nosniff",
      "Referrer-Policy": "strict-origin-when-cross-origin"
    });
    res.end(req.method === "HEAD" ? undefined : bytes);
  } catch {
    send(res, 404, { error: { code: "not_found" } });
  }
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, `http://${host}:${port}`);
    if (url.pathname === "/api/health" && req.method === "GET") {
      return send(res, 200, { openaiConfigured: Boolean(apiKey), accessTokenRequired: Boolean(accessToken), model });
    }
    if (url.pathname === "/api/chatgpt/status" && req.method === "GET") {
      const localOnly = isLoopbackAddress(req.socket.remoteAddress);
      if (!localOnly) return send(res, 200, { connected: false, pending: false, email: "", localOnly: false });
      const auth = await readAuth();
      return send(res, 200, { connected: Boolean(auth.refreshToken && auth.subject), pending: Boolean(pendingOAuth), email: auth.email || "", localOnly: true });
    }
    if (url.pathname.startsWith("/api/chatgpt/") && !requireLocal(req, res)) return;
    if (url.pathname === "/api/chatgpt/signin" && req.method === "POST") return await startChatGPTSignIn(res);
    if (url.pathname === "/api/chatgpt/models" && req.method === "GET") return await listChatGPTModels(res);
    if (url.pathname === "/api/chatgpt/signout" && req.method === "POST") return await signOutChatGPT(res);
    if (url.pathname === "/api/chatgpt/response") return await chatGPTResponse(req, res);
    if (url.pathname === "/api/openai/chat/completions") return await chatCompletion(req, res);
    return await serveStatic(req, res, url.pathname);
  } catch {
    if (!res.headersSent) send(res, 500, { error: { code: "server_error" } });
    else res.destroy();
  }
});

server.listen(port, host, () => {
  console.log(`Talk Daily is running at http://${host}:${port}`);
  if (!apiKey) console.log("OpenAI is not configured. Set OPENAI_API_KEY to enable AI features.");
  if (accessToken) console.log("App access token is enabled.");
});
