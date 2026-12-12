// DEP-1: the OpenShift proxy -> Spark ingress chain in a real browser (Chrome). The public
// hostnames are mapped to a local copy of the OpenShift proxy (PROXY), which connects to the Spark
// restricted ingress with mutual TLS. Sign-in happens on loopback (the development redirect URIs);
// the session cookies are then given to the public hostnames, and JupyterLab, its kernel and
// terminal WebSockets and a large chunked upload go through the chain. Writes the Spark Chat
// session cookie (0600) for dep1_chain.py.
//
//   PLAYWRIGHT_DIR=~/code/spark-chat-v2/web node deploy/acceptance/dep1_chain_browser.mjs <out dir> <cookie file>
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";

const require = createRequire(`${process.env.PLAYWRIGHT_DIR || os.homedir() + "/code/spark-chat-v2/web"}/`);
const { chromium } = require("playwright");
const [OUT, COOKIES] = [process.argv[2], process.argv[3]];
fs.mkdirSync(OUT, { recursive: true });
const PROXY_PORT = process.env.DEP1_PROXY_PORT || "18444";
const HUBHOST = process.env.DEP1_HUB_HOST || "jupyter.ri-demo.test";
const CHATHOST = process.env.DEP1_CHAT_HOST || "chat.ri-demo.test";
const AUTHHOST = process.env.DEP1_AUTH_HOST || "login.ri-demo.test";
const PUB_HUB = `http://${HUBHOST}:${PROXY_PORT}`;
const ACC = JSON.parse(fs.readFileSync(`${os.homedir()}/.config/spark-chat-int1/test-accounts.json`));
const results = [];
const check = (name, ok, detail = {}) => { results.push({ name, ok: !!ok, detail }); console.log(`${ok ? "PASS" : "FAIL"} ${name} ${JSON.stringify(detail)}`); };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome", headless: true,
  args: [`--host-resolver-rules=MAP ${HUBHOST} 127.0.0.1, MAP ${CHATHOST} 127.0.0.1, MAP ${AUTHHOST} 127.0.0.1`] });
try {
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 } });
  const page = await ctx.newPage();
  // sign in on loopback (Spark Chat first, JupyterHub by single sign-on)
  await page.goto("http://127.0.0.1:15180");
  await page.click("text=Sign in with research account");
  await page.waitForSelector("#kc-form-login");
  await page.fill("#username", "int1-alice");
  await page.fill("#password", ACC["int1-alice"].password);
  await page.click("#kc-login");
  await page.waitForSelector("text=Sign out", { timeout: 30000 });
  await page.goto("http://127.0.0.1:18000/hub/login");
  await page.click("text=Sign in with Research account");
  await page.waitForURL(/\/hub\/(home|spawn)|\/user\//, { timeout: 60000 });
  await page.goto("http://127.0.0.1:18000/user/int1-alice/lab");
  await page.waitForSelector(".jp-LabShell", { timeout: 120000 });
  const cookies = await ctx.cookies();
  const chatCookie = cookies.find((c) => c.name === "sparkchat2_session");
  fs.writeFileSync(COOKIES, JSON.stringify({ sparkchat2_session: chatCookie.value }), { mode: 0o600 });
  const hubCookies = cookies.filter((c) => c.domain === "127.0.0.1" && /jupyterhub|_xsrf/.test(c.name));
  await ctx.addCookies(hubCookies.map((c) => ({ ...c, domain: HUBHOST, secure: false })));
  check("cookies_transferred", hubCookies.length >= 2, { names: hubCookies.map((c) => c.name) });

  // JupyterLab through the chain
  const lab = await ctx.newPage();
  const t0 = Date.now();
  const resp = await lab.goto(`${PUB_HUB}/user/int1-alice/lab`);
  await lab.waitForSelector(".jp-LabShell", { timeout: 120000 }).catch(() => null);
  check("lab_loads_through_chain", (await lab.locator(".jp-LabShell").count()) > 0,
        { status: resp.status(), seconds: (Date.now() - t0) / 1000, cache_control: resp.headers()["cache-control"] });
  await lab.screenshot({ path: `${OUT}/chain-lab.png` });
  // kernel WebSocket: execute and receive output; terminal WebSocket: echo
  const ws = await lab.evaluate(async () => {
    const xsrf = decodeURIComponent((document.cookie.match(/_xsrf=([^;]+)/) || [])[1] || "");
    const h = { "Content-Type": "application/json", "X-XSRFToken": xsrf };
    const base = "/user/int1-alice";
    const s = await (await fetch(`${base}/api/sessions`, { method: "POST", headers: h, body: JSON.stringify(
      { path: "dep1-chain.ipynb", name: "dep1-chain.ipynb", type: "notebook", kernel: { name: "python3" } }) })).json();
    const term = await (await fetch(`${base}/api/terminals`, { method: "POST", headers: h, body: "{}" })).json();
    const out = { kernelOutput: [], terminalOutput: "" };
    const kws = new WebSocket(`ws://${location.host}${base}/api/kernels/${s.kernel.id}/channels`);
    const tws = new WebSocket(`ws://${location.host}${base}/terminals/websocket/${term.name}`);
    await new Promise((res, rej) => { let n = 0; for (const w of [kws, tws]) { w.onopen = () => { if (++n === 2) res(); }; w.onerror = rej; } });
    const t1 = performance.now();
    const streamed = new Promise((res) => {
      kws.onmessage = (e) => {
        const m = JSON.parse(e.data);
        if (m.msg_type === "stream") out.kernelOutput.push({ text: m.content.text.trim(), ms: Math.round(performance.now() - t1) });
        if (m.msg_type === "execute_reply") res();
      };
    });
    kws.send(JSON.stringify({ header: { msg_id: (Math.random().toString(16).slice(2) + Date.now().toString(16)), msg_type: "execute_request", session: (Math.random().toString(16).slice(2) + Date.now().toString(16)),
      username: "", version: "5.3", date: new Date().toISOString() }, parent_header: {}, metadata: {}, channel: "shell",
      content: { code: "import time\nfor i in range(5):\n    print(f'tick {i}', flush=True)\n    time.sleep(1)",
                 silent: false, store_history: false, user_expressions: {}, allow_stdin: false, stop_on_error: true } }));
    tws.onmessage = (e) => { const m = JSON.parse(e.data); if (m[0] === "stdout") out.terminalOutput += m[1]; };
    tws.send(JSON.stringify(["stdin", "echo chain-terminal-$((6*7))\r"]));
    await streamed;
    await new Promise((r) => setTimeout(r, 1000));
    kws.close(); tws.close();
    out.terminal = term.name;
    return out;
  });
  globalThis.__dep1Terminal = ws.terminal;
  const ticks = ws.kernelOutput.map((o) => o.ms);
  check("kernel_websocket_streams_through_chain", ws.kernelOutput.length === 5 && ticks[4] - ticks[0] >= 3500,
        { output_ms: ticks });
  check("terminal_websocket_through_chain", ws.terminalOutput.includes("chain-terminal-42"));

  // A quiet kernel WebSocket survives beyond nginx's default 60 s read timeout on both hops.
  const idle = await lab.evaluate(async (idleMs) => {
    const xsrf = decodeURIComponent((document.cookie.match(/_xsrf=([^;]+)/) || [])[1] || "");
    const s = await (await fetch("/user/int1-alice/api/sessions", { method: "POST",
      headers: { "Content-Type": "application/json", "X-XSRFToken": xsrf },
      body: JSON.stringify({ path: "dep1-idle.ipynb", name: "dep1-idle.ipynb", type: "notebook", kernel: { name: "python3" } }) })).json();
    const kws = new WebSocket(`ws://${location.host}/user/int1-alice/api/kernels/${s.kernel.id}/channels`);
    let closed = null;
    kws.onclose = (e) => { closed = e.code; };
    await new Promise((r) => { kws.onopen = r; });
    await new Promise((r) => setTimeout(r, idleMs));
    if (closed !== null) return { closed };
    const reply = new Promise((r) => { kws.onmessage = (e) => { const m = JSON.parse(e.data); if (m.msg_type === "execute_reply") r(m.content.status); }; });
    kws.send(JSON.stringify({ header: { msg_id: (Math.random().toString(16).slice(2) + Date.now().toString(16)), msg_type: "execute_request", session: (Math.random().toString(16).slice(2) + Date.now().toString(16)),
      username: "", version: "5.3", date: new Date().toISOString() }, parent_header: {}, metadata: {}, channel: "shell",
      content: { code: "1+1", silent: false, store_history: false, user_expressions: {}, allow_stdin: false, stop_on_error: true } }));
    const status = await Promise.race([reply, new Promise((r) => setTimeout(() => r("timeout"), 15000))]);
    kws.close();
    return { closed, status };
  }, Number(process.env.DEP1_IDLE_MS || 75000));
  check("idle_websocket_survives_75s", idle.closed === null && idle.status === "ok", idle);

  // Large upload as JupyterLab sends it (contents API, 1 MiB chunks), through the chain.
  const SIZE_MIB = Number(process.env.DEP1_UPLOAD_MIB || 256);
  const up = await lab.evaluate(async (sizeMiB) => {
    const chunk = 1024 * 1024, total = sizeMiB * chunk;
    const data = new Uint8Array(chunk);
    let seed = 12345;
    const t = performance.now();
    for (let i = 0, n = 1; i < total; i += chunk, n++) {
      for (let j = 0; j < chunk; j += 4) { seed = (seed * 1103515245 + 12345) >>> 0; data[j] = seed & 255; data[j + 1] = (seed >> 8) & 255; data[j + 2] = (seed >> 16) & 255; data[j + 3] = seed >>> 24; }
      let bin = ""; for (let k = 0; k < chunk; k += 32768) bin += String.fromCharCode.apply(null, data.subarray(k, k + 32768));
      const last = i + chunk >= total;
      const body = JSON.stringify({ type: "file", format: "base64", content: btoa(bin), chunk: last ? -1 : n,
                                    name: "dep1-chain-upload.bin", path: "dep1-chain-upload.bin" });
      // like JupyterLab, read the _xsrf cookie for every request (the server may renew it)
      const put = () => fetch("/user/int1-alice/api/contents/dep1-chain-upload.bin", { method: "PUT",
        headers: { "Content-Type": "application/json",
                   "X-XSRFToken": decodeURIComponent((document.cookie.match(/_xsrf=([^;]+)/) || [])[1] || "") }, body });
      let r = await put();
      if (r.status === 403 && n === 1) r = await put();
      if (!r.ok) return { ok: false, status: r.status, at: i };
    }
    return { ok: true, bytes: total, seconds: (performance.now() - t) / 1000 };
  }, SIZE_MIB);
  let size = -1;
  try { size = Number(execFileSync("docker", ["exec", "jupyterhub-int2-int1-2dalice", "stat", "-c", "%s",
                                              "/home/student/dep1-chain-upload.bin"], { encoding: "utf8" }).trim()); } catch { /* */ }
  check("large_chunked_upload_through_chain", up.ok && size === SIZE_MIB * 1024 * 1024,
        { ...up, mib_per_s: up.ok ? +(SIZE_MIB / up.seconds).toFixed(1) : null, size_on_server: size });
  try { execFileSync("docker", ["exec", "jupyterhub-int2-int1-2dalice", "rm", "-f", "/home/student/dep1-chain-upload.bin"]); } catch { /* */ }

  // Keycloak sign-in page and its static resources through the chain
  const kc = await ctx.newPage();
  const kcResp = await kc.goto(`http://${AUTHHOST}:${PROXY_PORT}/realms/research/protocol/openid-connect/auth?client_id=jupyterhub-test&response_type=code&scope=openid&redirect_uri=${encodeURIComponent("http://127.0.0.1:18000/hub/oauth_callback")}&state=s&nonce=n&code_challenge=x${"0".repeat(42)}&code_challenge_method=S256`);
  await kc.waitForSelector("#kc-form-login", { timeout: 20000 }).catch(() => null);
  const failedResources = [];
  kc.on("requestfailed", (r) => failedResources.push(r.url()));
  check("keycloak_login_page_through_chain", (await kc.locator("#kc-form-login").count()) > 0,
        { status: kcResp.status(), failed_resources: failedResources.length });
  await kc.screenshot({ path: `${OUT}/chain-keycloak.png` });
  // close the hub session cookies we copied (they belong to this test browser only)
  await ctx.close();
} catch (exc) {
  check("harness_completed", false, { error: String(exc).slice(0, 400) });
} finally {
  await browser.close();
  // end this run's kernels and terminal (acceptance service token; synthetic account only)
  try {
    const token = fs.readFileSync(`${os.homedir()}/.local/state/jupyterhub-int2/acceptance.token`, "utf8").trim();
    const call = (m, p) => fetch(`http://127.0.0.1:18000/user/int1-alice${p}`, { method: m, headers: { Authorization: `token ${token}` } });
    for (const s of await (await call("GET", "/api/sessions")).json()) {
      if (/^dep1-(chain|idle)\.ipynb$/.test(s.path)) await call("DELETE", `/api/sessions/${s.id}`);
    }
    if (globalThis.__dep1Terminal) await call("DELETE", `/api/terminals/${globalThis.__dep1Terminal}`);
  } catch (e) { console.log("cleanup failed", String(e).slice(0, 200)); }
  fs.writeFileSync(`${OUT}/dep1-chain-browser.json`, JSON.stringify({ checks: results }, null, 1));
  console.log(JSON.stringify({ checks: results.length, failed: results.filter((r) => !r.ok).length }));
}
