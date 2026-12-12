// DEP-1 shared-workstation acceptance in a real browser (Chrome, Playwright): single sign-on,
// single logout from either application, several tabs, back navigation, direct URLs, open kernel
// and terminal WebSockets, a running computation, activity reporting after logout, and a second
// researcher signing in on the same browser profile.
//
//   PLAYWRIGHT_DIR=~/code/spark-chat-v2/web /usr/lib/code-server/lib/node deploy/acceptance/dep1_browser.mjs <out dir>
//
// Synthetic accounts only; passwords are read from the operator's 0600 account files and never
// printed. Targets the integrated development deployments on loopback (CHAT, HUB below).
import { createRequire } from "node:module";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";

const require = createRequire(`${process.env.PLAYWRIGHT_DIR || os.homedir() + "/code/spark-chat-v2/web"}/`);
const { chromium } = require("playwright");
const OUT = process.argv[2] || "/tmp/dep1-browser";
fs.mkdirSync(OUT, { recursive: true });
const CHAT = process.env.DEP1_CHAT || "http://127.0.0.1:15180";
const HUB = process.env.DEP1_HUB || "http://127.0.0.1:18000";
const ADMIN_TOKEN = fs.readFileSync(`${os.homedir()}/.local/state/jupyterhub-int2/acceptance.token`, "utf8").trim();
const ACCOUNTS = { ...JSON.parse(fs.readFileSync(`${os.homedir()}/.config/jupyterhub-int2/test-accounts.json`)),
                   ...JSON.parse(fs.readFileSync(`${os.homedir()}/.config/spark-chat-int1/test-accounts.json`)) };
const results = [];
const t0 = Date.now();
const check = (name, ok, detail = {}) => {
  results.push({ name, ok: !!ok, detail, t: (Date.now() - t0) / 1000 });
  console.log(`${ok ? "PASS" : "FAIL"} ${name} ${JSON.stringify(detail)}`);
};
const shot = (page, name) => page.screenshot({ path: `${OUT}/${name}.png` }).catch(() => null);
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(fn, ms, step = 500) {
  const start = Date.now();
  while (Date.now() - start < ms) {
    try { if (await fn()) return (Date.now() - start) / 1000; } catch { /* retry */ }
    await sleep(step);
  }
  return null;
}
// Hub REST API with the acceptance service token: always the hub directly (internal), whatever the browser URL.
const hubApi = async (path, init = {}) => fetch(`http://127.0.0.1:18000/hub/api${path}`, {
  ...init, headers: { Authorization: `token ${ADMIN_TOKEN}`, ...(init.headers || {}) } });
const container = (user) => `jupyterhub-int2-${user.replace(/-/g, "-2d")}`;
const RUN = Date.now().toString(36);
const created = [];   // terminal names opened by this run   // per-run names: a session path is reused by the server
const dockerExec = (user, code) => execFileSync("docker", ["exec", container(user), "python3", "-I", "-c", code],
                                                { encoding: "utf8" }).trim();

async function keycloakForm(page) {
  return page.waitForSelector("#kc-form-login", { timeout: 20000 }).then(() => true, () => false);
}
async function keycloakLogin(page, name) {
  if (!(await keycloakForm(page))) throw new Error("Keycloak login form expected");
  await page.fill("#username", name);
  await page.fill("#password", ACCOUNTS[name].password);
  await page.click("#kc-login");
}
async function chatSignedIn(page) {
  return (await page.locator("text=Sign out").count()) > 0;
}
async function chatSession(page) {
  return page.evaluate(async () => (await fetch("/api/auth/session", { cache: "no-store" })).status);
}
async function chatLogin(page, name, expectPassword = true) {
  await page.goto(CHAT);
  await page.click("text=Sign in with research account");
  const form = await keycloakForm(page);
  if (expectPassword && !form) throw new Error("expected a password prompt");
  if (form) await keycloakLogin(page, name);
  await page.waitForSelector("text=Sign out", { timeout: 30000 });
  return form;
}
async function hubLogin(page, name) {
  await page.goto(`${HUB}/hub/login`);
  await page.click("text=Sign in with Research account");
  const form = await keycloakForm(page);
  if (form) await keycloakLogin(page, name);
  await page.waitForURL(/\/hub\/(home|spawn|spawn-pending)|\/user\//, { timeout: 60000 });
  return form;
}
async function ensureServer(user) {
  let r = await hubApi(`/users/${user}`);
  let model = await r.json();
  if (!model.servers || !model.servers[""] || !model.servers[""].ready) {
    await hubApi(`/users/${user}/server`, { method: "POST", body: "{}" });
    await until(async () => (await (await hubApi(`/users/${user}`)).json()).servers?.[""]?.ready, 180000, 2000);
  }
  return (await (await hubApi(`/users/${user}`)).json()).servers[""];
}

// Opens a kernel and a terminal over the page's own (cookie-authenticated) WebSockets, as JupyterLab does,
// and starts a computation that keeps writing a counter to scratch.
async function openInteractive(page, user, tag) {
  return page.evaluate(async ({ user, tag, run }) => {
    const xsrf = (document.cookie.match(/_xsrf=([^;]+)/) || [])[1] || "";
    const base = `/user/${user}`;
    const h = { "Content-Type": "application/json", "X-XSRFToken": decodeURIComponent(xsrf) };
    const s = await (await fetch(`${base}/api/sessions`, { method: "POST", headers: h, body: JSON.stringify(
      { path: `dep1-${run}-${tag}.ipynb`, name: `dep1-${run}-${tag}.ipynb`, type: "notebook", kernel: { name: "python3" } }) })).json();
    const term = await (await fetch(`${base}/api/terminals`, { method: "POST", headers: h, body: "{}" })).json();
    const proto = location.protocol === "https:" ? "wss" : "ws";
    window.__dep1 = { events: [], kernel: s.kernel.id, terminal: term.name };
    const kws = new WebSocket(`${proto}://${location.host}${base}/api/kernels/${s.kernel.id}/channels`);
    const tws = new WebSocket(`${proto}://${location.host}${base}/terminals/websocket/${term.name}`);
    window.__dep1.kws = kws; window.__dep1.tws = tws;
    for (const [name, ws] of [["kernel", kws], ["terminal", tws]]) {
      ws.onclose = (e) => window.__dep1.events.push({ name, type: "close", code: e.code, at: Date.now() });
      ws.onmessage = (e) => { if (name === "kernel") window.__dep1.lastKernelMsg = Date.now(); };
    }
    await new Promise((res) => { let n = 0; for (const ws of [kws, tws]) ws.onopen = () => { if (++n === 2) res(); }; });
    const code = "import threading, time\n" +
      `def _loop():\n    n = 0\n    while n < 3600:\n        n += 1\n        open('/srv/scratch/dep1-${run}-${tag}-counter','w').write(str(n))\n        time.sleep(1)\n` +
      "threading.Thread(target=_loop, daemon=True).start()\nprint('started')";
    kws.send(JSON.stringify({ header: { msg_id: crypto.randomUUID(), msg_type: "execute_request", session: crypto.randomUUID(),
      username: "", version: "5.3", date: new Date().toISOString() }, parent_header: {}, metadata: {}, channel: "shell",
      content: { code, silent: false, store_history: false, user_expressions: {}, allow_stdin: false, stop_on_error: true } }));
    tws.send(JSON.stringify(["stdin", "echo dep1-terminal-ok\r"]));
    return { kernel: s.kernel.id, terminal: term.name, kernelOpen: kws.readyState === 1, terminalOpen: tws.readyState === 1 };
  }, { user, tag, run: RUN });
}
const wsState = (page) => page.evaluate(() => ({ events: window.__dep1?.events || [],
  kernel: window.__dep1?.kws?.readyState, terminal: window.__dep1?.tws?.readyState }));
// Single-user server API as JupyterLab calls it (cookie + XSRF header).
const labGet = (page, user, path) => page.evaluate(async ({ user, path }) => {
  const xsrf = decodeURIComponent((document.cookie.match(/_xsrf=([^;]+)/) || [])[1] || "");
  const r = await fetch(`/user/${user}${path}`, { cache: "no-store", redirect: "manual", headers: { "X-XSRFToken": xsrf } });
  let body = null;
  try { body = await r.json(); } catch { /* not JSON */ }
  return { status: r.status, body };
}, { user, path });
// Hub sign-in state by navigation in a fresh tab of the same profile: /hub/home renders or redirects to login.
async function hubSignedInAs(ctx) {
  const p = await ctx.newPage();
  await p.goto(`${HUB}/hub/home`);
  const url = p.url(), html = await p.content();
  await p.close();
  if (url.includes("/hub/login") || url.includes("/realms/")) return null;
  const m = html.match(/<span class="me-1">\s*([^<\s]+)\s*<\/span>/);
  return m ? m[1] : "?";
}
const counter = (user, tag) => Number(dockerExec(user, `print(open('/srv/scratch/dep1-${RUN}-${tag}-counter').read())`) || -1);
// End this run's computations: its notebook sessions (kernels), terminals and counter files. Uses the
// acceptance service token (the researcher may be signed out by then; synthetic account only).
async function cleanupRun(user, terminals) {
  const token = fs.readFileSync(`${os.homedir()}/.local/state/jupyterhub-int2/acceptance.token`, "utf8").trim();
  const base = `http://127.0.0.1:18000/user/${user}`;
  const call = (method, path) => fetch(base + path, { method, headers: { Authorization: `token ${token}` } });
  const done = [];
  for (const s of await (await call("GET", "/api/sessions")).json()) {
    if (s.path.startsWith(`dep1-${RUN}-`)) { await call("DELETE", `/api/sessions/${s.id}`); done.push(s.path); }
  }
  for (const t of terminals) { if ((await call("DELETE", `/api/terminals/${t}`)).ok) done.push(`terminal ${t}`); }
  dockerExec(user, `import glob, os\nfor f in glob.glob('/srv/scratch/dep1-${RUN}-*-counter'): os.remove(f)`);
  return done;
}

async function serverActivityAfterLogout(user) {
  // The single-user server's own activity report (its JUPYTERHUB_API_TOKEN), exactly as the server sends it.
  const code = "import os, json, urllib.request, datetime\n" +
    "now = datetime.datetime.now(datetime.timezone.utc).isoformat()\n" +
    "body = json.dumps({'last_activity': now, 'servers': {'': {'last_activity': now}}}).encode()\n" +
    "u = os.environ['JUPYTERHUB_API_URL'] + '/users/' + os.environ['JUPYTERHUB_USER'] + '/activity'\n" +
    "r = urllib.request.Request(u, data=body, method='POST', headers={'Authorization': 'token ' + os.environ['JUPYTERHUB_API_TOKEN'], 'Content-Type': 'application/json'})\n" +
    "try:\n    print(urllib.request.urlopen(r, timeout=10).status)\nexcept urllib.error.HTTPError as e:\n    print(e.code)\n" +
    "r2 = urllib.request.Request(os.environ['JUPYTERHUB_API_URL'] + '/user', headers={'Authorization': 'token ' + os.environ['JUPYTERHUB_API_TOKEN']})\n" +
    "try:\n    print(urllib.request.urlopen(r2, timeout=10).status)\nexcept urllib.error.HTTPError as e:\n    print(e.code)\n";
  const [activity, other] = dockerExec(user, code).split("\n").map(Number);
  return { activity, other };
}

// DEP1_HOST_RULES (public-mode rehearsal): Chrome resolver rules mapping the public hostnames (port 443)
// to the local TLS edge standing in for the OpenShift router; its certificate is self-signed.
const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome", headless: true,
  args: process.env.DEP1_HOST_RULES ? [`--host-resolver-rules=${process.env.DEP1_HOST_RULES}`, "--ignore-certificate-errors"] : [] });
try {
  // ------------------------------------------------------------------ A: SSO, tabs, interactive
  const ctx = await browser.newContext({ viewport: { width: 1400, height: 900 }, ignoreHTTPSErrors: !!process.env.DEP1_HOST_RULES });   // one shared workstation profile
  const chat1 = await ctx.newPage();
  check("A1_chat_login_prompts_password", await chatLogin(chat1, "int1-alice", true));
  const chat2 = await ctx.newPage();
  await chat2.goto(CHAT);
  check("A2_second_chat_tab_signed_in", await chat2.waitForSelector("text=Sign out", { timeout: 20000 }).then(() => true, () => false));
  const hub1 = await ctx.newPage();
  check("A3_sso_hub_without_password", (await hubLogin(hub1, "int1-alice")) === false);
  await ensureServer("int1-alice");          // started after sign-in (the pre-spawn identity re-check needs it)
  await hub1.goto(`${HUB}/user/int1-alice/lab`);
  await hub1.waitForSelector(".jp-LabShell, #jp-main-dock-panel", { timeout: 120000 }).catch(() => null);
  await shot(hub1, "A-lab-signed-in");
  const lab2 = await ctx.newPage();
  await lab2.goto(`${HUB}/user/int1-alice/lab/tree`);
  await lab2.waitForTimeout(3000);
  const inter = await openInteractive(lab2, "int1-alice", "a");
  created.push(inter.terminal);
  check("A4_kernel_and_terminal_websockets_open", inter.kernelOpen && inter.terminalOpen, inter);
  await sleep(4000);
  const c0 = counter("int1-alice", "a");
  check("A5_computation_running", c0 > 0, { counter: c0 });

  const hubBefore = await hubSignedInAs(ctx);
  check("A6_control_hub_signed_in_before_logout", hubBefore !== null, { user: hubBefore });
  const labBefore = await labGet(lab2, "int1-alice", "/api/contents");
  check("A7_control_lab_api_ok_before_logout", labBefore.status === 200, { status: labBefore.status });

  // ------------------------------------------------------------------ B: logout in Spark Chat
  const tLogout = Date.now();
  await chat1.click("text=Sign out");
  await chat1.waitForSelector("text=Sign in with research account", { timeout: 15000 });
  check("B1_chat_signed_out_in_this_tab", true);
  const chat2Out = await until(async () => (await chat2.locator("text=Sign in with research account").count()) > 0, 25000);
  check("B2_other_chat_tab_leaves_signed_in_view", chat2Out !== null, { seconds: chat2Out });
  check("B3_other_chat_tab_api_refused", (await chatSession(chat2)) === 401);
  const hubOut = await until(async () => (await hubSignedInAs(ctx)) === null, 15000);
  check("B4_hub_browser_session_ended_by_backchannel", hubOut !== null, { seconds: hubOut });
  const labApi = await until(async () => (await labGet(lab2, "int1-alice", "/api/contents")).status !== 200, 30000);
  check("B5_single_user_server_http_refused", labApi !== null, { seconds: labApi,
        after: (await labGet(lab2, "int1-alice", "/api/contents")).status });
  const closed = await until(async () => {
    const st = await wsState(lab2);
    return st.events.some((e) => e.name === "kernel") && st.events.some((e) => e.name === "terminal");
  }, 40000);
  const st = await wsState(lab2);
  check("B6_open_kernel_and_terminal_websockets_closed", closed !== null,
        { seconds_after_logout: closed === null ? null : (Math.max(...st.events.map((e) => e.at)) - tLogout) / 1000, events: st.events });
  const reopen = await lab2.evaluate(async (k) => new Promise((res) => {
    const ws = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/user/int1-alice/api/kernels/${k}/channels`);
    ws.onopen = () => { res("open"); ws.close(); }; ws.onerror = () => res("refused"); setTimeout(() => res("timeout"), 8000);
  }), inter.kernel);
  check("B7_new_websocket_refused", reopen === "refused", { result: reopen });
  const backTrail = [];
  for (let i = 0; i < 3; i++) {
    await chat1.goBack({ timeout: 10000 }).catch(() => null);
    await chat1.waitForTimeout(2500);
    backTrail.push({ url: chat1.url().replace(/[?#].*/, ""), signedInView: await chatSignedIn(chat1) });
  }
  // the profile's cookies, asked from a fresh page of the chat origin (the browser's own network stack)
  const probe = await ctx.newPage();
  await probe.goto(`${CHAT}/`);
  const sessAfterBack = await chatSession(probe);
  await probe.close();
  await shot(chat1, "B-back-navigation");
  check("B8_back_navigation_no_access", backTrail.every((b) => !b.signedInView) && sessAfterBack === 401,
        { trail: backTrail, session: sessAfterBack });
  const direct = await ctx.newPage();
  await direct.goto(`${HUB}/user/int1-alice/lab`);
  const directForm = await (async () => {
    if (direct.url().includes("/hub/login")) { await direct.click("text=Sign in with Research account"); }
    return keycloakForm(direct);
  })();
  check("B9_direct_lab_url_requires_password", directForm, { url: direct.url().replace(/[?#].*/, "") });
  await shot(direct, "B-direct-url-after-logout");
  const c1 = counter("int1-alice", "a");
  await sleep(3000);
  const c2 = counter("int1-alice", "a");
  check("B10_computation_continues_after_logout", c2 > c1 && c1 > c0, { before: c0, at_logout_check: c1, later: c2 });
  const act = await serverActivityAfterLogout("int1-alice");
  check("B11_server_activity_report_accepted_after_logout", act.activity === 200, act);
  check("B12_server_token_not_a_general_credential_after_logout", act.other === 403, act);
  const model = await (await hubApi("/users/int1-alice")).json();
  check("B13_server_still_running", !!model.servers?.[""]?.ready, { last_activity: model.servers?.[""]?.last_activity });

  // ------------------------------------------------------------------ C: next researcher, same profile
  check("C1_next_user_chat_prompted_for_password", await chatLogin(chat1, "int1-bob", true));
  const who = await chat1.evaluate(async () => (await (await fetch("/api/auth/session")).json()).user);
  check("C2_chat_shows_next_user_only", who === "int1-bob", { user: who });
  await chat2.reload();
  await chat2.waitForTimeout(2000);
  const who2 = await chat2.evaluate(async () => (await (await fetch("/api/auth/session")).json()).user);
  check("C3_other_tab_is_next_user_not_previous", who2 === "int1-bob", { user: who2 });
  // JupyterHub: bob has no JupyterHub role; the same profile signs out of Spark Chat and jo signs in to the hub
  await chat1.click("text=Sign out");
  await chat1.waitForSelector("text=Sign in with research account", { timeout: 15000 });
  const hubForm = await hubLogin(hub1, "int2-jo");
  check("C4_next_user_hub_prompted_for_password", hubForm === true);
  const hubWho = await hubSignedInAs(ctx);
  check("C5_hub_shows_next_user", hubWho === "int2-jo", { user: hubWho });
  const alicePage = await ctx.newPage();
  const resp = await alicePage.goto(`${HUB}/user/int1-alice/lab`);
  const aliceUrl = alicePage.url();
  check("C6_next_user_cannot_reach_previous_users_server", !aliceUrl.includes("/user/int1-alice/lab") || resp.status() >= 400,
        { url: aliceUrl.replace(/[?#].*/, ""), status: resp.status() });
  await alicePage.close();
  await shot(hub1, "C-next-user-hub");
  await ctx.close();

  // ------------------------------------------------------------------ D: logout in JupyterHub
  const ctx2 = await browser.newContext({ viewport: { width: 1400, height: 900 }, ignoreHTTPSErrors: !!process.env.DEP1_HOST_RULES });
  const hubD = await ctx2.newPage();
  const firstForm = await hubLogin(hubD, "int1-alice");
  const chatD = await ctx2.newPage();
  check("D1_sso_chat_after_hub_login", (await chatLogin(chatD, "int1-alice", false)) === false && firstForm === true);
  await hubD.goto(`${HUB}/user/int1-alice/lab/tree`);
  await hubD.waitForSelector(".jp-LabShell, #jp-main-dock-panel", { timeout: 120000 }).catch(() => null);
  const kr = await labGet(hubD, "int1-alice", "/api/kernels");
  const kernels = Array.isArray(kr.body) ? kr.body.map((k) => k.id) : [];
  check("D2_same_kernel_after_signing_in_again", kernels.includes(inter.kernel), { status: kr.status, kernels });
  const interD = await openInteractive(hubD, "int1-alice", "d");
  created.push(interD.terminal);
  check("D3_websockets_open", interD.kernelOpen && interD.terminalOpen);
  const tD = Date.now();
  await hubD.goto(`${HUB}/hub/logout`);
  await hubD.waitForURL(/\/hub\/login/, { timeout: 20000 });
  const chatOut = await until(async () => (await chatD.locator("text=Sign in with research account").count()) > 0, 25000);
  check("D4_chat_tab_signed_out_by_hub_logout", chatOut !== null, { seconds: chatOut });
  check("D5_chat_api_refused", (await chatSession(chatD)) === 401);
  await chatD.click("text=Sign in with research account");
  check("D6_chat_sign_in_requires_password_after_hub_logout", await keycloakForm(chatD));
  const labD = await ctx2.newPage();
  await labD.goto(`${HUB}/user/int1-alice/lab`);
  if (labD.url().includes("/hub/login")) await labD.click("text=Sign in with Research account");
  check("D7_lab_requires_password_after_hub_logout", await keycloakForm(labD));
  check("D8_computation_continues", counter("int1-alice", "a") > c2 && counter("int1-alice", "d") > 0);
  const act2 = await serverActivityAfterLogout("int1-alice");
  check("D9_activity_report_accepted_after_hub_logout", act2.activity === 200, act2);
  check("D10_logout_took", true, { seconds_to_chat_signed_out: chatOut, hub_logout_at_ms: Date.now() - tD });
  await ctx2.close();
} catch (exc) {
  check("harness_completed", false, { error: String(exc).slice(0, 500) });
} finally {
  await browser.close();
  try { console.log("cleanup", JSON.stringify(await cleanupRun("int1-alice", created.filter(Boolean)))); } catch (e) { console.log("cleanup failed", String(e).slice(0, 200)); }
  const failed = results.filter((r) => !r.ok);
  fs.writeFileSync(`${OUT}/dep1-browser.json`, JSON.stringify({ checks: results, failed: failed.length,
    seconds: (Date.now() - t0) / 1000 }, null, 1));
  console.log(JSON.stringify({ checks: results.length, failed: failed.length }));
  process.exit(failed.length ? 1 : 0);
}
