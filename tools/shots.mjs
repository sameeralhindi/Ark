// Screenshots for the README: node tools/shots.mjs [baseUrl]
// Needs a running Ark with a PUBLIC test config loaded (never a customer backup). Uses headless Edge over the
// DevTools protocol (Node 22+ has fetch and WebSocket built in), 1440x900, saves to docs/screenshots/.
import { spawn } from "node:child_process";
import { mkdirSync, writeFileSync, mkdtempSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const BASE = process.argv[2] || "http://localhost:8929";
const OUT = join(dirname(fileURLToPath(import.meta.url)), "..", "docs", "screenshots");
const EDGE = ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"];
const PORT = 9339;

const SHOTS = [
  ["01-home", "#home", ""],
  ["02-summary", "#summary/overview", ""],
  ["03-policies", "#summary/policies", ""],
  ["04-interfaces", "#summary/interfaces", ""],
  ["05-map", "#map", "const j = await (await fetch('/api/session')).json(); if (j.mig_req) { S.ifmap = j.mig_req.ifmap; } if (!S.minfo) await loadMapInfo(); S.ifmap = j.mig_req ? j.mig_req.ifmap : S.ifmap; render(); "],
  ["06-review", "#review", ""],
  ["07-rule-analysis", "#review", "rtab('rules')"],
  ["08-export", "#review", "for (let i = 0; i < 40 && !S.mig; i++) await new Promise(r => setTimeout(r, 150)); gateItems().filter(i => i.b === 'action').forEach(i => S.resolved[i.key] = {choice: 'accept', note: ''}); S.force = true; go('export'); await new Promise(r => setTimeout(r, 800)); render()"],
  ["09-sanitize", "#sanitize", `SAN.file = new File(['#config-version=FG60F-7.2.8-FW-build1639-240313:opmode=0:vdom=0:user=admin\\nconfig system global\\n    set hostname "ACME-HQ-FW"\\nend\\nconfig system interface\\n    edit "wan1"\\n        set ip 203.0.113.10 255.255.255.248\\n        set description "Fibre link"\\n    next\\nend\\nconfig user local\\n    edit "jsmith"\\n        set passwd ENC SH2abc\\n    next\\nend\\n'], 'acme-hq.conf'); SAN.opts.words = 'ACME'; await runSanitize()`],
  ["13-equivalence", "#review", "for (let i = 0; i < 40 && !S.mig; i++) await new Promise(r => setTimeout(r, 150)); S.eqFor = S.mig; S.eq = null; await runEq(); rtab('equiv')"],
  ["11-batch", "#batch", ""],
  ["12-guide", "guide", ""],
  ["10-dark", "#map", "const j = await (await fetch('/api/session')).json(); if (j.mig_req) { S.ifmap = j.mig_req.ifmap; } if (!S.minfo) await loadMapInfo(); S.ifmap = j.mig_req ? j.mig_req.ifmap : S.ifmap; render(); applyTheme('dark')"],
];

const sleep = ms => new Promise(r => setTimeout(r, ms));
const exe = EDGE.find(p => existsSync(p)) || EDGE[0];
const ONLY = (process.argv[3] || "").split(",").filter(Boolean);       // optional: only these shot names
const edge = spawn(exe, ["--headless=new", "--disable-gpu", `--remote-debugging-port=${PORT}`, `--user-data-dir=${mkdtempSync(join(tmpdir(), "ark-shots-"))}`,
  "--window-size=1440,900", "--hide-scrollbars", "about:blank"], { stdio: "ignore" });

let ws, id = 0;
const waiting = new Map();
function send(method, params = {}, ms = 20000) {        // every step times out: a stuck page can never hang the run
  return Promise.race([new Promise((res, rej) => { const i = ++id; waiting.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); }),
    sleep(ms).then(() => { throw new Error(`${method} timed out`); })]);
}

try {
  let targets;
  for (let i = 0; i < 40; i++) { try { targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json(); break; } catch { await sleep(250); } }
  const page = targets.find(t => t.type === "page");
  ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener("open", r));
  ws.addEventListener("message", e => { const m = JSON.parse(e.data); if (m.id && waiting.has(m.id)) { const w = waiting.get(m.id); waiting.delete(m.id); m.error ? w.rej(new Error(m.error.message)) : w.res(m.result); } });
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  mkdirSync(OUT, { recursive: true });
  for (const [name, hash, js] of SHOTS.filter(s => !ONLY.length || ONLY.includes(s[0]))) {
    await send("Page.navigate", { url: "about:blank" });                  // fresh load each time (a hash change alone does not reload)
    await sleep(300);
    await send("Page.navigate", { url: `${BASE}/${hash}` });
    await sleep(1800);
    await send("Runtime.evaluate", { expression: `localStorage.clear(); applyTheme('light'); location.hash = ${JSON.stringify(hash)}; render(); 1` });
    await sleep(900);
    if (js) { await send("Runtime.evaluate", { expression: `(async () => { ${js} })()`, awaitPromise: true }); await sleep(1500); }
    await send("Runtime.evaluate", { expression: "window.scrollTo(0, 0); document.querySelectorAll('#toast').forEach(t => t.style.display = 'none'); 1" });
    await sleep(300);
    let shot;                                                               // headless capture is sometimes slow: one retry
    try { shot = await send("Page.captureScreenshot", { format: "png" }, 45000); }
    catch { await sleep(1000); shot = await send("Page.captureScreenshot", { format: "png" }, 45000); }
    writeFileSync(join(OUT, `${name}.png`), Buffer.from(shot.data, "base64"));
    console.log("saved", name);
  }
} finally {
  try { ws && ws.close(); } catch {}
  edge.kill();
}
