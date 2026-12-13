// Layout check of every screen: node tools/ui_check.mjs [baseUrl] [tag]
// Needs a running Ark with a PUBLIC config loaded and one migration run. Each view x tab x width x theme runs
// tools/overlap.js in headless Edge and prints controls that overlap, touch, spill out, or a page that scrolls sideways.
import { spawn } from "node:child_process";
import { readFileSync, mkdtempSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const BASE = process.argv[2] || "http://localhost:8929", TAG = process.argv[3] || "", ONLY = process.argv[4] || "";   // ONLY: views whose hash/label contain it
const HERE = dirname(fileURLToPath(import.meta.url));
const CHECK = readFileSync(join(HERE, "overlap.js"), "utf8");
const EDGE = ["C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe", "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe"];
const PORT = 9341;
const WAIT_MIG = "for (let i = 0; i < 40 && !S.mig && !S.res; i++) await new Promise(r => setTimeout(r, 150));";
const VIEWS = [
  ["home", ""], ["sanitize", ""], ["compare", ""], ["batch", ""],
  ...["overview", "interfaces", "routing", "policies", "vpn", "addresses", "services", "profiles", "duplicates", "rules", "nat", "routes", "notes"]
    .map(t => [`summary/${t}`, ""]),
  ["tools", ""],
  ["tools", `TL.addr = '10.0.0.1\\n10.0.0.0/24\\n300.1.1.1\\nexample.com\\nWeb,10.0.5.12'; TL.agroup = 'G1'; TL.svc = 'tcp/443\\nudp/53\\nbogus'; TL.pol.srcintf = ['any']; TL.pol.dstintf = ['any']; TL.pol.srcaddr = ['all']; TL.pol.dstaddr = ['all']; TL.pol.service = ['ALL']; render();`, "filled"],
  ["summary/addresses", "await sleep(300); document.querySelector('#view table.t tbody tr').dispatchEvent(new MouseEvent('dblclick', {bubbles: true})); await sleep(600);", "cli-dialog"],
  ["summary/policies", "await sleep(300); document.querySelector('#view table.t tbody tr').dispatchEvent(new MouseEvent('dblclick', {bubbles: true})); await sleep(600); CLI.edit = true; cliDlg();", "cli-edit"],
  ["map", "const j = await (await fetch('/api/session')).json(); if (!S.minfo && window.loadMapInfo) await loadMapInfo(); if (j.mig_req) S.ifmap = j.mig_req.ifmap; render();"],
  ...["action", "auto", "info", "rules", "carry", "equiv"].map(t => ["review", `${WAIT_MIG} rtab('${t}')`, t]),
  ["review", `${WAIT_MIG} if (window.gateItems) gateItems().filter(i => i.b === 'action').forEach(i => S.resolved[i.key] = {choice: 'accept', note: ''}); S.force = true; go('export');`, "export"],
];
const WIDTHS = [1100, 1280, 1440, 1600, 1920], THEMES = ["light", "dark"];

const sleep = ms => new Promise(r => setTimeout(r, ms));
const edge = spawn(EDGE.find(p => existsSync(p)) || EDGE[0], ["--headless=new", "--disable-gpu", `--remote-debugging-port=${PORT}`,
  `--user-data-dir=${mkdtempSync(join(tmpdir(), "ark-ui-"))}`, "--hide-scrollbars", "about:blank"], { stdio: "ignore" });
let ws, id = 0;
const waiting = new Map();
const send = (method, params = {}, ms = 20000) => Promise.race([
  new Promise((res, rej) => { const i = ++id; waiting.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params })); }),
  sleep(ms).then(() => { throw new Error(`${method} timed out`); })]);
const evaluate = async (expr, wait = true) => (await send("Runtime.evaluate", { expression: expr, awaitPromise: wait, returnByValue: true })).result.value;

let problems = 0;
try {
  let targets;
  for (let i = 0; i < 40; i++) { try { targets = await (await fetch(`http://127.0.0.1:${PORT}/json`)).json(); break; } catch { await sleep(250); } }
  ws = new WebSocket(targets.find(t => t.type === "page").webSocketDebuggerUrl);
  await new Promise(r => ws.addEventListener("open", r));
  ws.addEventListener("message", e => { const m = JSON.parse(e.data); if (m.id && waiting.has(m.id)) { const w = waiting.get(m.id); waiting.delete(m.id); m.error ? w.rej(new Error(m.error.message)) : w.res(m.result); } });
  await send("Page.enable");
  for (const w of WIDTHS) {
    await send("Emulation.setDeviceMetricsOverride", { width: w, height: 900, deviceScaleFactor: 1, mobile: false });
    for (const [hash, js, label] of VIEWS.filter(v => !ONLY || (v[0] + ' ' + (v[2] || '')).includes(ONLY))) {
      await send("Page.navigate", { url: "about:blank" }); await sleep(200);
      await send("Page.navigate", { url: `${BASE}/#${hash}` }); await sleep(1200);
      if (js) { await evaluate(`(async () => { const sleep = ms => new Promise(r => setTimeout(r, ms)); ${js} })()`); await sleep(700); }
      for (const th of THEMES) {
        await evaluate(`applyTheme('${th}'); document.querySelectorAll('#toast').forEach(t => t.style.display = 'none'); 1`); await sleep(150);
        const where = await evaluate("location.hash");
        const out = await evaluate(CHECK, false) || [];
        for (const p of out) { problems++; console.log(`${TAG}${w} ${th} ${where}${label ? " " + label : ""}: ${p.a} <> ${p.b}: ${p.why}`); }
      }
    }
  }
  console.log(`${TAG}done: ${problems} problem(s)`);
} finally { try { ws && ws.close(); } catch {} edge.kill(); }
