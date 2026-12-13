// Layout check, run in the page (tools/ui_check.mjs injects it): visible controls that overlap or touch (< 2px apart)
// another control, or spill out of their parent. Returns [{a, b, why}]. Nested controls (a button inside a label) are skipped.
(() => {
  const SEL = "button,a,input,select,textarea,.chip,.tag,.pill,[onclick],[role=option],.gq";
  const vis = e => { const r = e.getBoundingClientRect(), s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== "hidden" && s.display !== "none" && +s.opacity > 0.05 && !e.closest("[hidden],.menu:not(.open)") && !(e.closest("details:not([open])") && !e.closest("summary")); };
  const ROOT = document.querySelector("dialog[open]") || document;   // an open dialog covers the page: check only it
  const els = [...ROOT.querySelectorAll(SEL)].filter(vis).filter(e => !e.parentElement.closest(SEL));
  const box = e => { const r = e.getBoundingClientRect(); return `@${r.left | 0},${r.top | 0} ${r.width | 0}x${r.height | 0}`; };
  const name = e => (e.tagName.toLowerCase() + (e.className && typeof e.className === "string" ? "." + e.className.split(" ")[0] : "") + (e.id ? "#" + e.id : "") + " '" + (e.innerText || e.value || e.title || e.getAttribute("aria-label") || "").replace(/\s+/g, " ").trim().slice(0, 30) + "'");
  const out = [], GAP = 2;
  const clip = e => {                                   // visible part only: rows scrolled out of a table box are hidden
    let r = e.getBoundingClientRect(), L = r.left, T = r.top, Rt = r.right, B = r.bottom;
    for (let p = e.parentElement; p && p !== document.body; p = p.parentElement) {
      if (getComputedStyle(p).overflow === "visible") continue;
      const q = p.getBoundingClientRect(); L = Math.max(L, q.left); T = Math.max(T, q.top); Rt = Math.min(Rt, q.right); B = Math.min(B, q.bottom);
    }
    return Rt - L > 0 && B - T > 0 ? { left: L, top: T, right: Rt, bottom: B } : null;
  };
  const C = els.map(clip), keep = C.map(Boolean);
  els.splice(0, els.length, ...els.filter((_, i) => keep[i]));
  const R = C.filter(Boolean);
  for (let i = 0; i < els.length; i++) {
    for (let j = i + 1; j < els.length; j++) {
      const a = R[i], b = R[j];
      const dx = Math.max(b.left - a.right, a.left - b.right), dy = Math.max(b.top - a.bottom, a.top - b.bottom);
      if (dx < GAP && dy < GAP && !(dx >= 0 && dy >= 0 && (dx >= GAP || dy >= GAP))) {
        if (els[i].closest("table") && els[j].closest("table") && els[i].closest("tr") !== els[j].closest("tr") && dy >= 0) continue; // stacked table rows
        out.push({ a: name(els[i]) + " " + box(els[i]), b: name(els[j]) + " " + box(els[j]), why: dx < 0 && dy < 0 ? `overlap ${(-dx).toFixed(0)}x${(-dy).toFixed(0)}px` : `touching (gap ${Math.max(dx, dy).toFixed(1)}px)` });
      }
    }
    const p = els[i].parentElement, pr = p.getBoundingClientRect(), ps = getComputedStyle(p);
    if (ps.overflow === "visible" && (R[i].right > pr.right + 1 || R[i].left < pr.left - 1) && pr.width > 0)
      out.push({ a: name(els[i]), b: "parent " + p.tagName.toLowerCase() + "." + p.className, why: "spills out of its parent" });
  }
  const sw = document.documentElement.scrollWidth > innerWidth + 1;
  if (sw) out.push({ a: "page", b: "", why: `horizontal scroll: ${document.documentElement.scrollWidth}px wide at ${innerWidth}px` });
  return out;
})()
