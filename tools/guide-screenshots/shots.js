const { chromium } = require('playwright');
const fs = require('fs');
const list = JSON.parse(fs.readFileSync(process.argv[2]));
const OUT = process.argv[3];
(async () => {
  const b = await chromium.launch();
  for (const s of list) {
    const ctx = await b.newContext({ viewport: { width: s.w || 1280, height: s.h || 800 }, deviceScaleFactor: 2,
      extraHTTPHeaders: s.nologin ? {} : { Authorization: 'Basic ' + Buffer.from('admin:demo').toString('base64') } });
    const p = await ctx.newPage();
    await p.goto(s.url.startsWith('file:') ? s.url : 'http://localhost:8099' + s.url, { waitUntil: 'load' });
    await p.waitForTimeout(300);
    await p.evaluate((rep) => {
      const w = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
      let n; while (n = w.nextNode()) for (const [a, b] of rep) n.nodeValue = n.nodeValue.split(a).join(b);
    }, []);
    await p.addStyleTag({ content: 'header{position:static!important}' });
    for (const f of (s.fill || [])) await p.locator(f[0]).first().fill(f[1]);
    if (s.open) for (const o of s.open) await p.locator(o).first().evaluate(e => e.open = true);
    let i = 0;
    for (const hl of (s.hl || [])) {
      i++;
      const loc = p.locator(hl).first();
      await loc.evaluate((e, n) => {
        e.style.outline = '4px solid #E11D74'; e.style.outlineOffset = '4px'; e.style.borderRadius = e.style.borderRadius || '8px';
        const r = e.getBoundingClientRect();
        const d = document.createElement('div');
        d.textContent = n;
        Object.assign(d.style, { position: 'absolute', left: (r.left + window.scrollX - 26) + 'px', top: (r.top + window.scrollY - 26) + 'px',
          width: '34px', height: '34px', borderRadius: '50%', background: '#E11D74', color: '#fff', font: '700 19px/34px Inter,sans-serif',
          textAlign: 'center', zIndex: 9999, boxShadow: '0 2px 6px rgba(0,0,0,.3)' });
        document.body.appendChild(d);
      }, String(s.nums === false ? '' : i));
      if (s.nums === false) await p.evaluate(() => { const ds = document.body.lastChild; ds.remove(); });
    }
    const out = OUT + '/' + s.name + '.png';
    if (s.el) {
      const el = p.locator(s.el).first();
      await el.scrollIntoViewIfNeeded();
      const bb = await el.boundingBox();
      const pad = s.pad ?? 24;
      const sy = await p.evaluate(() => window.scrollY);
      await p.screenshot({ path: out, fullPage: true, clip: { x: Math.max(0, bb.x - pad), y: bb.y + sy - pad, width: Math.min(bb.width + 2 * pad, (s.w||1280) - Math.max(0, bb.x - pad)), height: Math.min(bb.height + 2 * pad, s.maxh || 9999) } });
    } else if (s.clip) {
      await p.screenshot({ path: out, fullPage: true, clip: s.clip });
    } else await p.screenshot({ path: out });
    console.log('ok', s.name);
    await ctx.close();
  }
  await b.close();
})();
