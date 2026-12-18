const { chromium } = require('playwright');
const BASE = 'http://localhost:8099';
const M = encodeURIComponent('acme|RECEPTION-PC');
const pages = ['/today', '/', '/?c=acme', '/?c=north', '/machine', '/chat', '/machine?m=acme%7Cacme-pve', '/machine?m=acme%7Cacme-pve&tab=logs',
  ...['health','perf','fix','space','access','activity'].map(t => `/machine?m=${M}&tab=${t}`),
  ...['patch','security','pcs','remote','agents','ad','reports','docs','activity'].map(t => `/customer?c=acme&tab=${t}`),
  '/customer?c=acme',
  ...['autoheal','ignored','customers','health','hub','queries'].map(t => `/settings?tab=${t}`)];
(async () => {
  const b = await chromium.launch();
  const ctx = await b.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 1, colorScheme: process.env.LIGHT?'light':'dark' });
  const p = await ctx.newPage();
  await p.goto(BASE + '/login'); await p.fill('#user', 'admin'); await p.fill('#pw', 'demo');
  await Promise.all([p.waitForNavigation(), p.press('#pw', 'Enter')]);
  const only = process.argv[2];
  for (const u of pages) {
    if (only && !u.includes(only)) continue;
    await p.goto(BASE + u, { waitUntil: 'networkidle', timeout: 60000 }).catch(e => console.log('ERR', u, e.message));
    await p.evaluate(() => document.querySelectorAll('details').forEach(d => d.open = true));
    await p.waitForTimeout(150);
    const r = await p.evaluate(() => {
      const W = document.documentElement.clientWidth, out = { split: [], over: [] };
      const path = el => { const a = []; for (let e = el; e && e.tagName !== 'MAIN' && a.length < 4; e = e.parentElement) a.unshift(e.tagName.toLowerCase() + (e.className && typeof e.className === 'string' ? '.' + e.className.trim().split(/\s+/).join('.') : '')); return a.join('>'); };
      const tw = document.createTreeWalker(document.querySelector('main'), NodeFilter.SHOW_TEXT);
      let n; const seen = new Set();
      while ((n = tw.nextNode())) {
        const el = n.parentElement; if (!el || el.closest('svg,.tm,script,style,datalist,option,textarea,pre,code')) continue;
        const cs = getComputedStyle(el); if (cs.display === 'none' || el.offsetParent === null && cs.position !== 'fixed') continue;
        const re = /[^\s\-\/,_]{2,}/g; let m;
        while ((m = re.exec(n.data))) {
          const rg = document.createRange(); rg.setStart(n, m.index); rg.setEnd(n, m.index + m[0].length);
          const tops = new Set([...rg.getClientRects()].filter(x => x.width > 0).map(x => Math.round(x.top)));
          if (tops.size > 1) { const k = path(el) + ' "' + m[0] + '"'; if (!seen.has(k)) { seen.add(k); out.split.push(k); } }
        }
      }
      for (const el of document.querySelectorAll('main *')) {
        const r = el.getBoundingClientRect(); if (r.width === 0 || r.right <= W + 1) continue;
        let clipped = false;
        for (let a = el.parentElement; a && a.tagName !== 'BODY'; a = a.parentElement) { const o = getComputedStyle(a).overflowX; if (o !== 'visible') { clipped = a.tagName !== 'MAIN' && a.tagName !== 'HTML'; break; } }
        if (!clipped && !(el.parentElement && el.parentElement.getBoundingClientRect().right > W + 1)) out.over.push(path(el) + ' right=' + Math.round(r.right));
      }
      out.split = out.split.slice(0, 25); out.over = out.over.slice(0, 15); return out;
    });
    console.log(`\n## ${u}  split=${r.split.length} over=${r.over.length}`);
    r.split.forEach(s => console.log('  SPLIT', s)); r.over.forEach(s => console.log('  OVER ', s));
    if (process.env.SHOT) await p.screenshot({ path: `${require('os').tmpdir()}/phone-${u.replace(/[^a-z0-9]+/gi, '_')}.png`, fullPage: true });
  }
  await b.close();
})();
