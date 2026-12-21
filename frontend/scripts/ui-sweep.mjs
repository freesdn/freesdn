// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * UI sweep for demo mode: crawl every route and tab, record failed API calls,
 * console errors and layout problems, and screenshot each page.
 *
 * Needs the demo dev server:  npx vite --mode demo --port 5180 --strictPort
 * Uses the installed Microsoft Edge (channel 'msedge'); no browser download.
 *
 *   node scripts/ui-sweep.mjs crawl            # discover URLs + per-page problems (1440 dark)
 *   node scripts/ui-sweep.mjs shots [filter]   # screenshot discovered URLs, 3 viewports x 2 themes
 *   node scripts/ui-sweep.mjs walk [filter]    # open every safe button's dialog / menu on each crawled URL and
 *                                              # check the text it shows (leaked keys, undefined, NaN, em dash ...)
 *
 * Output goes to UI_SWEEP_OUT (default C:\freesdn-ui-shots), never into git.
 */
import { chromium } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const BASE = process.env.UI_SWEEP_BASE ?? 'http://localhost:5180';
const OUT = process.env.UI_SWEEP_OUT ?? 'C:/freesdn-ui-shots';
const mode = process.argv[2] ?? 'crawl';
const filter = process.argv[3] ?? '';

const SEEDS = [
  '/', '/dashboard', '/sites', '/controllers', '/storage', '/fabric', '/devices', '/devices/list',
  '/organizations', '/discovery', '/users', '/settings', '/plugins', '/analytics',
  '/analytics/sites-comparison', '/logs', '/alerts', '/automation', '/webhooks', '/integrations',
  '/firmware', '/drivers', '/health', '/templates', '/groups', '/lifecycle', '/bulk-operations',
  '/reconciliation', '/incidents', '/sla', '/topology', '/alert-rules', '/notification-providers',
  '/security', '/credentials', '/agents', '/agents/downloads', '/agents/releases', '/roles',
  '/marketplace', '/cameras', '/cameras/list', '/cameras/wall', '/cameras/playback',
  '/cameras/events', '/cameras/reports', '/cameras/nvrs', '/cameras/display', '/access',
  '/access-points', '/ai', '/backups', '/backups/storage-locations', '/collector',
  '/collector/logs', '/hypervisor', '/network', '/network/clients', '/network/vlans',
  '/network/wifi', '/poe', '/switches', '/vlans', '/voip', '/voip/calls', '/voip/discovery',
  '/voip/extensions', '/voip/firmware', '/voip/pbx', '/voip/phones', '/voip/templates',
  '/voip/voicemail', '/vpn', '/wifi', '/firewall', '/firewall/gateways',
  '/firewall/orchestration', '/unauthorized',
  // Gateway detail pages open by navigate(), not a link, so the crawl never found them. One OPNsense gateway
  // (pfSense shares its tab set and route shape) and the MikroTik one, whose tabs differ, entered on a tab so its
  // route shape is not deduplicated away.
  '/firewall/gateways/66666666-6666-4666-8666-666666666666',
  '/firewall/gateways/dddddddd-dddd-4ddd-8ddd-dddddddddddd/system',
  // Other detail pages that rows open by navigate(): never found by following links either.
  '/controllers/55555555-5555-4555-8555-555555555555',
  '/cameras/fc884fe1-d96c-4df0-8e87-8aebdc4a9c2a', // demoCameraId('cam-front-door')
  '/cameras/nvrs/88888888-8888-4888-8888-888888888888',
  '/access-points/dev-ap-lobby',
  '/voip/phones/dev-phone-101',
  '/settings/modules/network',
  '/incidents/rules',
  '/alert-rules/alerts',
];

const VIEWPORTS = [
  { name: 'desktop', width: 1440, height: 900 },
  { name: 'tablet', width: 1024, height: 768 },
  { name: 'phone', width: 390, height: 844 },
];
// UI_SWEEP_VIEWPORT (desktop|tablet|phone) picks the walk's and contrast check's size; desktop by default.
const VP = VIEWPORTS.find((v) => v.name === process.env.UI_SWEEP_VIEWPORT) ?? VIEWPORTS[0];
const VP_TAG = VP === VIEWPORTS[0] ? '' : `-${VP.name}`;

// Demo ids are slugs (dev-sw-core, cam-lobby): a segment with a digit or a
// fixture id prefix is an id.
const ID_PREFIX =
  /^(dev|cl|cev|fwr|cam|pve|fwl|vlan|ids|pf|wg|ssid|sync|rg|nat|evt|cgrp|vfw|omada|chg|vscan|vpn|evd|vtpl|unifi|rtpl|lag|cview|cag|bridge|nvr|site|org|ctrl|agent|plugin|task|run|sched|disc|edge|log|alert|inc|user|role|pbx|ext|phone|vm|ct|node|pool|ds|job|tpl|grp|rule|wh|np|sla|cred|fw|gw|ap|sw)-/i;
const BUCKET_CAP = 10;
const MAX_PAGES = 450;

/** Replace ids in a path so one instance per route shape is enough. */
function routeShape(p) {
  return p
    .split('/')
    .map((s) =>
      /^[0-9a-f]{8}-[0-9a-f-]{27,}$/i.test(s) || /\d/.test(s) || ID_PREFIX.test(s)
        ? ':id'
        : s,
    )
    .join('/');
}

function slug(p) {
  return (p === '/' ? 'root' : p.replace(/^\//, '').replace(/[^a-z0-9]+/gi, '_')).slice(0, 120);
}

async function newPage(browser, vp, theme) {
  const ctx = await browser.newContext({ viewport: { width: vp.width, height: vp.height } });
  await ctx.addInitScript((t) => {
    try {
      const key = 'freesdn-ui-settings';
      const cur = JSON.parse(localStorage.getItem(key) || '{"state":{},"version":0}');
      cur.state = { ...(cur.state || {}), theme: t };
      localStorage.setItem(key, JSON.stringify(cur));
    } catch {
      /* ignore */
    }
  }, theme);
  const page = await ctx.newPage();
  return { ctx, page };
}

function attachRecorders(page, rec) {
  page.on('console', (m) => {
    if (m.type() === 'error') rec.console.push(m.text().slice(0, 300));
  });
  page.on('pageerror', (e) => rec.console.push(`pageerror: ${String(e).slice(0, 300)}`));
  page.on('response', (r) => {
    const u = r.url();
    if (u.includes('/api/') && r.status() >= 400) rec.api.push(`${r.status()} ${u.replace(BASE, '')}`);
  });
  page.on('requestfailed', (r) => {
    const u = r.url();
    if (!u.startsWith('data:')) rec.api.push(`failed ${u.replace(BASE, '')}`);
  });
}

async function settle(page) {
  await page.waitForLoadState('domcontentloaded');
  try {
    await page.waitForLoadState('networkidle', { timeout: 2500 });
  } catch {
    /* polling pages never go idle */
  }
  await page.waitForTimeout(500);
}

async function inspect(page) {
  return page.evaluate(() => {
    const txt = document.body.innerText || '';
    const hScroll = document.documentElement.scrollWidth - window.innerWidth;
    const spinners = document.querySelectorAll('.animate-spin').length;
    const empty = [
      ...txt.matchAll(/(No [a-z][^\n]{0,60}(found|yet|available|configured)[^\n]{0,30}|not found|Failed to load[^\n]{0,60}|Something went wrong[^\n]{0,60})/gi),
    ]
      .map((m) => m[0])
      .slice(0, 8);
    const emDash = txt.includes('\u2014');
    const h1 = [...document.querySelectorAll('h1')].map((h) => h.textContent.trim()).slice(0, 3);
    const links = [...document.querySelectorAll('a[href^="/"]')].map((a) => a.getAttribute('href'));
    const tabs = [...document.querySelectorAll('[role="tab"]')].map((t) => t.textContent.trim()).filter(Boolean);
    const unmatched = [...new Set(window.__demoUnmatched ?? [])];
    return { hScroll, spinners, empty, emDash, h1, links, tabs, unmatched, url: location.pathname };
  });
}

async function crawl() {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const queue = [...SEEDS];
  const seenShape = new Set();
  const bucketCount = new Map();
  const results = [];
  let busy = 0;
  const worker = async () => {
    const { ctx, page } = await newPage(browser, VIEWPORTS[0], 'dark');
    for (;;) {
      if (!queue.length) {
        if (!busy) break;
        await new Promise((r) => setTimeout(r, 300));
        continue;
      }
      busy += 1;
      try {
        await visit(page, queue.shift());
      } finally {
        busy -= 1;
      }
    }
    await ctx.close();
  };
  const visit = async (page, p) => {
    const shape = routeShape(p.split('?')[0]);
    if (seenShape.has(shape)) return;
    const segs = shape.split('/').filter(Boolean);
    const bucket = `${segs[0] ?? ''}/${segs.length}`;
    bucketCount.set(bucket, (bucketCount.get(bucket) ?? 0) + 1);
    if (bucketCount.get(bucket) > BUCKET_CAP || results.length >= MAX_PAGES) return;
    seenShape.add(shape);
    const rec = { path: p, api: [], console: [] };
    attachRecorders(page, rec);
    try {
      await page.goto(BASE + p, { timeout: 20000 });
      await settle(page);
      const info = await inspect(page);
      Object.assign(rec, info);
      // Follow tabs: a routed tab changes the URL; a local tab does not.
      for (const label of info.tabs.slice(0, 20)) {
        try {
          await page.getByRole('tab', { name: label, exact: true }).first().click({ timeout: 800 });
          await page.waitForTimeout(400);
          const u = new URL(page.url()).pathname;
          if (routeShape(u) !== shape) queue.push(u);
        } catch {
          /* hidden or duplicate tab */
        }
      }
      rec.unmatched = await page.evaluate(() => [...new Set(window.__demoUnmatched ?? [])]);
      for (const l of info.links) {
        const lp = l.split('#')[0];
        if (!lp || lp.startsWith('/api') || lp.startsWith('/demo/')) continue;
        if (!seenShape.has(routeShape(lp.split('?')[0]))) queue.push(lp);
      }
      delete rec.links;
    } catch (e) {
      rec.error = String(e).slice(0, 200);
    }
    page.removeAllListeners('console');
    page.removeAllListeners('pageerror');
    page.removeAllListeners('response');
    page.removeAllListeners('requestfailed');
    results.push(rec);
    process.stdout.write(`${results.length} ${p} api=${rec.api.length} err=${rec.console.length} h=${rec.hScroll ?? '?'}\n`);
  };
  await Promise.all(Array.from({ length: 4 }, worker));
  await browser.close();
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'crawl.json'), JSON.stringify(results, null, 2));
  console.log(`crawl: ${results.length} pages -> ${OUT}/crawl.json`);
}

async function shots() {
  const crawled = JSON.parse(fs.readFileSync(path.join(OUT, 'crawl.json'), 'utf8'));
  const urls = [...new Set(crawled.map((r) => r.url || r.path))].filter((u) => u.includes(filter));
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const layout = [];
  for (const theme of ['dark', 'light']) {
    for (const vp of VIEWPORTS) {
      const dir = path.join(OUT, `${vp.name}-${theme}`);
      fs.mkdirSync(dir, { recursive: true });
      const { ctx, page } = await newPage(browser, vp, theme);
      for (const u of urls) {
        try {
          await page.goto(BASE + u, { timeout: 20000 });
          await settle(page);
          const info = await inspect(page);
          if (info.hScroll > 1) layout.push({ url: u, vp: vp.name, theme, hScroll: info.hScroll });
          await page.screenshot({ path: path.join(dir, `${slug(u)}.png`), fullPage: vp.name !== 'desktop' ? false : true });
        } catch (e) {
          layout.push({ url: u, vp: vp.name, theme, error: String(e).slice(0, 160) });
        }
      }
      await ctx.close();
      console.log(`shots ${vp.name}-${theme}: ${urls.length}`);
    }
  }
  await browser.close();
  fs.writeFileSync(path.join(OUT, 'layout.json'), JSON.stringify(layout, null, 2));
}

// Text no page should ever show: a leaked i18n key or interpolation, a value that was never set, an em dash.
const TEXT_DEFECTS = [
  [/\{\{\s*\w+\s*\}\}/, 'interpolation'],
  [/\b[A-Z][A-Za-z]+(Page|Tab|Dialog|Modal|Panel|Card|Drawer|Form|Wizard|Section|Sheet)\.[a-z][A-Za-z0-9]*(\.[A-Za-z0-9_]+)+\b/, 'i18n key'],
  [/\bundefined\b/, 'undefined'],
  [/\bNaN\b/, 'NaN'],
  [/\[object Object\]/, '[object Object]'],
  [/Invalid Date/, 'Invalid Date'],
  [/\u2014/, 'em dash'],
];
// Buttons the walk never presses: they act at once (or end the session) instead of opening something.
const SKIP = /delete|remove|reboot|restart|apply|sync|refresh|log ?out|sign out|discard|reset|upgrade|stop|start|disable|enable|revoke|forget|clear|retry|test|verify|run|send|approve|reject|copy|download|export|install|power|shutdown|acknowledge|resolve|dismiss|close|cancel|back|next|previous|collapse|expand|toggle|theme|language|notifications|help|search/i;

function textDefects(txt) {
  const out = [];
  for (const [re, name] of TEXT_DEFECTS) {
    const m = txt.match(re);
    if (m) out.push(`${name}: ${txt.slice(Math.max(0, m.index - 40), m.index + m[0].length + 40).replace(/\s+/g, ' ')}`);
  }
  return out;
}

async function opened(page) {
  return page.evaluate(() => {
    // A dialog wins over a menu still closing behind it.
    const d = [...document.querySelectorAll('[role="dialog"], [role="alertdialog"]')].pop()
      ?? [...document.querySelectorAll('[role="menu"], [role="listbox"]')].pop();
    if (!d) return null;
    const role = d.getAttribute('role');
    const by = d.getAttribute('aria-labelledby');
    const title = ((by && document.getElementById(by)?.textContent) || d.getAttribute('aria-label') || '').trim();
    return { role, title, named: !!title || role === 'menu' || role === 'listbox', text: d.innerText || '' };
  });
}

// Row-menu items that only open something to look at or edit; never one that acts.
const MENU_OPEN = /^\s*(edit|view|details|configure|properties|inspect|show)\b/i;

async function pressButtons(page, rec, u, where) {
  // Wait for the page's lists to load (no spinner in main), up to 6 s.
  await page.waitForFunction(() => !(document.querySelector('main') || document.body).querySelector('.animate-spin'), null, { timeout: 6000 }).catch(() => {});
  const names = await page.evaluate(() =>
    [...(document.querySelector('main') || document.body).querySelectorAll('button:not([role="tab"])')]
      .filter((b) => !b.disabled && b.offsetParent !== null)
      .map((b) => (b.getAttribute('aria-label') || b.textContent || '').trim())
      .filter(Boolean));
  const seen = new Set();
  for (const name of names) {
    if (seen.has(name) || SKIP.test(name) || seen.size >= 25) continue;
    // Row menus repeat per row: three are enough to see the menu and its dialogs.
    if (/^actions for\b/i.test(name) && [...seen].filter((s) => /^actions for\b/i.test(s)).length >= 3) continue;
    seen.add(name);
    const tag = `${where}${name}`;
    try {
      const btn = page.locator('main').getByRole('button', { name, exact: true }).first();
      if (!(await btn.isVisible())) continue;
      await btn.click({ timeout: 2000 });
      let o = null;
      for (let i = 0; i < 6 && !o; i += 1) {
        await page.waitForTimeout(200);
        o = await opened(page);
      }
      if (o) {
        rec.opened.push(`${tag} -> ${o.role}${o.title ? `: ${o.title}` : ''}`);
        for (const d of textDefects(o.text)) rec.defects.push(`[${tag}] ${d}`);
        if (!o.named) rec.defects.push(`[${tag}] ${o.role} has no accessible name`);
        if (o.role === 'menu') {
          // Edit first: it opens the richest dialog, and "View details" often navigates instead.
          let item = page.getByRole('menuitem').filter({ hasText: /^\s*edit\b/i }).first();
          if (!(await item.count())) item = page.getByRole('menuitem').filter({ hasText: MENU_OPEN }).first();
          if (await item.count()) {
            const label = (await item.innerText()).trim();
            await item.click({ timeout: 2000 });
            // The dialog may load lazily; wait up to 3 s for it to replace the menu.
            for (let i = 0; i < 12; i += 1) {
              await page.waitForTimeout(250);
              o = await opened(page);
              if (o && o.role !== 'menu') break;
            }
            if (o && o.role !== 'menu') {
              rec.opened.push(`${tag} > ${label} -> ${o.role}${o.title ? `: ${o.title}` : ''}`);
              for (const d of textDefects(o.text)) rec.defects.push(`[${tag} > ${label}] ${d}`);
              if (!o.named) rec.defects.push(`[${tag} > ${label}] ${o.role} has no accessible name`);
            }
          }
        }
        await page.keyboard.press('Escape');
        await page.waitForTimeout(250);
        if (await opened(page)) await page.keyboard.press('Escape');
      }
      if (new URL(page.url()).pathname !== new URL(BASE + u).pathname) {
        await page.goto(BASE + u);
        await settle(page);
        return false; // the tab state is gone; the caller goes on from a fresh load
      }
    } catch (e) {
      rec.defects.push(`[${tag}] click failed: ${String(e).split('\n')[0].slice(0, 120)}`);
      await page.keyboard.press('Escape').catch(() => {});
    }
  }
  return true;
}

async function walk() {
  const theme = process.env.UI_SWEEP_THEME ?? 'dark';
  const crawled = JSON.parse(fs.readFileSync(path.join(OUT, 'crawl.json'), 'utf8'));
  // UI_SWEEP_URLS (comma-separated) walks pages the crawl does not reach, such as ones only a button opens.
  const listed = (process.env.UI_SWEEP_URLS ?? '').split(',').map((u) => u.trim()).filter(Boolean);
  const urls = listed.length ? listed : [...new Set(crawled.map((r) => r.url || r.path))].filter((u) => u.includes(filter));
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const { ctx, page } = await newPage(browser, VP, theme);
  const report = [];
  for (const u of urls) {
    const rec = { url: u, api: [], console: [], page: [], opened: [], defects: [] };
    page.removeAllListeners('console');
    page.removeAllListeners('pageerror');
    page.removeAllListeners('response');
    page.removeAllListeners('requestfailed');
    attachRecorders(page, rec);
    try {
      await page.goto(BASE + u);
      await settle(page);
      rec.page = textDefects(await page.evaluate(() => document.querySelector('main')?.innerText || document.body.innerText));
      if (process.env.UI_SWEEP_PROBE) {
        await page.evaluate(() => {
          const d = document.createElement('div');
          d.style.cssText = 'width:2000px;height:4px';
          d.className = 'sweep-probe';
          (document.querySelector('main') || document.body).prepend(d);
        });
      }
      // The page itself must not scroll sideways (a wide table inside its own scroll box is fine).
      const over = await page.evaluate(() => {
        // The app scrolls inside main, so main's own sideways scroll counts as the page's.
        const main = document.querySelector('main');
        const box = main && main.scrollWidth > main.clientWidth + 1 ? main : document.documentElement;
        const w = box.clientWidth;
        if (box.scrollWidth <= w + 1) return null;
        const edge = box === main ? main.getBoundingClientRect().right : w;
        // The first element past the right edge that no scrolling or clipping box holds in.
        const held = (e) => {
          for (let a = e.parentElement; a && a !== document.body; a = a.parentElement) {
            if (a === main) return false;
            if (/(auto|scroll|hidden|clip)/.test(getComputedStyle(a).overflowX)) return true;
          }
          return false;
        };
        const wide = [...document.querySelectorAll('main *')].find((e) => e.getBoundingClientRect().right > edge + 1 && !held(e));
        return `${box.scrollWidth}px wide in a ${w}px ${box === main ? 'main' : 'viewport'}${wide ? `; first: <${wide.tagName.toLowerCase()} class="${(wide.getAttribute('class') || '').slice(0, 80)}">` : ''}`;
      });
      if (over) rec.page.push(`page scrolls sideways: ${over}`);
      await pressButtons(page, rec, u, '');
      // In-page tabs (not the URL tabs the crawl already visits): each tab's own buttons.
      // By position: a tab's text often carries a count badge ("Devices69"), which an exact name misses.
      const tabs = await page.evaluate(() =>
        [...(document.querySelector('main') || document.body).querySelectorAll('[role="tab"]')]
          .map((t, i) => ({ i, name: (t.textContent || '').trim(), skip: t.getAttribute('aria-selected') === 'true' || t.hasAttribute('disabled') }))
          .filter((t) => !t.skip && t.name)
          .slice(0, 12));
      for (const { i, name: tab } of tabs) {
        try {
          const before = new URL(page.url()).pathname;
          await page.locator('main [role="tab"]').nth(i).click({ timeout: 2000 });
          await page.waitForTimeout(600);
          if (new URL(page.url()).pathname !== before) continue; // a URL tab: crawled on its own
          for (const d of textDefects(await page.evaluate(() => document.querySelector('main')?.innerText || ''))) rec.page.push(`[tab ${tab}] ${d}`);
          await pressButtons(page, rec, u, `tab ${tab}: `);
        } catch (e) {
          rec.defects.push(`[tab ${tab}] click failed: ${String(e).split('\n')[0].slice(0, 120)}`);
        }
      }
    } catch (e) {
      rec.page.push(`load failed: ${String(e).slice(0, 160)}`);
    }
    rec.page = [...new Set(rec.page)];
    rec.defects = [...new Set(rec.defects)];
    report.push(rec);
    const bad = rec.page.length + rec.defects.filter((d) => !d.includes('click failed')).length + rec.console.length;
    console.log(`${bad ? 'XX' : 'ok'} ${u} opened=${rec.opened.length}${bad ? ` defects=${bad}` : ''}`);
  }
  await ctx.close();
  await browser.close();
  const tag = listed.length ? '-listed' : filter ? '-' + slug(filter) : '';
  fs.writeFileSync(path.join(OUT, `walk-${theme}${VP_TAG}${tag}.json`), JSON.stringify(report, null, 2));
}

// Measured text contrast (WCAG AA: 4.5:1, or 3:1 for large text) of every visible text element in main, against
// the first solid background behind it. Skips text over images, gradients or translucent layers it cannot resolve.
async function contrast() {
  const theme = process.env.UI_SWEEP_THEME ?? 'dark';
  const crawled = JSON.parse(fs.readFileSync(path.join(OUT, 'crawl.json'), 'utf8'));
  const urls = [...new Set(crawled.map((r) => r.url || r.path))].filter((u) => u.includes(filter));
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const { ctx, page } = await newPage(browser, VP, theme);
  const report = [];
  for (const u of urls) {
    try {
      await page.goto(BASE + u);
      await settle(page);
      await page.waitForFunction(() => !(document.querySelector('main') || document.body).querySelector('.animate-spin'), null, { timeout: 6000 }).catch(() => {});
      // UI_SWEEP_INJECT plants given markup at the top of main, to measure a state the demo does not show (the
      // page's own stylesheet styles it). Use it on a page that renders the same component.
      if (process.env.UI_SWEEP_INJECT) {
        await page.evaluate((html) => {
          const d = document.createElement('div');
          d.className = 'bg-card p-4';
          d.innerHTML = html;
          (document.querySelector('main') || document.body).prepend(d);
        }, process.env.UI_SWEEP_INJECT);
      }
      // UI_SWEEP_PROBE=1 plants a known failure (light grey on white, about 1.6:1) to prove the check catches one.
      if (process.env.UI_SWEEP_PROBE) {
        await page.evaluate(() => {
          const d = document.createElement('div');
          d.style.cssText = 'background:#ffffff;color:#cccccc;font-size:14px';
          d.textContent = 'contrast probe';
          (document.querySelector('main') || document.body).prepend(d);
        });
      }
      const low = await page.evaluate(() => {
        const ctxx = document.createElement('canvas').getContext('2d');
        const rgba = (c) => {
          ctxx.clearRect(0, 0, 1, 1); ctxx.fillStyle = 'rgba(0,0,0,0)'; ctxx.fillStyle = c; ctxx.fillRect(0, 0, 1, 1);
          // The canvas resolves any CSS colour syntax (oklch, color-mix, rgb / a); unpremultiplied pixel + alpha.
          const d = ctxx.getImageData(0, 0, 1, 1).data;
          return [d[0], d[1], d[2], d[3] / 255];
        };
        const lum = ([r, g, b]) => { const f = (v) => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; }; return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b); };
        const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
        // Translucent layers (bg-success/10) are blended over what is under them, down to the first solid one.
        const bgOf = (el) => {
          const layers = [];
          for (let e = el; e; e = e.parentElement) {
            const cs = getComputedStyle(e);
            if (cs.backgroundImage && cs.backgroundImage !== 'none') return null;
            const c = rgba(cs.backgroundColor);
            if (c[3] > 0.01) layers.push(c);
            if (c[3] >= 0.99) break;
          }
          let base = layers.length && layers[layers.length - 1][3] >= 0.99 ? layers.pop() : rgba(getComputedStyle(document.body).backgroundColor);
          if (base[3] < 0.99) base = [255, 255, 255, 1];
          for (const [r, g, b, a] of layers.reverse()) base = [r * a + base[0] * (1 - a), g * a + base[1] * (1 - a), b * a + base[2] * (1 - a), 1];
          return base;
        };
        const out = [];
        const root = document.querySelector('main') || document.body;
        for (const el of root.querySelectorAll('*')) {
          const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent.trim()).join(' ').trim();
          if (!own || el.offsetParent === null) continue;
          const cs = getComputedStyle(el);
          if (cs.visibility === 'hidden' || Number(cs.opacity) < 0.99) continue;
          if (el.closest('[disabled],[aria-disabled="true"]')) continue; // disabled text is exempt
          const fg = rgba(cs.color); if (fg[3] < 0.99) continue;
          const bg = bgOf(el); if (!bg) continue;
          const r = ratio(fg, bg);
          const size = parseFloat(cs.fontSize); const bold = Number(cs.fontWeight) >= 700;
          const need = size >= 24 || (bold && size >= 18.66) ? 3 : 4.5;
          if (r < need) out.push({ text: own.slice(0, 50), ratio: Math.round(r * 100) / 100, need, cls: (el.getAttribute('class') || '').slice(0, 140) });
        }
        return out;
      });
      report.push({ url: u, low });
      console.log(`${low.length ? 'XX' : 'ok'} ${u}${low.length ? ` low=${low.length}` : ''}`);
    } catch (e) {
      report.push({ url: u, error: String(e).slice(0, 160) });
    }
  }
  await ctx.close();
  await browser.close();
  fs.writeFileSync(path.join(OUT, `contrast-${theme}${VP_TAG}${filter ? '-' + slug(filter) : ''}.json`), JSON.stringify(report, null, 2));
}

await (mode === 'shots' ? shots() : mode === 'walk' ? walk() : mode === 'contrast' ? contrast() : crawl());
