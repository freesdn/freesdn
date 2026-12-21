// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Deeper page checks than ui-sweep.mjs walk, on the crawled URLs (crawl.json):
 *
 *   node scripts/ui-sweep-a11y.mjs a11y     # keyboard and screen-reader checks: unnamed controls, controls named only
 *                                           # by a placeholder, clickable things the keyboard cannot reach, broken
 *                                           # aria references, duplicate ids, heading order, and a Tab walk that
 *                                           # flags focus without a visible indicator or on something invisible.
 *                                           # Dialogs the page opens: focus moves in, Tab stays in, Escape closes
 *                                           # and focus goes back to the button that opened it.
 *   node scripts/ui-sweep-a11y.mjs i18n     # UI_SWEEP_LOCALE=es|zh (and en, for the baseline): text that spills
 *                                           # out of its box or is cut without an ellipsis, and UI text still in
 *                                           # English (a value of an en locale file shown as is, or an English
 *                                           # label, title, placeholder or aria-label).
 *
 * Env as in ui-sweep.mjs: UI_SWEEP_BASE, UI_SWEEP_OUT, UI_SWEEP_THEME, UI_SWEEP_VIEWPORT, UI_SWEEP_URLS, and
 * UI_SWEEP_DIALOGS=0 to skip the dialog checks. Read only: it presses only buttons that open something (the same
 * SKIP list as the walk, matched on the English name, so a11y runs in English; i18n presses nothing).
 */
import { chromium } from '@playwright/test';
import fs from 'node:fs';
import path from 'node:path';

const BASE = process.env.UI_SWEEP_BASE ?? 'http://localhost:5180';
const OUT = process.env.UI_SWEEP_OUT ?? 'C:/freesdn-ui-shots';
const mode = process.argv[2] ?? 'a11y';
const filter = process.argv[3] ?? '';
const THEME = process.env.UI_SWEEP_THEME ?? 'dark';
const LOCALE = process.env.UI_SWEEP_LOCALE ?? 'en';
const VIEWPORTS = { desktop: [1440, 900], tablet: [1024, 768], phone: [390, 844] };
const VPN = process.env.UI_SWEEP_VIEWPORT ?? 'desktop';
const [W, H] = VIEWPORTS[VPN] ?? VIEWPORTS.desktop;
const SKIP = /delete|remove|reboot|restart|apply|sync|refresh|log ?out|sign out|discard|reset|upgrade|stop|start|disable|enable|revoke|forget|clear|retry|test|verify|run|send|approve|reject|copy|download|export|install|power|shutdown|acknowledge|resolve|dismiss|close|cancel|back|next|previous|collapse|expand|toggle|theme|language|notifications|help|search/i;

function urls() {
  const listed = (process.env.UI_SWEEP_URLS ?? '').split(',').map((u) => u.trim()).filter(Boolean);
  if (listed.length) return listed;
  const crawled = JSON.parse(fs.readFileSync(path.join(OUT, 'crawl.json'), 'utf8'));
  return [...new Set(crawled.map((r) => r.url || r.path))].filter((u) => u.includes(filter));
}

async function open(browser) {
  const ctx = await browser.newContext({ viewport: { width: W, height: H } });
  await ctx.addInitScript(([theme, locale]) => {
    try {
      const key = 'freesdn-ui-settings';
      const cur = JSON.parse(localStorage.getItem(key) || '{"state":{},"version":0}');
      cur.state = { ...(cur.state || {}), theme };
      localStorage.setItem(key, JSON.stringify(cur));
      localStorage.setItem('freesdn_locale', locale);
    } catch {
      /* ignore */
    }
  }, [THEME, LOCALE]);
  return { ctx, page: await ctx.newPage() };
}

async function settle(page) {
  await page.waitForLoadState('domcontentloaded');
  await page.waitForLoadState('networkidle', { timeout: 2500 }).catch(() => {});
  await page.waitForFunction(() => !(document.querySelector('main') || document.body).querySelector('.animate-spin'), null, { timeout: 6000 }).catch(() => {});
  await page.waitForTimeout(400);
}

// ── In-page helpers, installed once per document ───────────────────────────────────────────────────────────────
const HELPERS = () => {
  if (window.__a11y) return;
  const INTERACTIVE = 'a[href],button,summary,input:not([type="hidden"]),select,textarea,[role="button"],[role="link"],[role="tab"],[role="menuitem"],[role="menuitemcheckbox"],[role="menuitemradio"],[role="checkbox"],[role="switch"],[role="combobox"],[role="radio"],[role="slider"],[role="option"],[role="spinbutton"],[role="textbox"],[role="searchbox"]';
  const FOCUSABLE = 'a[href],summary,button:not([disabled]),input:not([disabled]):not([type="hidden"]),select:not([disabled]),textarea:not([disabled]),[tabindex]:not([tabindex="-1"]),[contenteditable="true"]';
  const visible = (el) => {
    if (!el.getClientRects().length) return false;
    const cs = getComputedStyle(el);
    return cs.visibility !== 'hidden' && cs.display !== 'none' && Number(cs.opacity) > 0.05;
  };
  const textOf = (node) => {
    let out = '';
    for (const c of node.childNodes) {
      if (c.nodeType === 3) out += c.textContent;
      else if (c.nodeType === 1) {
        if (c.getAttribute('aria-hidden') === 'true') continue;
        if (c.tagName === 'IMG') out += ` ${c.getAttribute('alt') || ''} `;
        else if (c.getAttribute('aria-label')) out += ` ${c.getAttribute('aria-label')} `;
        else if (c.tagName.toLowerCase() === 'svg') out += ` ${c.querySelector('title')?.textContent || ''} `;
        else if (getComputedStyle(c).display !== 'none') out += ` ${textOf(c)} `;
      }
    }
    return out.replace(/\s+/g, ' ').trim();
  };
  const name = (el) => {
    const lb = el.getAttribute('aria-labelledby');
    if (lb) {
      const t = lb.split(/\s+/).map((id) => document.getElementById(id)?.textContent || '').join(' ').trim();
      if (t) return { n: t, how: 'labelledby' };
    }
    const al = el.getAttribute('aria-label');
    if (al && al.trim()) return { n: al.trim(), how: 'aria-label' };
    const field = ['INPUT', 'SELECT', 'TEXTAREA'].includes(el.tagName);
    if (field || el.getAttribute('role') === 'combobox' || el.getAttribute('role') === 'switch' || el.getAttribute('role') === 'checkbox') {
      if (el.id) {
        const l = document.querySelector(`label[for="${CSS.escape(el.id)}"]`);
        if (l && textOf(l)) return { n: textOf(l), how: 'label' };
      }
      const wrap = el.closest('label');
      if (wrap && textOf(wrap)) return { n: textOf(wrap), how: 'label' };
    }
    if (!field) {
      const t = textOf(el);
      if (t) return { n: t, how: 'content' };
    }
    if (el.tagName === 'INPUT' && ['submit', 'button', 'reset'].includes(el.type) && el.value) return { n: el.value, how: 'value' };
    const ti = el.getAttribute('title');
    if (ti && ti.trim()) return { n: ti.trim(), how: 'title' };
    const ph = el.getAttribute('placeholder');
    if (ph && ph.trim()) return { n: ph.trim(), how: 'placeholder' };
    return { n: '', how: '' };
  };
  const desc = (el) => {
    const cls = (el.getAttribute('class') || '').split(/\s+/).slice(0, 6).join('.');
    const role = el.getAttribute('role');
    const t = (el.textContent || el.getAttribute('placeholder') || '').replace(/\s+/g, ' ').trim().slice(0, 40);
    return `<${el.tagName.toLowerCase()}${role ? ` role=${role}` : ''}${cls ? ` .${cls}` : ''}>${t ? ` "${t}"` : ''}`;
  };
  // What focus may change to show itself: compared focused vs unfocused, on the element and two wrappers.
  const LOOK = ['outlineStyle', 'outlineWidth', 'outlineColor', 'boxShadow', 'backgroundColor', 'borderTopColor', 'borderBottomColor', 'color', 'textDecorationLine', 'width', 'height', 'clipPath', 'clip'];
  const look = (el) => {
    const out = [];
    for (let e = el, i = 0; e && i < 3; e = e.parentElement, i += 1) {
      const cs = getComputedStyle(e);
      out.push(LOOK.map((k) => (k === 'outlineColor' && cs.outlineStyle === 'none' ? '' : cs[k])).join('|'));
    }
    // An SVG group (a graph edge) draws no outline: its path's stroke shows focus instead.
    const p = el.querySelector?.(':scope > path, :scope > .react-flow__edge-path');
    if (p) out.push(`${getComputedStyle(p).stroke}|${getComputedStyle(p).strokeWidth}`);
    return out.join('#');
  };
  const focusShown = () => true; // decided after the walk, in tabWalk
  window.__a11y = { INTERACTIVE, FOCUSABLE, visible, textOf, name, desc, focusShown, look };
};

/** Static checks of one root (main, or a dialog). */
const STATIC = (rootSel) => {
  const { INTERACTIVE, FOCUSABLE, visible, name, desc } = window.__a11y;
  const root = rootSel ? document.querySelector(rootSel) : (document.querySelector('main') || document.body);
  if (!root) return { issues: [`no root ${rootSel}`] };
  const issues = [];
  const hiddenNative = (el) => el.closest('[aria-hidden="true"]') && el.tabIndex < 0;
  const els = [...root.querySelectorAll(INTERACTIVE)].filter((el) => visible(el) && !hiddenNative(el));
  for (const el of els) {
    if (el.closest('[aria-hidden="true"]') && !el.closest('[inert]')) issues.push(`focusable inside aria-hidden: ${desc(el)}`);
    const { n, how } = name(el);
    if (!n) issues.push(`no accessible name: ${desc(el)}`);
    else if (how === 'placeholder') issues.push(`named only by its placeholder: ${desc(el)}`);
  }
  // Something that looks clickable (pointer cursor) but the keyboard cannot reach: no focusable self, ancestor or
  // descendant. Only the outermost such element, where the pointer starts.
  for (const el of root.querySelectorAll('*')) {
    if (!visible(el)) continue;
    const cs = getComputedStyle(el);
    if (cs.cursor !== 'pointer') continue;
    if (el.parentElement && getComputedStyle(el.parentElement).cursor === 'pointer') continue;
    if (el.matches(INTERACTIVE) || el.matches(FOCUSABLE) || el.closest(INTERACTIVE) || el.closest(FOCUSABLE) || el.querySelector(FOCUSABLE)) continue;
    if (el.tagName === 'LABEL') continue; // a label clicks its control
    issues.push(`pointer cursor, no keyboard path: ${desc(el)}`);
  }
  for (const attr of ['aria-labelledby', 'aria-describedby', 'aria-controls']) {
    for (const el of root.querySelectorAll(`[${attr}]`)) {
      for (const id of el.getAttribute(attr).split(/\s+/).filter(Boolean)) {
        if (!document.getElementById(id) && !(attr === 'aria-controls' && el.getAttribute('aria-expanded') === 'false')) {
          issues.push(`${attr} points at a missing id "${id}": ${desc(el)}`);
        }
      }
    }
  }
  const ids = new Map();
  for (const el of document.querySelectorAll('[id]')) ids.set(el.id, (ids.get(el.id) || 0) + 1);
  for (const [id, c] of ids) if (c > 1 && id) issues.push(`duplicate id "${id}" x${c}`);
  for (const img of root.querySelectorAll('img:not([alt])')) if (visible(img)) issues.push(`img without alt: ${desc(img)}`);
  if (!rootSel) {
    const h1 = [...document.querySelectorAll('h1')].filter(visible);
    if (h1.length !== 1) issues.push(`${h1.length} visible h1`);
    let last = 0;
    for (const h of [...root.querySelectorAll('h1,h2,h3,h4,h5,h6')].filter(visible)) {
      const lv = Number(h.tagName[1]);
      if (last && lv > last + 1) issues.push(`heading jumps h${last} -> h${lv}: "${h.textContent.trim().slice(0, 40)}"`);
      last = lv;
    }
    if (document.querySelectorAll('main').length !== 1) issues.push(`${document.querySelectorAll('main').length} main landmarks`);
  }
  return { issues: [...new Set(issues)] };
};

/** Tab through the page; report focus with no visible indicator, on something invisible, or stuck. */
async function tabWalk(page, steps, within) {
  const issues = [];
  const seen = [];
  for (let i = 0; i < steps; i += 1) {
    await page.keyboard.press('Tab');
    await page.waitForTimeout(160);
    const r = await page.evaluate((sel) => {
      const el = document.activeElement;
      if (!el || el === document.body) return { body: true };
      const { visible, desc, look } = window.__a11y;
      (window.__tabbed ||= []).push({ el, focused: look(el) });
      const rect = el.getBoundingClientRect();
      const inside = sel ? !!el.closest(sel) : true;
      const sr = el.closest('.sr-only') || (rect.width <= 1 && rect.height <= 1);
      return { d: desc(el), vis: visible(el) && !sr, inside, key: `${desc(el)}@${Math.round(rect.x)},${Math.round(rect.y)}`, skip: /skip to/i.test(el.textContent || '') };
    }, within);
    if (r.body) {
      if (within) issues.push('focus left the dialog to the page body');
      break;
    }
    if (within && !r.inside) { issues.push(`Tab left the dialog: ${r.d}`); break; }
    if (!r.vis && !r.skip) issues.push(`focus on something not visible: ${r.d}`);
    if (seen.length && seen[seen.length - 1] === r.key) {
      // A dialog with one control keeps Tab on it: that is the focus trap working, not a stuck Tab.
      const one = within && (await page.evaluate((sel) => {
        const d = document.querySelectorAll(sel);
        const box = d[d.length - 1];
        return [...box.querySelectorAll(window.__a11y.FOCUSABLE)].filter((e) => e.tabIndex >= 0 && window.__a11y.visible(e)).length <= 1;
      }, within));
      if (!one) issues.push(`Tab stuck on ${r.d}`);
      break;
    }
    seen.push(r.key);
    if (!within && seen.length > 3 && seen.indexOf(r.key) < seen.length - 1 && seen.indexOf(r.key) === 0) break; // wrapped
  }
  // Unfocus, let transitions end, and compare each stop's look with its focused look.
  await page.evaluate(() => document.activeElement?.blur?.());
  await page.waitForTimeout(350);
  const flat = await page.evaluate(() => {
    const { look, desc } = window.__a11y;
    const out = [];
    for (const { el, focused } of window.__tabbed || []) if (el.isConnected && look(el) === focused) out.push(desc(el));
    window.__tabbed = [];
    return out;
  });
  for (const d of flat) issues.push(`focus not visible (looks the same focused): ${d}`);
  return { issues: [...new Set(issues)], stops: seen.length };
}

async function dialogChecks(page, rec) {
  await page.evaluate(HELPERS);
  const names = await page.evaluate(() =>
    [...(document.querySelector('main') || document.body).querySelectorAll('button:not([role="tab"])')]
      .filter((b) => !b.disabled && b.offsetParent !== null)
      .map((b) => (b.getAttribute('aria-label') || b.textContent || '').trim())
      .filter(Boolean));
  const seen = new Set();
  for (const nm of names) {
    if (seen.has(nm) || SKIP.test(nm) || seen.size >= 8) continue;
    if (/^actions for\b/i.test(nm) && [...seen].some((s) => /^actions for\b/i.test(s))) continue;
    seen.add(nm);
    const tag = `[${nm.slice(0, 40)}]`;
    try {
      const btn = page.locator('main').getByRole('button', { name: nm, exact: true }).first();
      if (!(await btn.isVisible())) continue;
      await btn.focus();
      await page.keyboard.press('Enter'); // keyboard, not a click: the button must work from the keyboard
      let role = null;
      for (let i = 0; i < 8 && !role; i += 1) {
        await page.waitForTimeout(200);
        role = await page.evaluate(() => {
          const d = [...document.querySelectorAll('[role="dialog"],[role="alertdialog"]')].pop() ?? [...document.querySelectorAll('[role="menu"]')].pop();
          return d ? d.getAttribute('role') : null;
        });
      }
      if (!role) continue;
      const sel = role === 'menu' ? '[role="menu"]' : '[role="dialog"]:last-of-type, [role="alertdialog"]:last-of-type';
      const inside = await page.evaluate((s) => !!document.activeElement?.closest(s), sel);
      if (!inside) rec.dialogs.push(`${tag} ${role}: focus did not move into it`);
      if (role !== 'menu') {
        await page.evaluate(HELPERS);
        const st = await page.evaluate(STATIC, '[role="dialog"]:last-of-type, [role="alertdialog"]:last-of-type');
        for (const i of st.issues) if (!/duplicate id|visible h1|main landmarks|heading/.test(i)) rec.dialogs.push(`${tag} ${i}`);
        const tw = await tabWalk(page, 25, '[role="dialog"], [role="alertdialog"]');
        for (const i of tw.issues) rec.dialogs.push(`${tag} ${i}`);
      }
      await page.keyboard.press('Escape');
      await page.waitForTimeout(350);
      const after = await page.evaluate(() => ({
        open: !!document.querySelector('[role="dialog"],[role="alertdialog"],[role="menu"]'),
        back: document.activeElement && document.activeElement !== document.body ? window.__a11y?.desc(document.activeElement) ?? document.activeElement.tagName : 'body',
      }));
      if (after.open) {
        rec.dialogs.push(`${tag} ${role}: Escape did not close it`);
        await page.keyboard.press('Escape');
      } else if (!(await btn.evaluate((b) => b === document.activeElement || b.contains(document.activeElement)).catch(() => false))) {
        rec.dialogs.push(`${tag} ${role}: focus did not go back to its button (now ${after.back})`);
      }
    } catch (e) {
      rec.dialogs.push(`${tag} check failed: ${String(e).split('\n')[0].slice(0, 100)}`);
      await page.keyboard.press('Escape').catch(() => {});
    }
  }
}

async function a11y() {
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const { ctx, page } = await open(browser);
  const report = [];
  for (const u of urls()) {
    const rec = { url: u, static: [], tab: [], dialogs: [] };
    try {
      await page.goto(BASE + u);
      await settle(page);
      await page.evaluate(HELPERS);
      rec.static = (await page.evaluate(STATIC, null)).issues;
      await page.evaluate(() => { document.activeElement?.blur?.(); window.scrollTo(0, 0); });
      const tw = await tabWalk(page, 45, null);
      rec.tab = tw.issues;
      rec.stops = tw.stops;
      if (process.env.UI_SWEEP_DIALOGS !== '0') {
        await page.goto(BASE + u);
        await settle(page);
        await dialogChecks(page, rec);
      }
    } catch (e) {
      rec.static.push(`load failed: ${String(e).slice(0, 160)}`);
    }
    report.push(rec);
    const n = rec.static.length + rec.tab.length + rec.dialogs.length;
    console.log(`${n ? 'XX' : 'ok'} ${u} stops=${rec.stops ?? 0}${n ? ` issues=${n}` : ''}`);
  }
  await ctx.close();
  await browser.close();
  fs.writeFileSync(path.join(OUT, `a11y-${THEME}${VPN === 'desktop' ? '' : '-' + VPN}${filter ? '-' + filter.replace(/\W+/g, '_') : ''}.json`), JSON.stringify(report, null, 2));
}

// ── i18n ────────────────────────────────────────────────────────────────────────────────────────────────────────
function englishValues() {
  const dir = path.resolve('public/locales');
  const leaves = (o, out) => {
    for (const v of Object.values(o)) {
      if (typeof v === 'string') out.push(v);
      else if (v && typeof v === 'object') leaves(v, out);
    }
    return out;
  };
  const en = new Set();
  const local = new Set();
  for (const f of fs.readdirSync(path.join(dir, 'en'))) {
    for (const v of leaves(JSON.parse(fs.readFileSync(path.join(dir, 'en', f), 'utf8')), [])) en.add(v.trim());
    if (LOCALE !== 'en' && fs.existsSync(path.join(dir, LOCALE, f))) {
      for (const v of leaves(JSON.parse(fs.readFileSync(path.join(dir, LOCALE, f), 'utf8')), [])) local.add(v.trim());
    }
  }
  // Only English text the locale does not also use (names such as "VLAN", "PoE", "OPNsense" read the same).
  return [...en].filter((v) => !local.has(v) && /[a-z]{3,}/.test(v) && !/\{\{/.test(v) && v.split(/\s+/).length >= 2);
}

const I18N_PAGE = ([englishList, locale]) => {
  const english = new Set(englishList);
  // Whole English words: JS \b treats an accented letter as a break, so "Topología" would end in the word "a".
  const STOP = /(^|[^\p{L}])(the|and|or|of|to|for|with|this|that|not|is|are|be|your|from|on|an|all|new|add|edit|save|select|failed|loading|enter|show|hide)(?=$|[^\p{L}])/iu;
  const SPANISH = /[áéíóúñ¿¡]|(^|[^\p{L}])(el|la|los|las|de|del|un|una|para|con|por|sin|que|se|su|sus|al|es|no|y|o)(?=$|[^\p{L}])/iu;
  const looksEnglish = (t) => /[A-Za-z]{3,}/.test(t) && STOP.test(t)
    && (locale === 'zh' ? !/[\u4e00-\u9fff]/.test(t) : !SPANISH.test(t));
  const root = document.querySelector('main') || document.body;
  const out = { overflow: [], english: [] };
  const visible = (el) => el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden';
  const path = (el) => {
    const p = [];
    for (let e = el; e && e !== document.body && p.length < 8; e = e.parentElement) {
      const i = e.parentElement ? [...e.parentElement.children].indexOf(e) : 0;
      p.unshift(`${e.tagName.toLowerCase()}${i}`);
    }
    return p.join('>');
  };
  // Data, not UI copy: table cells, code, the values of a definition list, device names in links.
  const isData = (el) => !!el.closest('td, code, pre, kbd, [data-sweep-data], .font-mono, dd, [role="cell"], [role="gridcell"], option');
  const ui = 'button, [role="button"], [role="tab"], [role="menuitem"], label, th, [role="columnheader"], h1, h2, h3, h4, legend, .badge, [data-slot="badge"], [class*="rounded-full"]';
  for (const el of root.querySelectorAll('*')) {
    if (!visible(el)) continue;
    const own = [...el.childNodes].filter((n) => n.nodeType === 3).map((n) => n.textContent).join('').trim();
    if (!own) continue;
    const cs = getComputedStyle(el);
    // A 1px box is the screen-reader-only pattern (sr-only): hidden on purpose.
    const spillX = el.scrollWidth > el.clientWidth + 2 && el.clientWidth > 2 && !el.closest('.sr-only');
    if (spillX && cs.display !== 'inline') {
      const clipped = /(hidden|clip)/.test(cs.overflowX);
      const ell = cs.textOverflow === 'ellipsis';
      const titled = !!(el.getAttribute('title') || el.closest('[title]'));
      if (!clipped) out.overflow.push({ kind: 'spills', text: own.slice(0, 60), path: path(el), w: `${el.scrollWidth}/${el.clientWidth}` });
      else if (!ell) out.overflow.push({ kind: 'cut, no ellipsis', text: own.slice(0, 60), path: path(el), w: `${el.scrollWidth}/${el.clientWidth}` });
      else if (!titled && el.matches(ui)) out.overflow.push({ kind: 'ellipsis, no title', text: own.slice(0, 60), path: path(el), w: `${el.scrollWidth}/${el.clientWidth}` });
    }
    // A button or label whose text wraps onto 3+ lines where English fits on one is a squeeze worth a look.
    if (el.matches('button, [role="tab"], th, [role="columnheader"], label, [data-slot="badge"]')) {
      // Count the text's own lines: distinct tops of its line boxes.
      const tops = new Set();
      for (const n of el.childNodes) {
        if (n.nodeType !== 3 || !n.textContent.trim()) continue;
        const r = document.createRange();
        r.selectNodeContents(n);
        for (const b of r.getClientRects()) if (b.width > 1) tops.add(Math.round(b.top));
      }
      if (tops.size >= 3) out.overflow.push({ kind: `wraps to ${tops.size} lines`, text: own.slice(0, 60), path: path(el), w: `${el.clientWidth}px` });
    }
    if (locale !== 'en' && !isData(el)) {
      const t = own.replace(/\s+/g, ' ');
      if (english.has(t)) out.english.push({ text: t.slice(0, 80), where: el.tagName.toLowerCase() });
      else if (el.matches(ui) && looksEnglish(t)) {
        out.english.push({ text: t.slice(0, 80), where: `${el.tagName.toLowerCase()} (looks English)` });
      }
    }
  }
  if (locale !== 'en') {
    for (const el of document.querySelectorAll('[placeholder], [aria-label], [title]')) {
      if (!visible(el) || el.closest('td, code, pre')) continue;
      for (const a of ['placeholder', 'aria-label', 'title']) {
        const v = (el.getAttribute(a) || '').trim();
        if (!v) continue;
        // A title that repeats data shown in the element (a name, an event message) is data, not UI copy.
        if (a === 'title' && (el.textContent || '').includes(v.split(' · ').pop().slice(0, 20))) continue;
        if (english.has(v) || looksEnglish(v)) {
          out.english.push({ text: `${a}="${v.slice(0, 70)}"`, where: el.tagName.toLowerCase() });
        }
      }
    }
  }
  const main = document.querySelector('main');
  if (main && main.scrollWidth > main.clientWidth + 1) out.overflow.push({ kind: 'page scrolls sideways', text: '', path: 'main', w: `${main.scrollWidth}/${main.clientWidth}` });
  const dedupe = (a) => [...new Map(a.map((x) => [JSON.stringify([x.kind, x.text, x.where]), x])).values()];
  return { overflow: dedupe(out.overflow), english: dedupe(out.english) };
};

async function i18n() {
  const english = LOCALE === 'en' ? [] : englishValues();
  const browser = await chromium.launch({ channel: 'msedge', headless: true });
  const { ctx, page } = await open(browser);
  const report = [];
  for (const u of urls()) {
    const rec = { url: u, overflow: [], english: [] };
    try {
      await page.goto(BASE + u);
      await settle(page);
      Object.assign(rec, await page.evaluate(I18N_PAGE, [english, LOCALE]));
      const tabs = await page.evaluate(() => [...(document.querySelector('main') || document.body).querySelectorAll('[role="tab"]')]
        .map((t, i) => ({ i, sel: t.getAttribute('aria-selected') === 'true' || t.hasAttribute('disabled') })).filter((t) => !t.sel).slice(0, 10).map((t) => t.i));
      for (const i of tabs) {
        const before = new URL(page.url()).pathname;
        await page.locator('main [role="tab"]').nth(i).click({ timeout: 2000 }).catch(() => {});
        await page.waitForTimeout(500);
        if (new URL(page.url()).pathname !== before) { await page.goto(BASE + u); await settle(page); continue; }
        const r = await page.evaluate(I18N_PAGE, [english, LOCALE]);
        rec.overflow.push(...r.overflow.map((x) => ({ ...x, tab: i })));
        rec.english.push(...r.english.map((x) => ({ ...x, tab: i })));
      }
    } catch (e) {
      rec.overflow.push({ kind: 'load failed', text: String(e).slice(0, 160) });
    }
    report.push(rec);
    console.log(`${rec.overflow.length + rec.english.length ? 'XX' : 'ok'} ${u} overflow=${rec.overflow.length} english=${rec.english.length}`);
  }
  await ctx.close();
  await browser.close();
  fs.writeFileSync(path.join(OUT, `i18n-${LOCALE}-${THEME}${VPN === 'desktop' ? '' : '-' + VPN}${filter ? '-' + filter.replace(/\W+/g, '_') : ''}.json`), JSON.stringify(report, null, 2));
}

await (mode === 'i18n' ? i18n() : a11y());
