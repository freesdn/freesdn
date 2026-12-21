#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Every crawled page on the demo build twice: once as the demo answers, once with `window.__demoStrict` (see
 * src/demo/strictShapes.ts), which cuts each GET answer to the fields the openapi reply schema declares. A page
 * that only breaks in the strict run reads a field the real backend does not send.
 *
 * Reports, per page, what the strict run shows and the plain run does not: a crash (error boundary), console
 * errors, and the texts "undefined", "NaN", "Invalid Date", "[object Object]", "null".
 *
 * Env: UI_SWEEP_BASE (http://localhost:5180), UI_SWEEP_OUT (C:/freesdn-ui-shots), UI_SWEEP_URLS (comma list,
 * else crawl.json). Edge only (channel msedge). Writes shapes.json at the end; one line per page as it goes.
 */
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from '@playwright/test';

const BASE = process.env.UI_SWEEP_BASE ?? 'http://localhost:5180';
const OUT = process.env.UI_SWEEP_OUT ?? 'C:/freesdn-ui-shots';
const CRAWL = path.join(process.env.UI_SWEEP_CRAWL ?? 'C:/freesdn-ui-shots', 'crawl.json');

function urls() {
  const listed = (process.env.UI_SWEEP_URLS ?? '').split(',').map((u) => u.trim()).filter(Boolean);
  if (listed.length) return listed;
  return [...new Set(JSON.parse(fs.readFileSync(CRAWL, 'utf8')).map((r) => r.url || r.path))];
}

const BAD = /\b(undefined|NaN|Invalid Date|null)\b|\[object Object\]/;

function probe(bad) {
  const re = new RegExp(bad);
  const main = document.querySelector('main') ?? document.body;
  const out = new Set();
  const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const el = n.parentElement;
    if (!el || !el.getClientRects().length || el.closest('pre,code,textarea,[data-raw]')) continue;
    const t = n.textContent.trim();
    if (re.test(t)) out.add(t.slice(0, 120));
  }
  for (const el of main.querySelectorAll('[aria-label],[title],img[alt]')) {
    for (const a of ['aria-label', 'title', 'alt']) {
      const v = el.getAttribute(a);
      if (v && re.test(v)) out.add(`${a}="${v.slice(0, 100)}"`);
    }
  }
  const crashed = /Something went wrong|This page crashed|Unexpected Application Error/i.test(main.innerText);
  return { bad: [...out], crashed };
}

async function visit(browser, u, strict) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.addInitScript((s) => { if (s) window.__demoStrict = true; }, strict);
  const page = await ctx.newPage();
  const errors = [];
  page.on('pageerror', (e) => errors.push(String(e.message).slice(0, 160)));
  page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text().slice(0, 160)); });
  await page.goto(BASE + u);
  await page.waitForLoadState('networkidle', { timeout: 6000 }).catch(() => {});
  await page.waitForTimeout(2500);
  const r = await page.evaluate(probe, BAD.source).catch((e) => ({ bad: [`probe failed: ${e.message}`], crashed: true }));
  await ctx.close();
  return { ...r, errors: [...new Set(errors)] };
}

const browser = await chromium.launch({ channel: 'msedge', headless: true });
const results = [];
for (const u of urls()) {
  const plain = await visit(browser, u, false);
  const strict = await visit(browser, u, true);
  const rec = {
    url: u,
    crash: strict.crashed && !plain.crashed,
    bad: strict.bad.filter((b) => !plain.bad.includes(b)),
    errors: strict.errors.filter((e) => !plain.errors.includes(e)),
  };
  results.push(rec);
  const n = rec.bad.length + rec.errors.length + (rec.crash ? 1 : 0);
  console.log(`${n ? 'XX' : 'ok'} ${u}${n ? ` crash=${rec.crash} bad=${rec.bad.length} errors=${rec.errors.length}` : ''}`);
}
await browser.close();
fs.writeFileSync(path.join(OUT, 'shapes.json'), JSON.stringify(results, null, 1));
