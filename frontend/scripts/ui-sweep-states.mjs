#!/usr/bin/env node
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Error and loading states of every crawled page, on the demo build (`vite --mode demo`), through the demo
 * adapter's sweep hooks (src/demo/mockApi.ts sweepHook): the app shell still loads, the page's own reads fail
 * (503) or hang.
 *
 *  - error:   every read fails. The page must say a read failed; an empty state ("No gateways yet") there claims
 *             the server holds nothing, which it never said.
 *  - loading: every read takes 8 s. At 1.5 s the page must show it is loading, not an empty state.
 *
 * Env: UI_SWEEP_BASE (http://localhost:5180), UI_SWEEP_OUT (C:/freesdn-ui-shots), UI_SWEEP_URLS (comma list,
 * else crawl.json). Edge only (channel msedge). Writes states.json at the end; one line per page as it goes.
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

// What a page says when it holds nothing. Said while every read failed (or before any answered), it is a claim
// the server never made.
const EMPTY = /\b(no [a-z][a-z -]{2,40} (yet|found|configured|available|to show|recorded|match)|there (are|is) no |nothing (here|to show|yet)|no data\b|is empty\b)/i;
const ERROR = /(could ?n[o']t|can ?n[o']t|failed|unavailable|unable|error|did not answer|went wrong|try again|not reachable)/i;
const LOADING = /\b(loading|fetching|checking|reading)\b/i;

function pageProbe() {
  const main = document.querySelector('main') ?? document.body;
  const visible = (el) => !!el.getClientRects().length && getComputedStyle(el).visibility !== 'hidden';
  const lines = [];
  const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  for (let n = walker.nextNode(); n; n = walker.nextNode()) {
    const t = n.textContent.trim();
    if (t && n.parentElement && visible(n.parentElement) && !n.parentElement.closest('[aria-hidden="true"], nav, header')) lines.push(t);
  }
  return {
    text: lines,
    alerts: [...main.querySelectorAll('[role=alert]')].filter(visible).map((a) => a.textContent.trim().slice(0, 120)),
    busy: !!main.querySelector('[aria-busy="true"], [role=progressbar], .animate-pulse, .animate-spin, [data-loading]'),
    status: [...main.querySelectorAll('[role=status]')].filter(visible).map((a) => a.textContent.trim().slice(0, 80)),
  };
}

async function visit(browser, url, hook, waitMs) {
  const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  await ctx.addInitScript((h) => {
    localStorage.setItem('freesdn_locale', 'en');
    Object.assign(window, h);
  }, hook);
  const page = await ctx.newPage();
  try {
    await page.goto(BASE + url, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(waitMs);
    return await page.evaluate(pageProbe);
  } finally {
    await ctx.close();
  }
}

const browser = await chromium.launch({ channel: 'msedge', headless: true });
const report = [];
for (const url of urls()) {
  const issues = [];
  try {
    const err = await visit(browser, url, { __demoFail: '.' }, 5000);
    const said = err.text.join(' \n ');
    const empties = err.text.filter((t) => EMPTY.test(t) && t.length < 160);
    const errorShown = err.alerts.length > 0 || err.text.some((t) => ERROR.test(t));
    if (!errorShown) issues.push(`error: no failure shown (${said.slice(0, 140)})`);
    for (const e of empties) issues.push(`error: empty state while every read failed: "${e.slice(0, 120)}"`);
    const load = await visit(browser, url, { __demoDelay: 8000 }, 1500);
    const loadEmpties = load.text.filter((t) => EMPTY.test(t) && t.length < 160);
    const loadingShown = load.busy || load.status.length > 0 || load.text.some((t) => LOADING.test(t));
    if (!loadingShown) issues.push(`loading: nothing says it is loading (${load.text.join(' | ').slice(0, 140)})`);
    for (const e of loadEmpties) issues.push(`loading: empty state before any answer: "${e.slice(0, 120)}"`);
  } catch (e) {
    issues.push(`sweep error: ${String(e).slice(0, 160)}`);
  }
  report.push({ url, issues });
  console.log(`${issues.length ? 'XX' : 'ok'} ${url}${issues.length ? ' issues=' + issues.length : ''}`);
}
await browser.close();
fs.mkdirSync(OUT, { recursive: true });
fs.writeFileSync(path.join(OUT, 'states.json'), JSON.stringify(report, null, 2));
