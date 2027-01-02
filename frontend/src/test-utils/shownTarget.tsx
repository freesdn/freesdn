// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * A page that shows one target out of several, a cluster, an appliance, a site, must send its change to the one it
 * showed when the window was opened. `shownTarget` opens the page with the data of the demo, where every controller,
 * gateway, phone system and recorder stands twice with the same content. It presses its way through a window, and just
 * before the last press the lists come back in another order, or without the target that is shown.
 */
import type { ReactElement } from 'react';
import { act, cleanup, fireEvent } from '@testing-library/react';
import { QueryClient } from '@tanstack/react-query';
import { AxiosError, type AxiosResponse, type InternalAxiosRequestConfig } from 'axios';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { api } from '@/lib/api/client';
import { keepFailedRead } from '@/lib/keepFailedRead';
import { demoAxiosAdapter } from '@/demo/mockApi';
import { demoUser } from '@/demo/identity';
import { useAuthStore } from '@/stores/authStore';
import { useSiteStore } from '@/stores/siteStore';
import { useUIStore } from '@/stores';
import type { Site } from '@/lib/api/types';
import { renderWithProviders } from './render';

type Row = Record<string, unknown>;
type Name = string | RegExp;
/**
 * The name of a button, switch or menu item, looked for in the open menu or window first; the row that is ticked; or the
 * entry chosen in a list field. The empty fields of an open window are filled by themselves, those of a page on request.
 */
export type Press = Name | { tick: Name } | { choose: Name; of: Name } | { fill: 'page' };
export type Change = { order: true } | { gone: string };
interface Page { path: string; page: ReactElement; route?: string; site?: string }

const isRow = (x: unknown): x is Row => !!x && typeof x === 'object' && !Array.isArray(x);
const lists = (d: unknown): unknown[][] => (Array.isArray(d) ? [d] : isRow(d) ? (Object.values(d).filter(Array.isArray) as unknown[][]) : []);
const TWINNED = /^\/(controllers|gateways|voip\/pbx|nvrs|cameras\/nvrs)\/?$/;
const twinOf = (id: string) => `feed${id.slice(4)}`;
const swap = (text: string, from: string, to: string) => text.split(from).join(to);

/** Answers the demo does not have, by path, or by method and path for what is sent. */
const own: Record<string, unknown> = {};
const world = { change: null as Change | null, sent: [] as string[], flying: 0, twinned: new Set<string>() };

function changed(data: unknown): unknown {
  const { change } = world;
  if (!change) return data;
  const copy = structuredClone(data);
  for (const list of lists(copy)) {
    if (!list.every(isRow)) continue;
    if ('order' in change) list.reverse();
    else list.splice(0, list.length, ...list.filter((r) => ![r.id, r.controller_id, r.site_id, r.gateway_id, r.pbx_id].includes(change.gone)));
  }
  return copy;
}

const swapIn = (text: string) => [...world.twinned].reduce((t, id) => swap(t, twinOf(id), id), text);
const pause = (ms: number) => new Promise((r) => { setTimeout(r, ms); });
/** A new number for each request, or the time of day: the same press sends another one each time. */
const steady = (s: string) => s
  .replace(/"(request_id|idempotency_key|client_request_id)":"[^"]*"/g, '"$1":"~"')
  .replace(/(freesdn-|snap-)[0-9a-f-]{10,}/g, '$1~')
  .replace(/-m[0-9a-z]{7}(?=")/g, '-~')
  .replace(/20\d\d-\d\d-\d\dT[\d:.]+Z?/g, 'now');

async function answer(config: InternalAxiosRequestConfig): Promise<AxiosResponse> {
  const method = (config.method ?? 'get').toLowerCase();
  const path = (config.url ?? '').split('?')[0];
  const reply = (status: number, data: unknown) => ({ config, data, status, statusText: String(status), headers: {} }) as AxiosResponse;
  world.flying += 1;
  try {
    await pause(1);
    // Asked for by the page itself, and changes nothing.
    if (method !== 'get' && !/\/(preflight|stream-token)(\/|$)/.test(config.url ?? '')) {
      const body = config.data instanceof FormData ? JSON.stringify([...config.data.keys()]) : String(config.data ?? '');
      world.sent.push(steady(`${method} ${config.url}${config.params ? ` ${JSON.stringify(config.params)}` : ''} ${body}`));
      return reply(200, own[`${method} ${swapIn(path)}`] ?? { success: true, status: 'applied', id: 'new', change_id: 'ch-1', request_id: 'r', message: 'ok', items: [], results: [] });
    }
    if (path === '/system/settings/adapter-read-only') return reply(200, { read_only: false, source: 'settings', locked: false });
    if (world.change && 'gone' in world.change && path.split('/').includes(world.change.gone)) {
      throw new AxiosError('Not found', 'ERR_BAD_REQUEST', config, null, reply(404, { error: { code: 404, message: 'Not found' } }));
    }
    const asked = JSON.stringify([config.url, config.params ?? null]);
    const twins = [...world.twinned].filter((id) => asked.includes(twinOf(id)));
    const [url, params] = JSON.parse(swapIn(asked)) as [string, unknown];
    const known = own[(url ?? '').split('?')[0]];
    const response = known === undefined ? await demoAxiosAdapter({ ...config, url, params: params ?? undefined }) : reply(200, known);
    let data: unknown = structuredClone(response.data);
    if (twins.length && (isRow(data) || Array.isArray(data))) data = JSON.parse(twins.reduce((s, id) => swap(s, id, twinOf(id)), JSON.stringify(data)));
    if (TWINNED.test(path)) {
      for (const list of lists(data)) {
        const rows = list.filter((x): x is Row & { id: string } => isRow(x) && typeof x.id === 'string');
        for (const row of rows) {
          world.twinned.add(row.id);
          list.push({ ...(JSON.parse(swap(JSON.stringify(row), row.id, twinOf(row.id))) as Row), name: `Twin of ${String(row.name)}` });
        }
      }
    }
    return { ...response, data: changed(data) };
  } finally { world.flying -= 1; }
}

const settle = (min = 20) => act(async () => {
  await pause(min);
  for (let quiet = 0, i = 0; i < 400 && quiet < 3; i += 1) { quiet = world.flying === 0 ? quiet + 1 : 0; await pause(5); }
});

const open = (role: string) => [...document.querySelectorAll(role)].filter((d) => d.getAttribute('data-state') !== 'closed').pop();
const layer = () => open('[role=menu]') ?? open('[role=dialog],[role=alertdialog]') ?? document.body;
const byIds = (ids: string | null) => (ids ?? '').split(/\s+/).filter(Boolean).map((i) => document.getElementById(i)?.textContent ?? '').join(' ');
function nameOf(el: Element): string {
  const label = byIds(el.getAttribute('aria-labelledby')) || el.getAttribute('aria-label')
    || (el.id && document.querySelector(`label[for="${el.id}"]`)?.textContent) || el.closest('label')?.textContent;
  return (label || el.textContent || el.getAttribute('title') || '').replace(/\s+/g, ' ').trim();
}
const usable = (el: Element) => !(el as HTMLButtonElement).disabled && el.getAttribute('aria-disabled') !== 'true' && !el.hasAttribute('data-disabled');

async function hit(el: Element) {
  await act(async () => {
    const how = { view: window, bubbles: true, cancelable: true, button: 0, pointerType: 'mouse', pointerId: 1 };
    fireEvent.pointerDown(el, how); fireEvent.mouseDown(el, how);
    (el as HTMLElement).focus();
    fireEvent.pointerUp(el, how); fireEvent.mouseUp(el, how); fireEvent.click(el, how);
  });
  await settle();
}

const isName = (p: Press): p is Name => typeof p === 'string' || p instanceof RegExp;
const said = (p: Press) => (isName(p) ? String(p) : 'tick' in p ? `tick ${String(p.tick)}` : 'choose' in p ? `choose ${String(p.choose)}` : 'fill the page');
function find(press: Press): Element | undefined {
  if (!isName(press) && 'fill' in press) return document.body;
  const [name, what] = isName(press) ? [press, 'button,[role=button],[role=switch],[role=tab],[role=menuitem],[role=menuitemcheckbox],tr[aria-label],.react-flow__node']
    : 'tick' in press ? [press.tick, '[role=checkbox],input[type=checkbox]'] : [press.of, '[role=combobox]'];
  return [...layer().querySelectorAll(what)].find((el) => usable(el) && (typeof name === 'string' ? nameOf(el) === name : name.test(nameOf(el))));
}

/** What a field that is still empty gets: enough for the window to be sent. */
function guess(el: HTMLInputElement | HTMLTextAreaElement, win: Element): string {
  const asked = /to confirm: ?(\S+)$/.exec(nameOf(el));
  if (asked) return asked[1];
  const typed = /type\s+[“"'‘]?(.+?)[”"'’]?\s+(?:below\s+)?to\s+(?:confirm|continue|enable)/i.exec((win.textContent ?? '').replace(/\s+/g, ' '));
  const label = `${nameOf(el)} ${el.name} ${el.id} ${el.placeholder}`.toLowerCase();
  if (typed && (/type|confirm/.test(label) || win.querySelectorAll('input,textarea').length === 1)) return typed[1];
  const min = el.getAttribute('min');
  if (el.type === 'number') return /vlan/.test(label) ? '77' : /port/.test(label) ? '8443' : min && Number(min) > 5 ? min : '5';
  if (el.type === 'date') return '2027-01-04';
  if (el.type === 'datetime-local') return '2027-01-04T10:00';
  if (el.type === 'time') return '10:00';
  if (/e-?mail/.test(`${el.type} ${label}`)) return 'a@example.com';
  if (el.type === 'password' || /password|secret|token|key/.test(label)) return 'Test-1234-xy-abcdefghijkl';
  if (/\bmac\b/.test(label)) return '02:00:00:00:00:55';
  if (/netmask|subnet mask/.test(label)) return '255.255.255.0';
  if (/range start/.test(label)) return '192.0.2.50';
  if (/range end/.test(label)) return '192.0.2.99';
  if (/cidr|subnet|network address|prefix/.test(label)) return '192.0.2.0/24';
  if (/url|webhook/.test(`${el.type} ${label}`)) return 'https://example.com/x';
  if (/\bip\b|address|host|server|gateway|target|destination|dns/.test(label)) return '192.0.2.55';
  if (/vlan/.test(label)) return '77';
  if (/port\b/.test(label)) return '8443';
  if (/extension|group number/.test(label) || /numeric|tel/.test(el.getAttribute('inputmode') ?? '')) return '5550';
  return 'test55';
}

async function fillEmpty(win: Element) {
  for (const el of [...win.querySelectorAll('[role=combobox][data-placeholder]')].filter(usable)) {
    await hit(el);
    const option = [...document.querySelectorAll<HTMLElement>('[role=option]')].find((o) => usable(o) && !/^(none|all|any)$/i.test(o.textContent ?? ''));
    await act(async () => { option?.focus(); fireEvent.keyDown(option ?? document.activeElement ?? document.body, { key: option ? 'Enter' : 'Escape' }); });
    await settle(5);
  }
  for (const el of win.querySelectorAll('select')) {
    const option = [...el.options].find((o) => o.value && !o.disabled);
    if (!el.value && option && !el.disabled) await act(async () => { fireEvent.change(el, { target: { value: option.value } }); });
  }
  for (const el of win.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('input,textarea')) {
    if (el.value || el.disabled || el.readOnly || ['hidden', 'checkbox', 'radio', 'file', 'range', 'color'].includes(el.type) || el.closest('[aria-hidden=true]')) continue;
    const value = guess(el, win);
    await act(async () => { fireEvent.change(el, { target: { value } }); fireEvent.blur(el); });
  }
}

/** The queries of the app: what was read about another target stays known. */
const client = keepFailedRead(new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: Infinity, staleTime: 300_000 }, mutations: { retry: false } } }));

async function mount({ path, page, route, site }: Page) {
  cleanup();
  // The next page starts from the lists as they are; only what belongs to another target stays known.
  const { change } = world;
  if (change) client.removeQueries({ predicate: (q) => 'order' in change || JSON.stringify(q.queryKey).includes(change.gone) || !JSON.stringify(q.queryKey).includes('feed') });
  document.body.innerHTML = '';
  document.body.removeAttribute('style');
  localStorage.clear(); sessionStorage.clear();
  world.change = null;
  useUIStore.setState({ readOnlyMode: false });
  useAuthStore.setState({ user: { ...demoUser } as never, isAuthenticated: true, _isHydrated: true, _isAuthInitialized: true } as never);
  const sites = (await demoAxiosAdapter({ url: '/sites/', method: 'get', headers: {} } as never)).data as { items?: Site[] } | Site[];
  useSiteStore.getState().setSites((Array.isArray(sites) ? sites : sites.items ?? []));
  useSiteStore.setState({ selectedSiteId: site ?? null });
  renderWithProviders(page, { initialPath: path, routePath: route ?? path.split('?')[0], queryClient: client });
  await settle(40);
}

/** The lists are read again, twice, as every minute in the app. A site that is gone also leaves the header. */
async function comeBack(change: Change) {
  world.change = change;
  for (let i = 0; i < 2; i += 1) {
    if ('gone' in change) {
      const { sites, setSites } = useSiteStore.getState();
      const left = sites.filter((s) => s.id !== change.gone);
      if (i > 0 || left.length < sites.length) act(() => setSites(left.slice(0, 1)));
    }
    // What a form reads once stays as it is.
    await act(async () => { void client.invalidateQueries({ predicate: (q) => q.observers.every((o) => o.options.staleTime !== Infinity) }); });
    await settle(30);
  }
}

const known = new Set<string>();
/** Shows the page once without the target, so that what the other one has is known, as in an app where both were looked at. */
async function lookAtOther(page: Page, gone: string) {
  if (known.has(page.path + gone)) return;
  known.add(page.path + gone);
  await mount(page);
  await comeBack({ gone });
}

/** What is sent by the last of these presses. Nothing, when it is no longer there. */
async function press(page: Page, presses: readonly Press[], change?: Change): Promise<string[]> {
  await mount(page);
  for (const [i, p] of presses.entries()) {
    const look = async () => {
      const win = open('[role=dialog],[role=alertdialog]');
      if (win && !open('[role=menu]')) await fillEmpty(win);
      return find(p);
    };
    let el = await look();
    // A window or a list may still be on its way, for seconds on a busy machine.
    for (const from = Date.now(); !el && Date.now() - from < 15_000;) { await settle(50); el = await look(); }
    if (i === presses.length - 1 && change && el) {
      await comeBack(change);
      el = find(p);
      if (!el) return [];
    }
    world.sent = [];
    if (!el) throw new Error(`No "${said(p)}" among: ${[...layer().querySelectorAll('button,[role=menuitem],[role=switch]')].map((b) => `${nameOf(b)}${usable(b) ? '' : ' (off)'}`).join(' | ').slice(0, 1500)}`);
    if (!isName(p) && 'fill' in p) await fillEmpty(el);
    else await hit(el);
    if (!isName(p) && 'choose' in p) {
      const option = [...document.querySelectorAll<HTMLElement>('[role=option]')].find((o) => (typeof p.choose === 'string' ? nameOf(o) === p.choose : p.choose.test(nameOf(o))));
      if (!option) throw new Error(`No "${String(p.choose)}" among: ${[...document.querySelectorAll('[role=option]')].map(nameOf).join(' | ')}`);
      await act(async () => { option.focus(); fireEvent.keyDown(option, { key: 'Enter' }); });
      await settle();
    }
  }
  await settle(20);
  return world.sent;
}

function startDemoServer(answers: Record<string, unknown> = {}) {
  Object.assign(own, answers);
  const before = api.defaults.adapter;
  api.defaults.adapter = answer;
  const later = globalThis.setTimeout;
  // The demo waits 120 ms before each answer.
  vi.spyOn(globalThis, 'setTimeout').mockImplementation(((f: () => void, ms?: number, ...a: never[]) => later(f, ms === 120 ? 0 : ms, ...a)) as typeof setTimeout);
  return () => { api.defaults.adapter = before; vi.restoreAllMocks(); cleanup(); };
}

/**
 * The last press sends something, and with the lists in another order, or without one of `targets`, it sends the same or
 * nothing. "The same" for a target that is gone is right: the server refuses it.
 */
async function expectSameTarget(page: Page, presses: readonly Press[], targets: string[]) {
  const plain = await press(page, presses);
  expect(plain, 'the last press sends something').not.toHaveLength(0);
  for (const gone of targets) await lookAtOther(page, gone);
  for (const change of [...targets.map((gone) => ({ gone })), { order: true } as const]) {
    const sent = await press(page, presses, change);
    if (sent.length) expect(sent, 'order' in change ? 'the lists came back in another order' : `${change.gone} is gone`).toEqual(plain);
  }
}

/** One test for each window of a page: the presses that open it and send it. */
export function windowsKeepTheirTarget(page: Page, targets: string[], windows: Press[][], answers?: Record<string, unknown>) {
  vi.setConfig({ testTimeout: 120_000 });
  describe(page.path.split('?')[0], () => {
    let stop: () => void;
    beforeEach(() => { stop = startDemoServer(answers); });
    afterEach(() => stop());
    it.each(windows.map((presses) => [presses.map(said).join(' > '), presses] as const))('%s', async (_name, presses) => { await expectSameTarget(page, presses, targets); });
  });
}
