/// <reference types="node" />
// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * Global Vitest setup file.
 *
 * Runs once per test file (Vitest re-runs setup per worker, not per test).
 * Responsibilities:
 *   - Register jest-dom custom matchers (`toBeInTheDocument`, etc.).
 *   - Auto-cleanup the DOM between tests so a stray component from the
 *     previous test can't bleed into the next.
 *   - Polyfill browser APIs that happy-dom doesn't ship (matchMedia,
 *     ResizeObserver, IntersectionObserver, Element.scrollIntoView).
 */
import '@testing-library/jest-dom/vitest';
import { afterEach, vi } from 'vitest';
import { cleanup, configure } from '@testing-library/react';
import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import { countFormatter } from '@/lib/i18nCountFormatter';
import { readFileSync, readdirSync } from 'node:fs';
import { resolve } from 'node:path';
import axios, { AxiosError } from 'axios';

// findBy and waitFor give up after 1 second by default. The first render of a page takes longer than that on a busy
// machine, which failed tests of pages that were fine.
configure({ asyncUtilTimeout: 4000 });

// No test talks to a real server. An axios request that nothing mocks fails at
// once and names its URL, instead of opening a socket to happy-dom's page
// origin (localhost:3000): the gateway page's pending-changes badge alone
// logged thousands of ECONNREFUSED errors per run. Every `axios.create`
// instance (the app's `api` client included) inherits this adapter; a test
// that passes its own adapter or mocks the module is unaffected.
axios.defaults.adapter = async (config) => {
  const url = `${config.baseURL ?? ''}${config.url ?? ''}`;
  throw new AxiosError(
    `unmocked request in a test: ${(config.method ?? 'get').toUpperCase()} ${url}`,
    AxiosError.ERR_NETWORK,
    config,
  );
};

// The same for fetch(): a request to a server that no test stubbed fails at once and names its URL. Recorded
// camera playback polled its playlist this way and reached localhost:3000. data: and blob: URLs stay local and
// still work; a test that stubs fetch (vi.stubGlobal, vi.spyOn) replaces this guard as before.
{
  const realFetch = globalThis.fetch;
  if (typeof realFetch === 'function') {
    globalThis.fetch = ((input: RequestInfo | URL, init?: RequestInit) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      if (/^(data|blob):/i.test(url)) return realFetch(input, init);
      return Promise.reject(new TypeError(`unmocked fetch in a test: ${init?.method ?? 'GET'} ${url}`));
    }) as typeof fetch;
  }
}

// Initialize the GLOBAL i18n instance with the real English bundles so that
// components using useTranslation() rendered via a bare @testing-library
// `render()` (no I18nextProvider) still resolve real English copy. This
// mirrors production, where src/lib/i18n.ts initializes i18n globally on
// import. Tests using renderWithProviders get their own instance; both
// carry the same en data. Without this, t() returns raw keys and every
// text/aria assertion on a now-localized component fails.
if (!i18n.isInitialized) {
  const enResources: Record<string, Record<string, unknown>> = {};
  try {
    const dir = resolve(process.cwd(), 'public/locales/en');
    for (const file of readdirSync(dir)) {
      if (file.endsWith('.json')) {
        enResources[file.replace(/\.json$/, '')] = JSON.parse(
          readFileSync(resolve(dir, file), 'utf8'),
        );
      }
    }
  } catch {
    /* leave empty, components fall back to keys */
  }
  void i18n.use(initReactI18next).use(countFormatter).init({
    lng: 'en',
    fallbackLng: 'en',
    defaultNS: 'common',
    ns: Object.keys(enResources),
    resources: { en: enResources },
    interpolation: { escapeValue: false, alwaysFormat: true },
    react: { useSuspense: false },
  });
}

// happy-dom's new partial Web Animations implementation eagerly creates a
// rejecting `finished` promise on cancellation, even when Motion never reads it.
// Component tests do not assert compositor animation timing: use Motion's JS
// fallback here. Do not swallow unhandled rejections or change production code.
// Real browser/visual tests remain responsible for the native animation path.
Object.defineProperty(Element.prototype, 'animate', {
  configurable: true,
  writable: true,
  value: undefined,
});

afterEach(() => {
  cleanup();
  // Remembered search text (useRememberedSearch) is per history entry, and a test has only one: do not let one
  // test's search fill the next test's box.
  try {
    for (let i = sessionStorage.length - 1; i >= 0; i--) {
      const k = sessionStorage.key(i);
      if (k?.startsWith('freesdn:search:')) sessionStorage.removeItem(k);
    }
  } catch {
    // No storage in this environment.
  }
});

// ---------------------------------------------------------------------------
// Web Storage.
//
// Node 26 ships its own EXPERIMENTAL `localStorage` / `sessionStorage` globals,
// and they are `undefined` unless the process was started with
// `--localstorage-file`. Node 24 had no such globals at all, so a bare
// `localStorage` reference resolved to happy-dom's. On Node 26 it resolves to
// Node's own undefined global instead, which shadows happy-dom entirely for
// any code that does not go through `window`.
//
// Zustand's `persist` middleware does exactly that -- its default
// `createJSONStorage` returns bare `localStorage` -- so every store using
// persist() threw
//
//     TypeError: Cannot read properties of undefined (reading 'setItem')
//
// and 66 tests across 9 files failed on Node 26 while passing on Node 24. The
// production image builds on node:26.7.0, so CI was green on a runtime the
// shipped image does not use.
//
// Bind the globals to a working implementation: happy-dom's if it exists,
// otherwise an in-memory one. No-op on Node 24, where the globals already
// resolve correctly.
// ---------------------------------------------------------------------------
function createMemoryStorage(): Storage {
  let store = new Map<string, string>();
  return {
    get length() {
      return store.size;
    },
    key: (index: number) => Array.from(store.keys())[index] ?? null,
    getItem: (key: string) => (store.has(key) ? (store.get(key) as string) : null),
    setItem: (key: string, value: string) => {
      store.set(key, String(value));
    },
    removeItem: (key: string) => {
      store.delete(key);
    },
    clear: () => {
      store = new Map<string, string>();
    },
  } as Storage;
}

for (const name of ['localStorage', 'sessionStorage'] as const) {
  const current = (globalThis as Record<string, unknown>)[name] as Storage | undefined;
  if (current && typeof current.setItem === 'function') continue;

  const fromWindow =
    typeof window !== 'undefined'
      ? ((window as unknown as Record<string, unknown>)[name] as Storage | undefined)
      : undefined;

  Object.defineProperty(globalThis, name, {
    value: fromWindow && typeof fromWindow.setItem === 'function' ? fromWindow : createMemoryStorage(),
    configurable: true,
    writable: true,
  });
}

if (typeof window !== 'undefined') {
  if (!window.matchMedia) {
    window.matchMedia = (query: string) =>
      ({
        matches: false,
        media: query,
        onchange: null,
        addListener: () => {},
        removeListener: () => {},
        addEventListener: () => {},
        removeEventListener: () => {},
        dispatchEvent: () => false,
      }) as unknown as MediaQueryList;
  }

  if (!window.ResizeObserver) {
    window.ResizeObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
    } as unknown as typeof ResizeObserver;
  }

  if (!window.IntersectionObserver) {
    window.IntersectionObserver = class {
      observe() {}
      unobserve() {}
      disconnect() {}
      takeRecords() {
        return [];
      }
      readonly root = null;
      readonly rootMargin = '';
      readonly thresholds = [];
    } as unknown as typeof IntersectionObserver;
  }

  if (!Element.prototype.scrollIntoView) {
    Element.prototype.scrollIntoView = vi.fn();
  }
}
