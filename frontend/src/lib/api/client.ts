// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * API Client for FreeSDN Backend
 * Core axios setup, interceptors, and utility functions.
 *
 * Authentication uses httpOnly cookies (set by backend on login/refresh).
 * CSRF protection uses double-submit cookie pattern:
 *   - Backend sets `freesdn_csrf` cookie (JS-readable)
 *   - Frontend sends it back as `X-CSRF-Token` header on mutations
 */
import axios, { CanceledError, type AxiosRequestConfig } from 'axios';
import { sessionIsOver, useAuthStore } from '../../stores/authStore';
import { isDemoMode } from '@/demo/mode';
import { leavePage } from '../leavePage';
import { sayOtherPerson } from '../otherPerson';
import { checkServer, serverAnswered } from '../serverReach';
import { editsRefused, editsTaken, forgetEdits } from '../unsavedEdits';
import { API_URL } from './baseUrl';
import { isSessionUnknown, parseApiError, withJsonErrorBody } from './errors';

export { API_URL };

/**
 * Get the WebSocket URL dynamically based on the API configuration.
 * This ensures WebSocket connects to the same backend as the REST API.
 */
export function getWebSocketUrl(): string {
  // First check for explicit WebSocket URL
  const wsUrl = import.meta.env.VITE_WS_URL;
  if (wsUrl) {
    return wsUrl;
  }

  // If API_URL is explicitly set, derive WebSocket URL from it
  const apiUrl = import.meta.env.VITE_API_URL;
  if (apiUrl) {
    // Normalize - strip any existing /api/v1 suffix
    const baseUrl = apiUrl.replace(/\/api\/v1\/?$/, '');
    return baseUrl.replace(/^http/, 'ws') + '/api/v1/ws';
  }

  const protocol = window.location.protocol === 'https:' ? 'wss:' : 'ws:';

  // Production: same-origin, nginx proxies /api/v1/ws to the backend.
  if (import.meta.env.PROD) {
    return `${protocol}//${window.location.host}/api/v1/ws`;
  }

  // Dev fallback: the backend listens on :8000, separate from Vite's :5173,
  // and Vite's ws-proxy does not reliably forward the upgrade, so we connect
  // to the backend directly. Reuse the PAGE's hostname (not a hardcoded
  // "localhost") so the WS host matches the host the auth cookie was scoped
  // to. Hardcoding "localhost" silently broke realtime whenever the SPA was
  // opened via 127.0.0.1 / a LAN IP / a hostname: the auth cookie (set on
  // that host) was never sent to "localhost", the handshake dropped right
  // after the upgrade, and the UI sat on a permanent "Disconnected" badge.
  return `${protocol}//${window.location.hostname}:8000/api/v1/ws`;
}

/**
 * Read a cookie value by name. Used to read the CSRF token cookie.
 */
export function getCookie(name: string): string | null {
  const match = document.cookie.match(new RegExp(`(?:^|; )${name}=([^;]*)`));
  return match ? decodeURIComponent(match[1]) : null;
}

export const api = axios.create({
  baseURL: `${API_URL}/api/v1`,
  headers: {
    'Content-Type': 'application/json',
  },
  // SECURITY: send httpOnly cookies on every request
  withCredentials: true,
});

// Alias for backwards compatibility
export const apiClient = api;

/**
 * For a request that has to arrive although its page is being closed: a browser drops an ordinary one that is still
 * open then. Not for a demo or a test, whose own adapter answers in the page.
 */
export const outlivesPage = (): AxiosRequestConfig =>
  Array.isArray(api.defaults.adapter) ? { adapter: 'fetch', fetchOptions: { keepalive: true } } : {};

if (isDemoMode) {
  // Install the isolated adapter synchronously. Loading its fixture data can
  // wait until the first request; an import failure must never fall back to HTTP.
  let demoApi: Promise<typeof import('@/demo/mockApi')> | undefined;
  api.defaults.adapter = async (config) => {
    const { demoAxiosAdapter } = await (demoApi ??= import('@/demo/mockApi'));
    return demoAxiosAdapter(config);
  };
}

const isWrite = (config?: { method?: string }) => ['POST', 'PUT', 'PATCH', 'DELETE'].includes((config?.method ?? 'get').toUpperCase());

/**
 * Release, vault and storage-probe actions: nothing here renews, queues or sends them again. They name their person to
 * the server in headers of their own, and it refuses them in another name.
 */
const actsOnItsOwn = (config?: object) =>
  ['_freesdnReleaseNoReplay', '_freesdnVaultNoReplay', '_freesdnStorageProbeNoReplay'].some((flag) => (config as Record<string, unknown> | undefined)?.[flag] === true);

/** The same way to the server as `api`, the demo's own included, without what it does on every answer. */
const pastInterceptors = (): AxiosRequestConfig => ({ baseURL: api.defaults.baseURL, adapter: api.defaults.adapter, withCredentials: true });

/**
 * All tabs of a browser have the same cookies. When somebody else signed in in another tab, this page still showed the
 * person before, and what was typed here was saved in the new name.
 *
 * `freesdn_csrf` gets a new value with every sign-in and every renewal. A page that sees one asks the server whose it
 * is, before its next request leaves. A write carries the value that was asked about: should the cookies change once
 * more on the way, the server sees two values that differ and refuses the write.
 */
let known: { cookie: string; id?: string } | null = null;
let asking: Promise<void> | null = null;
/** The page is being loaded again because of these cookies. */
let leftFor: string | null = null;
/** A question about the account, by its request: the cookie it was sent with. */
const askedWith = new WeakMap<object, string | null>();
/** Errors of requests that never left this page. */
const neverSent = new WeakSet<object>();

/** Ends what is still open about a sign-in. */
let left = new AbortController();

/**
 * For a sign-out that the server did not answer. The answer to a renewal would bring the cookies of the person who left
 * back, and every request of the next one would wait for a question that hangs.
 */
export function dropOpenRenewal(): void {
  left.abort();
  left = new AbortController();
}

function askWhoseCookies(): Promise<void> {
  asking ??= (async () => {
    let cookie: string | null;
    let id: string | undefined;
    do {
      cookie = getCookie('freesdn_csrf');
      try {
        id = (await axios.get<{ id?: string }>('/auth/me', { ...pastInterceptors(), signal: left.signal })).data.id;
      } catch (error) {
        // An answer to the cookies from before. A question asked just before a renewal signed the person out after it.
        if (axios.isCancel(error) || getCookie('freesdn_csrf') === cookie) throw error;
      }
    } while (getCookie('freesdn_csrf') !== cookie);
    known = cookie ? { cookie, id } : null;
  })().finally(() => { asking = null; });
  return asking;
}

/** Nothing of this page is sent in the name of somebody else. It is loaded again, for the person who is signed in now. */
function stopForOtherPerson(): void {
  const { user } = useAuthStore.getState();
  if (!user || !known || known.id === user.id) return;
  if (leftFor !== known.cookie) {
    leftFor = known.cookie;
    forgetEdits();
    sayOtherPerson();
    leavePage.reload();
  }
  throw new CanceledError('Another person has signed in to this browser');
}

/** Resolves with the `freesdn_csrf` that a request of this page may go out with. */
async function cookieOfThisPerson(): Promise<string | null> {
  const cookie = getCookie('freesdn_csrf');
  if (isDemoMode || !cookie || !useAuthStore.getState().user) return cookie;
  if (known?.cookie !== cookie) {
    try {
      await askWhoseCookies();
    } catch (error) {
      if (parseApiError(error).status !== 401) throw error;
      await renewOrEnd();
    }
  }
  stopForOtherPerson();
  return known?.cookie ?? null;
}

/** Does not wait for the next request: another tab signed in or out, or this one comes to the front. */
export function watchOtherTabs(): () => void {
  const look = () => {
    if (isDemoMode || !useAuthStore.getState().user) return;
    if (!getCookie('freesdn_csrf')) void sessionIsOver();
    // Without an answer the next request asks again.
    else cookieOfThisPerson().catch(() => {});
  };
  // Only a sign that something happened. What it says is not used.
  const onStorage = (event: StorageEvent) => { if (event.key === 'auth-store' || event.key === null) look(); };
  const onFront = () => { if (!document.hidden) look(); };
  window.addEventListener('storage', onStorage);
  document.addEventListener('visibilitychange', onFront);
  return () => {
    window.removeEventListener('storage', onStorage);
    document.removeEventListener('visibilitychange', onFront);
  };
}

// Request interceptor: attach CSRF token on state-changing requests
api.interceptors.request.use(async (config) => {
  // The browser writes this header for a file, with the mark that parts it. With the "application/json" above, axios
  // turned the form into JSON and the file into {}: a plugin's ZIP never arrived.
  if (typeof FormData !== 'undefined' && config.data instanceof FormData) config.headers.set('Content-Type', false);
  try {
    const csrfToken = actsOnItsOwn(config) ? getCookie('freesdn_csrf') : await cookieOfThisPerson();
    if (isWrite(config) && csrfToken) config.headers['X-CSRF-Token'] = csrfToken;
    if (config.url === '/auth/me') askedWith.set(config, csrfToken);
    return config;
  } catch (error) {
    if (typeof error === 'object' && error) neverSent.add(error);
    return failed(error, config);
  }
});

/** How long a tab waits for the new cookies of another one, and how often it looks. */
const OTHER_TAB_MS = 10_000;
const PERHAPS_OTHER_TAB_MS = 3_000;
const LOOK_MS = 250;

/**
 * The server takes each renewal token once. All tabs of a browser hold the same one, and when two renew at the same
 * time, after a night for example, the second is refused although the session is good: it was signed out. The new
 * cookies come with the answer to the first, and `freesdn_csrf` has a new value then.
 *
 * The server says "already been used" only while the first renewal is under way, and "Invalid refresh token" after it.
 * That can still be before the new cookies are here, but it is also what it says about a sign-in that has run out.
 */
async function renewedByOtherTab(refused: unknown, before: string | null): Promise<boolean> {
  const { status, message } = parseApiError(refused);
  if (status !== 401) return false;
  const until = Date.now() + (/already been used/i.test(message) ? OTHER_TAB_MS : /invalid refresh token/i.test(message) ? PERHAPS_OTHER_TAB_MS : 0);
  while (getCookie('freesdn_csrf') === before) {
    if (Date.now() >= until) return false;
    await new Promise((resolve) => setTimeout(resolve, LOOK_MS));
  }
  return !!getCookie('freesdn_csrf');
}

let renewal: Promise<void> | null = null;

/** New cookies for the session. One at a time in this tab: requests and the event connection share it. */
export function renewSession(): Promise<void> {
  renewal ??= (async () => {
    const before = getCookie('freesdn_csrf');
    try {
      // The httpOnly refresh cookie is sent automatically.
      await axios.post('/auth/refresh', {}, { ...pastInterceptors(), signal: left.signal, headers: before ? { 'X-CSRF-Token': before } : undefined });
    } catch (error) {
      if (!(await renewedByOtherTab(error, before))) throw error;
    }
    if (!useAuthStore.getState().user) return;
    // The cookies that were renewed can be those of another person already.
    await askWhoseCookies();
    stopForOtherPerson();
  })().finally(() => { renewal = null; });
  return renewal;
}

/** Renews. When the server says no, the sign-in is over; when it is busy or restarting, the session may still be good. */
async function renewOrEnd(): Promise<void> {
  try {
    await renewSession();
  } catch (error) {
    if (!isSessionUnknown(error)) await sessionIsOver();
    throw error;
  }
}

/** The end of a request that failed. What a form sent with it is unsaved again. */
function failed(error: unknown, config?: { method?: string }): Promise<never> {
  if (isWrite(config)) editsRefused();
  return Promise.reject(error);
}

api.interceptors.response.use(
  (response) => {
    serverAnswered();
    if (isWrite(response.config)) editsTaken();
    // The answer the page starts with says it too: no second question right after it.
    const cookie = askedWith.get(response.config);
    if (cookie && cookie === getCookie('freesdn_csrf')) known = { cookie, id: response.data?.id };
    return response;
  },
  async (error) => {
    const originalRequest = error.config;
    // No answer at all: is it this request, or is the whole server away?
    if (originalRequest && !error.response && !axios.isCancel(error)) void checkServer();

    // Its `config` is that of the question whose cookies these are. Sent again, the answer to that would be taken for
    // the answer to the request.
    if (neverSent.has(error)) return Promise.reject(error);

    // Explicit release, vault and storage-probe actions must never refresh,
    // queue or replay here. Their workflows own confirmation and recovery.
    if (actsOnItsOwn(originalRequest)) return failed(error, originalRequest);

    // Only attempt refresh on 401 and not already retried
    if (error.response?.status !== 401 || originalRequest._retry) {
      // A refused download carries the server's reason as a file. Every page showed its own general text in its place.
      return failed(await withJsonErrorBody(error), originalRequest);
    }

    // Don't try to refresh auth endpoints themselves (infinite loop)
    const url = originalRequest.url || '';
    if (url.includes('/auth/login') || url.includes('/auth/refresh') || url.includes('/auth/register') || url.includes('/auth/password/reset')) {
      return Promise.reject(error);
    }
    // The last step of a single sign-on: there is no session yet to refresh, and the server's 401 says why it refused
    // the person. A failed refresh would put its own words in place of that.
    if (/\/auth\/sso\/(?:oidc\/callback|saml\/callback|ldap\/authenticate)/.test(url)) {
      return Promise.reject(error);
    }

    // The person has signed out. When the server could not be told, a renewal for what was still open signed them in
    // again, for whoever loaded the page next.
    if (!useAuthStore.getState().user && !getCookie('freesdn_csrf')) return failed(error, originalRequest);

    // Marked before the renewal: a second 401 on the repeated request ends at the top of this function, and does not
    // renew again and again.
    originalRequest._retry = true;
    try {
      await renewOrEnd();
    } catch (refreshError) {
      return failed(refreshError, originalRequest);
    }
    // The new cookies are set.
    return api(originalRequest);
  }
);

/**
 * Error reading lives in ./errors so every shape the backend sends (the
 * { error: { message } } envelope, 422 field lists, bare { detail }, network
 * failures) is handled in one place. Re-exported here because ~40 modules
 * import it from this path.
 */
export { getApiErrorMessage, parseApiError, getApiFieldErrors, isReadOnlyRefusal } from './errors';
export type { ApiErrorInfo, ApiErrorKind, ApiFieldError } from './errors';

/**
 * True when an API error means the upstream controller / device could not be
 * reached, as opposed to a FreeSDN-side fault. The backend's central adapter
 * handlers map an unreachable / auth-rejected controller to 502 Bad Gateway and
 * a controller timeout to 504 Gateway Timeout (see
 * app/core/middleware.setup_exception_handlers). Live-read screens (the gateway
 * config pages) use this to show actionable "controller unreachable" guidance
 * instead of a generic "could not load" error.
 */
export function isControllerUnreachable(error: unknown): boolean {
  const status = (error as { response?: { status?: number } } | null)?.response
    ?.status;
  return status === 502 || status === 504;
}
