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
import axios from 'axios';
import { useAuthStore } from '../../stores/authStore';
import { isDemoMode } from '@/demo/mode';
import { isSessionUnknown } from './errors';

// Default to the current origin so the SPA uses the same-origin /api
// proxy (Vite's dev proxy in dev, nginx in prod). The previous dev
// fallback ('http://localhost:8000') forced cross-origin requests
// which broke CSRF, the freesdn_csrf cookie is set on :8000 but the
// SPA runs on :5173, so document.cookie couldn't see it and every
// mutation returned 403.
const rawApiUrl = import.meta.env.VITE_API_URL
  || (typeof window !== 'undefined' ? window.location.origin : '');
export const API_URL = rawApiUrl.replace(/\/api\/v1\/?$/, '');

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

if (isDemoMode) {
  // Install the isolated adapter synchronously. Loading its fixture data can
  // wait until the first request; an import failure must never fall back to HTTP.
  let demoApi: Promise<typeof import('@/demo/mockApi')> | undefined;
  api.defaults.adapter = async (config) => {
    const { demoAxiosAdapter } = await (demoApi ??= import('@/demo/mockApi'));
    return demoAxiosAdapter(config);
  };
}

// Request interceptor: attach CSRF token on state-changing requests
api.interceptors.request.use(
  (config) => {
    const method = (config.method || 'get').toUpperCase();
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(method)) {
      const csrfToken = getCookie('freesdn_csrf');
      if (csrfToken) {
        config.headers['X-CSRF-Token'] = csrfToken;
      }
    }
    return config;
  },
  (error) => Promise.reject(error)
);

// Response interceptor: auto-refresh token on 401
let isRefreshing = false;
let failedQueue: Array<{ resolve: (value?: unknown) => void; reject: (err: unknown) => void }> = [];

const processQueue = (error: unknown, success = false) => {
  failedQueue.forEach((prom) => {
    if (success) prom.resolve();
    else prom.reject(error);
  });
  failedQueue = [];
};

api.interceptors.response.use(
  (response) => response,
  async (error) => {
    const originalRequest = error.config;

    // Explicit release, vault and storage-probe actions must never refresh,
    // queue or replay here. Their workflows own confirmation and recovery.
    if (originalRequest?._freesdnReleaseNoReplay === true || originalRequest?._freesdnVaultNoReplay === true || originalRequest?._freesdnStorageProbeNoReplay === true) {
      return Promise.reject(error);
    }

    // Only attempt refresh on 401 and not already retried
    if (error.response?.status !== 401 || originalRequest._retry) {
      return Promise.reject(error);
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

    // If already refreshing, queue this request.
    // NOTE: mark this request as already-retried
    // BEFORE we enqueue it. Otherwise a second 401 on the same retried
    // request would re-enter this interceptor with _retry still falsy,
    // trigger another refresh, and potentially loop. With _retry=true
    // set up front, the second 401 short-circuits to Promise.reject at
    // the top of the interceptor (which logs the user out cleanly).
    if (isRefreshing) {
      originalRequest._retry = true;
      return new Promise((resolve, reject) => {
        failedQueue.push({
          resolve: () => resolve(api(originalRequest)),
          reject,
        });
      });
    }

    originalRequest._retry = true;
    isRefreshing = true;

    try {
      const csrfToken = getCookie('freesdn_csrf');
      // Call refresh · the httpOnly refresh cookie is sent automatically
      await axios.post(`${API_URL}/api/v1/auth/refresh`, {}, {
        withCredentials: true,
        headers: csrfToken ? { 'X-CSRF-Token': csrfToken } : undefined,
      });

      processQueue(null, true);

      // Retry original request (new cookies are already set by refresh response)
      return api(originalRequest);
    } catch (refreshError) {
      processQueue(refreshError, false);

      // The server is busy or restarting and did not say no: the session may be good, so nobody is signed out.
      if (isSessionUnknown(refreshError)) return Promise.reject(refreshError);

      // Refresh failed · clear auth state and redirect to login
      useAuthStore.setState({
        user: null,
        isAuthenticated: false,
      });

      // Drop ALL cached query data, exactly as the explicit logout path does
      // (authStore.logout). Query keys are not principal-scoped, so leaving the
      // cache behind means the next user on a shared browser is served the
      // previous user's device lists / connections / run payloads until each
      // query refetches. Session expiry ends a session just as much as pressing
      // Log out does, and this path was the only one that skipped the clear.
      // Lazy import avoids a circular dependency at module load.
      try {
        const { queryClient } = await import('@/lib/queryClient');
        queryClient.clear();
      } catch {
        // Ignore - cache clear is best-effort
      }

      return Promise.reject(refreshError);
    } finally {
      isRefreshing = false;
    }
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
