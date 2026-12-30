/*
 * FreeSDN service worker, framework-free (no Workbox).
 *
 * Responsibilities:
 *   1. Make the SPA installable + usable offline: precache the app shell and
 *      serve the cached start page for navigations when the network is down.
 *   2. Runtime-cache the hashed build assets (/assets/*, in the public demo
 *      /demo-files/*) cache-first, they are content-hashed so they never go stale
 *      within a build.
 *   3. WebPush: render `push` notifications and route `notificationclick` to the
 *      right in-app URL (focusing an existing tab when possible).
 *
 * Deliberately NEVER touches /api/* (auth + live data must always hit network)
 * or cross-origin requests.
 *
 * Bump CACHE_VERSION to invalidate old caches on the next activate.
 */
const CACHE_VERSION = 'freesdn-v1';
const SHELL_CACHE = `${CACHE_VERSION}-shell`;
const ASSET_CACHE = `${CACHE_VERSION}-assets`;
const ASSET_FOLDERS = ['/assets/', '/demo-files/'];
const SHELL_URLS = ['/', '/index.html', '/favicon.svg', '/manifest.webmanifest'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches
      .open(SHELL_CACHE)
      .then((cache) => cache.addAll(SHELL_URLS))
      .catch(() => {/* a missing shell URL must not block install */})
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter((k) => k !== SHELL_CACHE && k !== ASSET_CACHE)
            .map((k) => caches.delete(k)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

// Allow the page to tell a waiting SW to take over immediately (update flow).
self.addEventListener('message', (event) => {
  if (event.data === 'SKIP_WAITING') self.skipWaiting();
});

function isAsset(url) {
  return (
    url.origin === self.location.origin &&
    ASSET_FOLDERS.some((folder) => url.pathname.startsWith(folder))
  );
}

// What the app reads before it shows anything, under names that stay the same from build to build. Without the texts
// a page that opens from the cache stays blank.
function isStartFile(url) {
  return url.pathname.startsWith('/locales/') || url.pathname === '/theme-init.js' || url.pathname === '/favicon.svg';
}

// A server that answers the start page for a missing file says 200. Kept here, that page
// would stand in for the script on every later visit.
function isBuildFile(resp) {
  return resp.ok && !(resp.headers.get('content-type') || '').includes('text/html');
}

self.addEventListener('fetch', (event) => {
  const { request } = event;
  if (request.method !== 'GET') return;

  const url = new URL(request.url);
  // Never intercept API / websocket / cross-origin traffic.
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith('/api/')) return;
  // Identity confirmation is never an offline SPA navigation.
  // On network failure, do not boot a cached application with callback codes.
  if (url.pathname === '/vault-export-callback.html' || url.pathname === '/vault-export-callback.js') return;

  // SPA navigations: network-first, fall back to the cached shell when offline
  // (so a hard refresh / cold open still renders the app, which then hydrates
  // from cache or shows its own offline states).
  if (request.mode === 'navigate') {
    event.respondWith(
      fetch(request).catch(() =>
        // "/" first: Cloudflare Pages, which serves the public demo, sends /index.html on to "/", and a browser
        // refuses such a redirected answer for a page.
        caches.match('/').then((cached) => cached || caches.match('/index.html')),
      ),
    );
    return;
  }

  // Network-first, so that a new build's texts show at once; the last copy only stands in without a network.
  if (isStartFile(url)) {
    event.respondWith(
      fetch(request)
        .then((resp) => {
          if (isBuildFile(resp)) {
            const copy = resp.clone();
            caches.open(SHELL_CACHE).then((cache) => cache.put(request, copy)).catch(() => {/* no room: only shown online */});
          }
          return resp;
        })
        .catch(() => caches.match(request)),
    );
    return;
  }

  // Hashed build assets: cache-first (immutable within a build), revalidate in
  // the background so a new deploy's assets get cached on next visit.
  if (isAsset(url)) {
    event.respondWith(
      caches.open(ASSET_CACHE).then(async (cache) => {
        const cached = await cache.match(request);
        const network = fetch(request)
          .then((resp) => {
            if (isBuildFile(resp)) cache.put(request, resp.clone());
            return resp;
          })
          .catch(() => cached);
        return cached || network;
      }),
    );
  }
});

// ── WebPush ────────────────────────────────────────────────────────────────
self.addEventListener('push', (event) => {
  let payload = {};
  try {
    payload = event.data ? event.data.json() : {};
  } catch {
    payload = { title: 'FreeSDN', body: event.data ? event.data.text() : '' };
  }
  const title = payload.title || 'FreeSDN alert';
  const options = {
    body: payload.body || '',
    icon: payload.icon || '/icon.svg',
    badge: '/favicon.svg',
    tag: payload.tag || undefined,
    timestamp: payload.timestamp || undefined,
    renotify: Boolean(payload.tag),
    data: { url: payload.url || '/cameras/events' },
  };
  event.waitUntil(self.registration.showNotification(title, options));
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  const target = (event.notification.data && event.notification.data.url) || '/cameras/events';
  event.waitUntil(
    self.clients.matchAll({ type: 'window', includeUncontrolled: true }).then((clients) => {
      // Focus an existing tab on the same origin (and navigate it) if present.
      for (const client of clients) {
        if (new URL(client.url).origin === self.location.origin && 'focus' in client) {
          client.navigate(target).catch(() => {});
          return client.focus();
        }
      }
      return self.clients.openWindow(target);
    }),
  );
});
