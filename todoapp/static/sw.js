"use strict";

// Offline support is deliberately limited to public static assets and a
// generic offline page. Navigation responses (which can contain authenticated
// todos and CSRF tokens), API responses, and private-vault data are never
// written to Cache Storage.
const CACHE_PREFIX = "todothing-static-";
const CACHE_NAME = `${CACHE_PREFIX}v1`;
const OFFLINE_URL = "/static/offline.html";
const MANIFEST_URL = "/manifest.webmanifest";
const PRECACHE_URLS = Object.freeze([
  MANIFEST_URL,
  "/static/style.css",
  "/static/app.js",
  "/static/notes.js",
  "/static/webauthn.js",
  "/static/pwa.js",
  OFFLINE_URL,
  "/static/icons/icon-192.png",
  "/static/icons/icon-512.png",
  "/static/icons/icon-maskable-512.png",
  "/static/icons/apple-touch-icon.png",
]);

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(CACHE_NAME)
      .then((cache) => cache.addAll(PRECACHE_URLS))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches
      .keys()
      .then((keys) =>
        Promise.all(
          keys
            .filter(
              (key) => key.startsWith(CACHE_PREFIX) && key !== CACHE_NAME,
            )
            .map((key) => caches.delete(key)),
        ),
      )
      .then(() => self.clients.claim()),
  );
});

const CACHEABLE_PATHS = new Set(PRECACHE_URLS);

function isPublicStaticAsset(url) {
  return CACHEABLE_PATHS.has(url.pathname);
}

function storeResponse(request, response) {
  if (!response || !response.ok || response.type !== "basic") {
    return Promise.resolve(response);
  }
  const copy = response.clone();
  return caches
    .open(CACHE_NAME)
    .then((cache) => cache.put(request, copy))
    .then(
      () => response,
      () => response,
    );
}

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") {
    return;
  }

  const url = new URL(request.url);
  if (url.origin !== self.location.origin) {
    return;
  }

  if (request.mode === "navigate") {
    // Always use the network for pages so authenticated HTML, CSRF tokens and
    // todo content are never cached. Offline, show only the generic page.
    event.respondWith(
      fetch(request).catch(async () => {
        const offline = await caches
          .open(CACHE_NAME)
          .then((cache) => cache.match(OFFLINE_URL));
        if (offline) {
          return offline;
        }
        return new Response("You are offline.", {
          status: 503,
          headers: { "Content-Type": "text/plain; charset=utf-8" },
        });
      }),
    );
    return;
  }

  if (!isPublicStaticAsset(url)) {
    // API calls and anything outside the public static allowlist go straight
    // to the network and are not intercepted or cached.
    return;
  }

  // Serve public static assets from cache when available and refresh the
  // entry from the network in the background (stale-while-revalidate).
  const networkPromise = fetch(request)
    .then((response) => storeResponse(request, response))
    .catch(() => null);

  event.waitUntil(networkPromise);
  event.respondWith(
    (async () => {
      const cached = await caches.match(request);
      if (cached) {
        return cached;
      }
      const response = await networkPromise;
      return response || Response.error();
    })(),
  );
});
