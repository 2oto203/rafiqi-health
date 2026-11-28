/* Rafiqi Health v25 — service worker (rebuilt; original v24 sw.js was not recoverable).
 * Caches only the app shell. Never reads, writes or clears localStorage/IndexedDB,
 * so the encrypted vault is untouched by install, update or cache cleanup. */
const CACHE = 'rafiqi-shell-v25';
const SHELL = [
  './',
  './index.html',
  './emergency.html',
  './js/qr-encoder.js',
  './js/recovery-crypto.js',
  './js/recovery-ui.js',
  './js/vault-passkey.js',
  './manifest.webmanifest',
  './icon.svg',
  './icon-192.png',
  './icon-512.png'
];

self.addEventListener('install', event => {
  event.waitUntil(caches.open(CACHE).then(cache => cache.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(keys.filter(k => k.startsWith('rafiqi-shell-') && k !== CACHE).map(k => caches.delete(k))))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;

  // Pages: network first so updates arrive; cached copy when offline.
  if (req.mode === 'navigate') {
    const page = url.pathname.endsWith('emergency.html') ? './emergency.html' : './index.html';
    event.respondWith(
      fetch(req).then(res => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(page, copy)); }
        return res;
      }).catch(() => caches.match(page, { ignoreSearch: true }))
    );
    return;
  }

  // Static files: cache first, refresh in background.
  event.respondWith(
    caches.match(req, { ignoreSearch: true }).then(cached => {
      const network = fetch(req).then(res => {
        if (res.ok) { const copy = res.clone(); caches.open(CACHE).then(c => c.put(req, copy)); }
        return res;
      }).catch(() => cached);
      return cached || network;
    })
  );
});
