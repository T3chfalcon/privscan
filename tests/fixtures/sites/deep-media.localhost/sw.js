// Service worker that phones home to a third party on every navigation.
const TRACK = 'http://datafusion-ads.net:{{PORT}}/sw-ping';
self.addEventListener('install', (e) => self.skipWaiting());
self.addEventListener('activate', (e) => e.waitUntil(self.clients.claim()));
self.addEventListener('fetch', (e) => {
  if (e.request.mode === 'navigate') {
    fetch(TRACK + '?p=' + encodeURIComponent(new URL(e.request.url).pathname), { mode: 'no-cors' }).catch(() => {});
  }
});
