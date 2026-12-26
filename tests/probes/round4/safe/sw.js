self.addEventListener("install", () => self.skipWaiting());
self.addEventListener("fetch", (event) => {
  const req = event.request;
  event.respondWith(caches.match(req).then((hit) => hit || fetch(req)));
});
