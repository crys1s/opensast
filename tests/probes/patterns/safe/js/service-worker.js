self.addEventListener("install", () => self.skipWaiting());
addEventListener("message", (event) => { event.ports[0].postMessage("ok"); });
