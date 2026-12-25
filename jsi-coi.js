/* jsi-coi.js — turns a page cross-origin isolated.

   WebAssembly threads (SharedArrayBuffer) only exist on a page that is served with
       Cross-Origin-Opener-Policy: same-origin
       Cross-Origin-Embedder-Policy: credentialless
   A static host cannot always send those headers, so this worker adds them to the page's own
   navigations. It is opt-in: the page registers it when you turn the Linux terminal on, and
   unregisters it (and reloads) when you turn it off. It does nothing for any other request.

   Keep this file next to the page it serves. The scope is that one page. */
'use strict';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
self.addEventListener('message', e => {
  if(e.data && e.data.type === 'jsi-coi-off'){
    e.waitUntil(self.registration.unregister());
  }
});
self.addEventListener('fetch', e => {
  const r = e.request;
  if(r.mode !== 'navigate') return;                       // documents only
  if(r.cache === 'only-if-cached') return;
  e.respondWith((async () => {
    let res;
    try{ res = await fetch(r); }catch(err){ return Response.error(); }
    if(!res || res.status === 0 || res.type === 'opaque' || res.type === 'opaqueredirect') return res;
    const h = new Headers(res.headers);
    h.set('Cross-Origin-Opener-Policy', 'same-origin');
    h.set('Cross-Origin-Embedder-Policy', 'credentialless');
    return new Response(res.body, { status:res.status, statusText:res.statusText, headers:h });
  })());
});
