/* sw.js — Automovio Inspeção
   Rede primeiro: sempre busca a versão nova e usa o cache só quando estiver
   sem internet. Assim uma alteração publicada no GitHub aparece no próximo abrir. */
const CACHE = "automovio-inspecao-v1";

const ESSENCIAIS = [
  "./inspecao-web.html",
  "./comum.js",
  "./permissoes.js",
  "./login.js",
  "./manifest.json",
  "./icone-inspecao-192.png",
  "./icone-inspecao-512.png"
];

self.addEventListener("install", function(e){
  self.skipWaiting();
  e.waitUntil(
    caches.open(CACHE).then(function(c){
      return c.addAll(ESSENCIAIS).catch(function(){});
    })
  );
});

self.addEventListener("activate", function(e){
  e.waitUntil(
    caches.keys()
      .then(function(chaves){
        return Promise.all(
          chaves.filter(function(k){ return k !== CACHE; })
                .map(function(k){ return caches.delete(k); })
        );
      })
      .then(function(){ return self.clients.claim(); })
  );
});

self.addEventListener("fetch", function(e){
  const req = e.request;
  if(req.method !== "GET") return;

  const url = new URL(req.url);

  /* Firebase, ZXing e qualquer outro domínio vão direto para a rede. */
  if(url.origin !== location.origin) return;

  e.respondWith(
    fetch(req)
      .then(function(res){
        const copia = res.clone();
        caches.open(CACHE)
          .then(function(c){ c.put(req, copia); })
          .catch(function(){});
        return res;
      })
      .catch(function(){
        return caches.match(req).then(function(r){
          if(r) return r;
          if(req.mode === "navigate") return caches.match("./inspecao-web.html");
          return new Response("", { status: 504 });
        });
      })
  );
});