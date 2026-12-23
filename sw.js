'use strict';
// Only explicitly public, anonymous practice assets are cached.
// Never cache the main site, API responses, student records, payment or login routes.
const CACHE='apranntech-public-v3';
const PUBLIC_ASSETS=[
  '/activities','/activities.js','/mobile-app.js','/mobile-app.css','/manifest.webmanifest',
  '/icons/aprann-192.png','/icons/aprann-512.png','/icons/aprann-maskable-512.png',
  '/icons/aprann-180.png','/offline'
];
const assetSet=new Set(PUBLIC_ASSETS);
const homePaths=new Set(['/','/index.html','/index']);
function expected(path,response){
  if(!response||!response.ok||response.type==='opaque')return false;
  let landed;
  try{landed=new URL(response.url);}catch{return false;}
  if(landed.origin!==self.location.origin)return false;
  const ct=(response.headers.get('content-type')||'').toLowerCase();
  if(path==='/activities'||path==='/offline')return ct.includes('text/html')&&landed.pathname===path;
  if(landed.pathname!==path)return false;
  if(path.endsWith('.js'))return /javascript|ecmascript/.test(ct);
  if(path.endsWith('.css'))return ct.includes('text/css');
  if(path.endsWith('.png'))return ct.includes('image/png');
  if(path.endsWith('.webmanifest'))return /json|manifest/.test(ct);
  return false;
}
function anonymous(path){return fetch(new Request(new URL(path,self.location.origin),{credentials:'omit',cache:'no-store',redirect:'follow'}));}
self.addEventListener('install',event=>{
  event.waitUntil((async()=>{
    const cache=await caches.open(CACHE);
    await Promise.all(PUBLIC_ASSETS.map(async path=>{
      const response=await anonymous(path);
      if(!expected(path,response))throw Error('Public asset unavailable: '+path);
      await cache.put(path,response);
    }));
    await self.skipWaiting();
  })());
});
self.addEventListener('activate',event=>{
  event.waitUntil((async()=>{
    const names=await caches.keys();
    await Promise.all(names.filter(name=>name.startsWith('apranntech-public-v')&&name!==CACHE).map(name=>caches.delete(name)));
    await self.clients.claim();
  })());
});
async function publicNetworkFirst(path){
  // Anonymous requests cannot include student sessions or personalized information.
  let cache;
  try{cache=await caches.open(CACHE);}catch{}
  try{
    const response=await anonymous(path);
    if(expected(path,response)){
      if(cache)try{await cache.put(path,response.clone());}catch{}
      return response;
    }
    // Do not mask an HTTP error with a stale page.
    return response;
  }catch{
    if(cache){const saved=await cache.match(path);if(saved)return saved;}
    return Response.error();
  }
}
self.addEventListener('fetch',event=>{
  const request=event.request;
  if(request.method!=='GET')return;
  const u=new URL(request.url);
  if(u.origin!==self.location.origin||u.search)return;
  const p=u.pathname;
  if(request.mode==='navigate'&&homePaths.has(p)){
    // The main site must be loaded fresh; an offline fallback contains no account data.
    event.respondWith(fetch(request).catch(async()=>{try{return (await (await caches.open(CACHE)).match('/offline'))||Response.error();}catch{return Response.error();}}));
    return;
  }
  const normalized=p==='/activities.html'||p==='/activities/'?'/activities':p==='/offline.html'?'/offline':p;
  if(assetSet.has(normalized))event.respondWith(publicNetworkFirst(normalized));
  // Everything else, including all APIs and checkout routes, is left to the network.
});
