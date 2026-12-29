// Aplikacja na telefonie: wygląd panelu otwiera się też bez sieci.
// Danych z API nie zapisujemy na urządzeniu nigdy.
const CACHE = 'portier-14'
const SHELL = ['./', 'app.js', 'ui.js', 'xlsx.js', 'pop.js', 'kanaly.js', 'lista.js', 'mapa-sieci.js', 'tlumacz.js', 'en.json', 'filter.js', 'views.js', 'details.js', 'settings.js', 'forms.js', 'certs.js', 'charts.js', 'map.js', 'graph.js', 'net.js', 'ports.js', 'threats.js', 'raporty.js', 'blocks.js', 'hint.js', 'dns.js', 'start.js', 'security.js', 'app.css', 'icon.svg', 'world.json', 'fonts/archivo-latin-wdth-normal.woff2', 'fonts/archivo-latin-ext-wdth-normal.woff2']
self.addEventListener('install', e => e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL)).then(() => self.skipWaiting())))
self.addEventListener('activate', e => e.waitUntil(caches.keys().then(k => Promise.all(k.filter(x => x !== CACHE).map(x => caches.delete(x)))).then(() => self.clients.claim())))
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url)
  if (e.request.method !== 'GET' || u.origin !== location.origin || /^\/(api|auth|dl|healthz)/.test(u.pathname)) return
  // najpierw sieć, żeby po aktualizacji serwera nie zostawał stary panel
  e.respondWith(fetch(e.request).then(r => {
    if (r.ok) { const c = r.clone(); e.waitUntil(caches.open(CACHE).then(x => x.put(e.request, c))) }
    return r
  }).catch(async () => await caches.match(e.request, { ignoreSearch: true }) || Response.error()))
})
