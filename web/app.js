// Portier: panel. Dane z logów piszą obcy ludzie, więc wszystko trafia do
// strony przez textContent, nigdy przez innerHTML.
const $ = s => document.querySelector(s)
const NS = 'http://www.w3.org/2000/svg'
function fill(el, attrs, kids) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v)
    else el.setAttribute(k, v === true ? '' : v)
  }
  for (const c of kids.flat(3)) if (c !== null && c !== undefined && c !== false) el.append(c)
  return el
}
const h = (t, a, ...k) => fill(document.createElement(t), a, k)
const kids = k => k.flat(3).filter(x => x !== null && x !== undefined && x !== false)
const s = (t, a, ...k) => fill(document.createElementNS(NS, t), a, k)

const VERDICT = { known: 'Znany', normal: 'Zwykły', watch: 'Podejrzany', attack: 'Atakuje' }
const ORDER = { attack: 0, watch: 1, normal: 2, known: 3 }
const color = v => `var(--${VERDICT[v] ? v : 'normal'})`
// Kształt mówi to samo co kolor, żeby dało się odróżnić bez kolorów.
function markPath(v, r) {
  if (v === 'attack') return `M0 ${-r}L${r} 0L0 ${r}L${-r} 0Z`
  if (v === 'watch') return `M0 ${-r}L${r} ${r * .8}L${-r} ${r * .8}Z`
  if (v === 'known') return `M${-r * .85} ${-r * .85}H${r * .85}V${r * .85}H${-r * .85}Z`
  return `M${-r} 0A${r} ${r} 0 1 0 ${r} 0A${r} ${r} 0 1 0 ${-r} 0Z`
}
const mark = v => s('svg', { class: 'mk', viewBox: '-6 -6 12 12', 'aria-hidden': 'true' }, s('path', { d: markPath(v, 5.2), fill: color(v) }))
const vlabel = v => h('span', { class: 'v' }, mark(v), VERDICT[v] || VERDICT.normal)

const ICON = {
  now: 'M4 12a8 8 0 1 1 16 0 8 8 0 0 1-16 0M12 7.5V12l3 2', time: 'M4 7h9M7 12h13M4 17h7', people: 'M9 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7M3 20c0-3.6 2.6-6 6-6s6 2.4 6 6M16 4.5a3.5 3.5 0 0 1 0 6.5M17.5 14.5c2.2.7 3.5 2.8 3.5 5.5',
  key: 'M14.5 4a5.5 5.5 0 1 1-4.9 8L4 17.5V20h3v-2h2v-2h2l1.2-1.6M16 8.5h.01', link: 'M4 8h13l-3.5-3.5M20 16H7l3.5 3.5', plug: 'M9 3v5M15 3v5M6.5 8h11v3.5a5.5 5.5 0 0 1-11 0zM12 17v4',
  globe: 'M4 12a8 8 0 1 0 16 0 8 8 0 0 0-16 0M4 12h16M12 4c5 5 5 11 0 16M12 4c-5 5-5 11 0 16',
  close: 'M6 6l12 12M18 6L6 18', warn: 'M12 4L2.8 19.5h18.4zM12 10v4.5M12 17v.01'
}
const icon = n => s('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d: ICON[n] }))

const regions = new Intl.DisplayNames(['pl'], { type: 'region' })
const country = cc => { try { return cc && cc.length === 2 ? regions.of(cc) : '' } catch { return '' } }
const nf = new Intl.NumberFormat('pl-PL')
const place = g => g ? [g.city, country(g.cc)].filter(Boolean).join(', ') : ''
const p2 = n => String(n).padStart(2, '0')
const clock = t => { const d = new Date(t); return `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}` }
function when(t) {
  if (!t) return ''
  const d = new Date(t), n = new Date(), a = (n - d) / 1000
  if (a < 45) return 'przed chwilą'
  if (a < 3600) return `${Math.max(1, Math.round(a / 60))} min temu`
  const hm = `${p2(d.getHours())}:${p2(d.getMinutes())}`
  if (d.toDateString() === n.toDateString()) return `dziś ${hm}`
  if (d.toDateString() === new Date(n - 864e5).toDateString()) return `wczoraj ${hm}`
  return `${d.getDate()}.${p2(d.getMonth() + 1)} ${hm}`
}

async function api(path, opt = {}) {
  const r = await fetch('api/' + path, { ...opt, headers: opt.method ? { 'Content-Type': 'application/json' } : {} })
  if (r.status === 401) { showLogin(); throw new Error('auth') }
  const d = await r.json()
  if (!r.ok) throw new Error(d.error || 'Coś poszło nie tak')
  return d
}
let toastT
function toast(m) { const t = $('#toast'); t.textContent = m; t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => t.hidden = true, 3500) }
const guard = f => async (...a) => { try { await f(...a) } catch (e) { if (e.message !== 'auth') toast(e.message === 'Failed to fetch' ? 'Brak połączenia z serwerem' : e.message) } }

/* dymek */
const tip = $('#tip')
function tipOn(el, make) {
  const show = (x, y) => {
    tip.replaceChildren(...make()); tip.hidden = false
    const b = tip.getBoundingClientRect()
    tip.style.left = Math.max(8, Math.min(innerWidth - b.width - 8, x + 14)) + 'px'
    tip.style.top = (y + b.height + 22 > innerHeight ? y - b.height - 12 : y + 16) + 'px'
  }
  el.addEventListener('pointermove', e => show(e.clientX, e.clientY))
  el.addEventListener('focus', () => { const b = el.getBoundingClientRect(); show(b.right, b.top) })
  for (const n of ['pointerleave', 'blur']) el.addEventListener(n, () => tip.hidden = true)
  return el
}

const VIEWS = [['teraz', 'Teraz', 'now', viewNow], ['os', 'Oś czasu', 'time', viewTime], ['adresy', 'Adresy', 'people', viewIPs], ['strony', 'Strony', 'globe', viewWeb], ['logowania', 'Logowania', 'key', viewLogins], ['ruch', 'Ruch', 'link', viewConns], ['zrodla', 'Źródła', 'plug', viewSources]]
const main = $('#main')
let view = '', seq = 0, hrs = 24, onLive = null, liveTimer = 0

function head(t, sub) { return h('div', { class: 'page-head' }, h('div', {}, h('h1', {}, t), sub && h('p', {}, sub))) }
const empty = t => h('p', { class: 'empty' }, t)

const go = guard(async (fresh = true) => {
  const id = location.hash.slice(1).split('/')[0]
  const v = VIEWS.find(x => x[0] === id) || VIEWS[0]
  const changed = view !== v[0]
  view = v[0]
  for (const a of document.querySelectorAll('nav a')) a.hash === '#' + view ? a.setAttribute('aria-current', 'page') : a.removeAttribute('aria-current')
  const my = ++seq
  tip.hidden = true
  if (changed) { onLive = null; if (fresh) scrollTo(0, 0) }
  await v[3](() => my === seq)
})
const later = () => { if (!liveTimer) liveTimer = setTimeout(() => { liveTimer = 0; if (!document.hidden && !main.contains(document.activeElement?.closest?.('input,select'))) go(false) }, 6000) }

/* ---------- Teraz ---------- */
let world, mapEl, home = null, pts = new Map()
// odwzorowanie Millera, takie samo jak w world.json
const X = lon => lon, Y = lat => -1.25 * Math.log(Math.tan(Math.PI / 4 + .4 * lat * Math.PI / 180)) * 180 / Math.PI
async function buildMap() {
  world ||= await (await fetch('world.json')).json()
  const dots = s('g', {}), fx = s('g', {}), hub = s('g', { class: 'hub' })
  const svg = s('svg', { class: 'world', viewBox: '-170 -108 352 172', role: 'group', 'aria-label': 'Mapa adresów' },
    s('defs', {}, s('pattern', { id: 'px', width: 2.3, height: 2.3, patternUnits: 'userSpaceOnUse' }, s('circle', { cx: 1.15, cy: 1.15, r: .74, class: 'px' }))),
    s('path', { class: 'land', d: world.land }), s('path', { d: world.land, fill: 'url(#px)' }), hub, fx, dots)
  return { svg, dots, fx, hub }
}
function drawDots() {
  const k = innerWidth < 860 ? 1.5 : 1
  const groups = new Map()
  for (const p of pts.values()) {
    const key = p.lat.toFixed(1) + '|' + p.lon.toFixed(1)
    const g = groups.get(key) || { lat: p.lat, lon: p.lon, all: [] }
    g.all.push(p); groups.set(key, g)
  }
  const gs = [...groups.values()]
  for (const g of gs) { g.all.sort((a, b) => ORDER[a.v] - ORDER[b.v] || b.last - a.last); g.v = g.all[0].v }
  gs.sort((a, b) => ORDER[b.v] - ORDER[a.v])
  mapEl.hub.replaceChildren(...home ? [s('circle', { class: 'beat', cx: X(home[1]), cy: Y(home[0]), r: 5 }), s('circle', { class: 'core', cx: X(home[1]), cy: Y(home[0]), r: 6.5 })] : [])
  mapEl.dots.replaceChildren(...gs.map(g => {
    const r = Math.min(4.2, 1.7 + Math.log2(g.all.length) * .55) * k, a = g.all[0]
    return tipOn(s('path', {
      class: 'dot', d: markPath(g.v, r), fill: color(g.v), 'stroke-width': .5 * k, transform: `translate(${X(g.lon)} ${Y(g.lat)})`,
      tabindex: 0, role: 'button', 'aria-label': `${a.name || a.ip}, ${VERDICT[g.v]}`,
      onclick: () => openIP(a.ip), onkeydown: e => e.key === 'Enter' && openIP(a.ip)
    }), () => [h('b', {}, g.all.length > 1 ? `${a.name || a.ip} i ${g.all.length - 1} więcej` : a.name || a.ip), h('span', {}, [place(a), VERDICT[g.v]].filter(Boolean).join(' · '))])
  }))
}
function fly(e) {
  const p = pts.get(e.ip)
  if (!p || !mapEl || mapEl.fx.childElementCount > 40 || document.hidden) return
  const c = color(e.verdict), x = X(p.lon), y = Y(p.lat)
  const add = el => { mapEl.fx.append(el); setTimeout(() => el.remove(), 1600) }
  add(s('circle', { class: 'ring', cx: x, cy: y, r: 2, stroke: c }))
  if (home) {
    const hx = X(home[1]), hy = Y(home[0]), d = Math.hypot(hx - x, hy - y)
    if (d > 2) add(s('path', { class: 'arc', pathLength: 1, 'stroke-dasharray': 1, stroke: c, d: `M${x} ${y}Q${(x + hx) / 2} ${(y + hy) / 2 - d * .28} ${hx} ${hy}` }))
  }
}
// kod HTTP: kolor kropki mówi o grupie, sam numer jest zawsze widoczny
const codeChip = (c, t) => h('span', { class: 'code', title: t || null }, h('i', { class: 'c' + Math.floor(c / 100), 'aria-hidden': 'true' }), String(c))
const evName = e => e.name || e.ip || e.user || e.agent
function evRow(e, isNew) {
  const b = h('button', { class: 'ev', onclick: () => e.ip ? openIP(e.ip) : null },
    mark(e.verdict), h('b', {}, evName(e), !e.name && e.cc ? h('span', { class: 'soft' }, ' ' + country(e.cc)) : null),
    h('time', {}, new Date(e.ts).toDateString() === new Date().toDateString() ? clock(e.ts) : when(e.ts)),
    h('span', { class: 'tx' }, e.code ? [codeChip(e.status, e.code), ' '] : null, e.text, e.times > 1 ? h('span', { class: 'x' }, ` ×${e.times}`) : null, e.agent ? ` · ${e.agent}` : ''))
  return h('li', { class: isNew ? 'new' : '' }, b)
}
function merge(list) { // kolejne takie same zdarzenia w jednym wierszu
  const out = []
  for (const e of list) {
    const l = out.slice(-6).find(x => x.ip === e.ip && x.text === e.text && x.status === e.status && x.agent === e.agent)
    if (l) l.times++; else out.push({ ...e, times: 1 })
  }
  return out
}
function alertCard(a) {
  return h('article', { class: `alert s${a.sev}` }, icon('warn'), h('h2', {}, a.title), h('p', {}, a.text),
    h('div', { class: 'acts' }, h('span', { class: 'soft at' }, when(a.ts)),
      a.ip && h('button', { class: 'btn', onclick: () => openIP(a.ip) }, 'Pokaż adres'),
      admin() && h('button', { class: 'btn plain', onclick: guard(async () => { await api('ack?id=' + a.id, { method: 'POST' }); go(false) }) }, 'Sprawdzone')))
}
let feed = [], feedAll = true
async function viewNow(ok) {
  const [d, t] = await Promise.all([api('state?h=' + hrs), api('timeline?h=' + hrs)])
  if (!mapEl) mapEl = await buildMap()
  if (!ok()) return
  home = d.home; pts = new Map(d.points.map(p => [p.ip, p])); feed = d.feed
  const list = h('ul', { class: 'list' })
  const paint = n => list.replaceChildren(...merge(feed.filter(e => feedAll || e.verdict === 'attack' || e.verdict === 'watch' || e.sev > 0)).slice(0, 70).map((e, i) => evRow(e, i < n)))
  const flt = h('button', { class: 'btn plain', 'aria-pressed': String(!feedAll), onclick: () => { feedAll = !feedAll; flt.textContent = feedAll ? 'Tylko ważne' : 'Pokaż wszystko'; flt.setAttribute('aria-pressed', String(!feedAll)); paint(0) } }, feedAll ? 'Tylko ważne' : 'Pokaż wszystko')
  const old = main.querySelector('.feed .list')?.scrollTop || 0
  paint(0); drawDots()
  main.replaceChildren(
    h('section', { class: 'hero' }, h('h1', {}, d.head), h('p', {}, (d.demo ? 'Tryb demo, dane są zmyślone. ' : '') + d.sub), h('button', { class: 'btn', style: 'margin-top:14px', onclick: openReport }, 'Raport z doby')),
    d.alerts.length ? h('section', { class: 'alerts', 'aria-label': 'Do sprawdzenia' }, d.alerts.slice(0, 6).map(alertCard)) : '',
    d.alerts.length > 6 ? h('p', { class: 'soft', style: 'margin:-6px 0 18px' }, `I jeszcze ${d.alerts.length - 6}. `, admin() && h('button', { class: 'btn', onclick: guard(async () => { await api('ack?id=all', { method: 'POST' }); go(false) }) }, 'Oznacz wszystkie jako sprawdzone')) : '',
    h('div', { class: 'now' },
      h('section', { class: 'panel map', 'aria-label': 'Mapa' }, mapEl.svg,
        h('div', { class: 'legend' }, ['attack', 'watch', 'normal', 'known'].map(v => h('span', {}, mark(v), `${VERDICT[v]}: ${nf.format(d.counts[v] || 0)}`)), !d.geo && h('span', {}, 'Brak bazy geolokalizacji'))),
      h('section', { class: 'panel feed' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Co się dzieje'), flt), feed.length ? list : empty('Jeszcze nic się nie wydarzyło.'))),
    h('section', { class: 'panel lanes-now' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Kto i kiedy był'), h('a', { class: 'btn plain', href: '#os' }, 'Cała oś czasu')), lanes(t, 8)))
  list.scrollTop = old
  onLive = m => {
    for (const e of m.events) { feed.unshift(e); fly(e) }
    feed.length = Math.min(feed.length, 400)
    if (m.events.length && list.isConnected && list.scrollTop < 30 && !list.matches(':focus-within')) paint(m.events.length > 5 ? 0 : 1)
    if (m.alerts?.length) { clearTimeout(liveTimer); liveTimer = 0; go(false) } else later()
  }
}

/* ---------- Oś czasu ---------- */
function lanes(t, max) {
  const ls = t.lanes.sort((a, b) => ORDER[a.info.verdict] - ORDER[b.info.verdict] || b.info.last - a.info.last)
  if (!ls.length) return empty('W tym okresie nikt się nie pojawił.')
  let pickd = ls.slice(0, max)
  if (max < 20) { // na skrócie pokaż i groźnych, i swoich
    const bad = ls.filter(l => ORDER[l.info.verdict] < 2).slice(0, max / 2)
    pickd = [...bad, ...ls.filter(l => !bad.includes(l)).sort((a, b) => b.info.last - a.info.last)].slice(0, max)
  }
  const n = t.buckets, span = t.step * n, short = innerWidth < 860
  const ticks = short ? 3 : 7
  const fmt = x => { const d = new Date(x); return span > 2 * 864e5 ? `${d.getDate()}.${p2(d.getMonth() + 1)}` : `${p2(d.getHours())}:${p2(d.getMinutes())}` }
  return h('div', { class: 'lanes' }, pickd.map(l => {
    const top = Math.max(...l.cells.map(c => c[1]))
    const svg = s('svg', { viewBox: `0 0 ${n} 30`, preserveAspectRatio: 'none', 'aria-hidden': 'true' }, l.cells.map(([b, c]) => {
      const hh = 6 + 22 * Math.sqrt(c / top)
      return s('rect', { x: b + .1, y: 15 - hh / 2, width: .8, height: hh, fill: color(l.info.verdict) })
    }))
    const by = new Map(l.cells.map(c => [c[0], c]))
    const row = h('button', { class: 'lane', onclick: () => openIP(l.ip) },
      h('span', { class: 'who' }, mark(l.info.verdict), h('b', {}, l.info.name || l.ip), h('small', {}, [VERDICT[l.info.verdict], l.info.name ? l.ip : place(l.info.geo)].filter(Boolean).join(' · '))), svg)
    svg.addEventListener('pointermove', e => {
      const r = svg.getBoundingClientRect(), i = Math.floor((e.clientX - r.left) / r.width * n)
      const c = by.get(i) || by.get(i - 1) || by.get(i + 1)
      if (!c) { tip.hidden = true; return }
      const a = t.from + c[0] * t.step
      tip.replaceChildren(h('b', {}, `Zdarzenia: ${nf.format(c[1])}`), h('span', {}, `${when(a)}${c[3] ? ` · logowania: ${c[3]}` : ''}`))
      tip.hidden = false
      const w = tip.offsetWidth
      tip.style.left = Math.max(8, Math.min(innerWidth - w - 8, e.clientX + 12)) + 'px'; tip.style.top = e.clientY + 16 + 'px'
    })
    svg.addEventListener('pointerleave', () => tip.hidden = true)
    return row
  }), h('div', { class: 'axis' }, h('i', {}), h('div', {}, Array.from({ length: ticks }, (_, i) => h('span', { style: `left:${i / (ticks - 1) * 100}%` }, i === ticks - 1 ? 'teraz' : fmt(t.from + span * i / (ticks - 1)))))))
}
let limit = 60
async function viewTime(ok) {
  const t = await api('timeline?h=' + hrs)
  if (!ok()) return
  main.replaceChildren(head('Oś czasu', 'Każdy wiersz to jeden adres. Im wyższa kreska, tym więcej działo się w tej chwili. Dotknij wiersza, żeby zobaczyć szczegóły.'),
    h('section', { class: 'panel' }, lanes(t, limit)),
    t.lanes.length > limit ? h('p', { style: 'margin-top:14px' }, h('button', { class: 'btn', onclick: () => { limit += 100; go(false) } }, `Pokaż więcej (zostało ${t.lanes.length - limit})`)) : '')
  onLive = later
}

/* ---------- Tabele ---------- */
function table(cols, rows, cls = 'fold') {
  return h('div', { class: 'scroll' }, h('table', { class: cls }, h('thead', {}, h('tr', {}, cols.map(c => h('th', { class: c.r ? 'r' : '', scope: 'col' }, c.t)))),
    h('tbody', {}, rows.map(r => h('tr', { 'data-ip': r.ip || null, onclick: r.ip ? () => openIP(r.ip) : null },
      cols.map(c => { const v = c.f(r); return h('td', { class: [c.r ? 'r' : '', v === 0 || v === '0' ? 'zero' : ''].join(' '), 'data-l': c.l || null }, v) }))))))
}
const who = r => h('span', { class: 'cellname' }, h('button', { class: 'linkish' }, r.name || r.ip), h('small', { class: 'num' }, r.name ? r.ip : ''))

let q = '', flt = 'all'
const FL = { all: ['Wszystkie', () => true], bad: ['Groźne', i => i.verdict === 'attack' || i.verdict === 'watch'], unk: ['Nieznane', i => !i.name && !i.private], in: ['Zalogowani', i => i.login_ok > 0], lan: ['Lokalne', i => i.private], mine: ['Oznaczone', i => i.labelled] }
async function viewIPs(ok) {
  const [all, book, dev] = await Promise.all([api('ips?h=' + hrs), api('addresses'), api('devices')])
  if (!ok()) return
  const body = h('section', { class: 'panel' })
  const paint = () => {
    const ql = q.toLowerCase()
    const r = all.filter(FL[flt][1]).filter(i => !ql || [i.ip, i.name, place(i.geo), i.geo.org].join(' ').toLowerCase().includes(ql)).sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict] || b.last - a.last)
    body.replaceChildren(r.length ? table([
      { t: 'Adres', f: who }, { t: 'Ocena', f: i => vlabel(i.verdict) }, { t: 'Skąd', f: i => i.private ? 'Sieć lokalna' : place(i.geo) || 'Nieznane' }, { t: 'Operator', f: i => i.geo.org || '' },
      { t: 'Strony', r: 1, l: 'strony', f: i => nf.format(i.web) }, { t: 'Udane logowania', r: 1, l: 'udane', f: i => nf.format(i.login_ok) }, { t: 'Nieudane', r: 1, l: 'nieudane', f: i => nf.format(i.login_fail) }, { t: 'Ostatnio', f: i => when(i.last) }
    ], r.slice(0, 500)) : empty('Nic nie pasuje do tego filtra.'), r.length > 500 ? h('p', { class: 'empty' }, `Pokazuję 500 z ${nf.format(r.length)}. Zawęź wyszukiwanie.`) : '')
  }
  paint()
  main.replaceChildren(head('Adresy', 'Kto się z Tobą łączył i jak się zachowywał.'),
    h('div', { class: 'filters' }, h('input', { type: 'search', placeholder: 'Adres, nazwa, kraj lub operator', 'aria-label': 'Szukaj', value: q, oninput: e => { q = e.target.value; paint() } }),
      h('div', { class: 'seg' }, Object.entries(FL).map(([k, [n]]) => h('button', { 'aria-pressed': String(flt === k), onclick: e => { flt = k; for (const b of e.target.parentNode.children) b.setAttribute('aria-pressed', String(b === e.target)); paint() } }, n)))),
    body,
    devicePanel(dev),
    h('section', { style: 'margin-top:28px' }, h('h2', {}, 'Moja książka adresowa'), h('p', { class: 'soft', style: 'margin:6px 0 14px' }, 'Pojedynczy adres albo cała sieć, np. 192.168.1.0/24.'),
      h('div', { class: 'two', style: 'margin:0;align-items:start' }, h('div', { class: 'panel' }, book.length ? table([
        { t: 'Nazwa', f: a => h('span', { class: 'cellname' }, h('b', {}, a.name || a.ip), h('small', {}, a.name ? a.ip : '')) }, { t: 'Grupa', f: a => a.group }, { t: 'Ocena', f: a => ratingOf(a) ? vlabel(ratingOf(a)) : 'Automatyczna' },
        { t: '', f: a => admin() && h('button', { class: 'btn plain', 'aria-label': 'Usuń ' + (a.name || a.ip), onclick: guard(async () => { await api('addresses?ip=' + encodeURIComponent(a.ip), { method: 'DELETE' }); toast('Usunięto: ' + (a.name || a.ip)); go(false) }) }, 'Usuń') }
      ], book) : empty('Pusto. Dodaj swoją sieć domową, telefon i pracę, a Portier przestanie o nie pytać.')), admin() ? h('div', { class: 'panel pad' }, addrForm({ trusted: true }, true)) : '')))
  onLive = null
}
const devName = d => d.custom || d.name || (d.vendor ? 'Urządzenie ' + d.vendor : 'Nieznane urządzenie')
function devicePanel({ devices: l, learning }) {
  const fresh = l.filter(d => !d.known).length
  const save = (d, name) => guard(async () => { await api('devices', { method: 'PUT', body: JSON.stringify({ mac: d.mac, name }) }); toast('Zapisano: ' + (name || devName(d))); go(false) })()
  const rename = d => { const n = prompt('Jak nazwać to urządzenie?', d.custom || d.name); if (n !== null) save(d, n) }
  return h('section', { style: 'margin-top:28px', id: 'urzadzenia' }, h('h2', {}, 'Urządzenia w sieci'),
    h('p', { class: 'soft', style: 'margin:6px 0 14px' }, learning ? `Zapamiętuję Twoje urządzenia do ${new Date(learning).toLocaleString('pl-PL', { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit' })}. Potem każde nowe wywoła powiadomienie.` : fresh ? 'Potwierdź urządzenia, które znasz.' : 'Wszystkie są znane. O nowym dostaniesz powiadomienie.'),
    h('div', { class: 'panel' }, l.length ? table([
      { t: 'Urządzenie', f: d => h('span', { class: 'cellname' }, h('b', {}, devName(d)), h('small', { class: 'num' }, [d.ip, d.mac].filter(Boolean).join(' · '))) },
      { t: 'Stan', f: d => d.known ? 'Znane' : h('b', { class: 'v' }, mark('watch'), 'Nowe') }, { t: 'Producent', f: d => d.vendor || (d.random ? 'Ukryty adres' : 'Nieznany') }, { t: 'Połączenie', f: d => [d.how, d.guest ? 'gość' : ''].filter(Boolean).join(', ') },
      { t: 'Pierwszy raz', l: 'od', f: d => when(d.first) }, { t: 'Ostatnio', f: d => when(d.last) },
      { t: '', f: d => admin() && h('span', { class: 'rowacts' }, d.known ? '' : h('button', { class: 'btn', onclick: () => save(d, d.custom) }, 'Znam je'), h('button', { class: 'btn plain', onclick: () => rename(d) }, 'Nazwij'), h('button', { class: 'btn plain', 'aria-label': 'Zapomnij ' + devName(d), onclick: guard(async () => { await api('devices?mac=' + encodeURIComponent(d.mac), { method: 'DELETE' }); go(false) }) }, 'Zapomnij')) }
    ], l) : empty('Lista wypełni się, gdy w zakładce Źródła podłączysz UniFi albo agenta na Linuksie.')))
}
const RATINGS = [['', 'Automatyczna: Portier ocenia sam'], ['known', 'Znany: ufam, nie alarmuj'], ['normal', 'Zwykły: to nic groźnego'], ['watch', 'Podejrzany: miej na oku'], ['attack', 'Atakuje: traktuj jak napastnika']]
const ratingOf = a => a.trusted ? 'known' : a.rating || ''
function addrForm(a, askIP, done) {
  const f = h('form', { class: 'form' },
    askIP ? h('label', { style: 'grid-column:1/-1' }, 'Adres lub sieć', h('input', { type: 'text', name: 'ip', required: true, placeholder: '192.168.1.0/24', autocapitalize: 'off', autocomplete: 'off' })) : '',
    h('label', {}, 'Nazwa', h('input', { type: 'text', name: 'name', value: a.name || '', placeholder: 'Telefon Ani' })),
    h('label', {}, 'Grupa', h('input', { type: 'text', name: 'group', value: a.group || '', placeholder: 'Rodzina' })),
    h('label', { style: 'grid-column:1/-1' }, 'Ocena', h('select', { name: 'rating' }, RATINGS.map(([v, n]) => h('option', { value: v, selected: v === ratingOf(a) }, n)))),
    h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zapisz'), a.saved && h('button', { class: 'btn plain', type: 'button', onclick: guard(async () => { await api('addresses?ip=' + encodeURIComponent(a.ip), { method: 'DELETE' }); toast('Usunięto oznaczenie'); (done || go)(false) }) }, 'Usuń oznaczenie')))
  f.addEventListener('submit', guard(async e => {
    e.preventDefault()
    const d = new FormData(f)
    await api('addresses', { method: 'PUT', body: JSON.stringify({ ip: askIP ? d.get('ip') : a.ip, name: d.get('name'), group: d.get('group'), trusted: d.get('rating') === 'known', rating: d.get('rating') === 'known' ? '' : d.get('rating'), note: a.note || '' }) })
    toast('Zapisano' + (d.get('name') ? ': ' + d.get('name') : '')); (done || go)(false)
  }))
  return f
}

/* ---------- Strony: kody odpowiedzi ---------- */
const CLASS = { 2: ['2xx', 'Udane'], 3: ['3xx', 'Przekierowane'], 4: ['4xx', 'Odrzucone'], 5: ['5xx', 'Błąd serwera'] }
let wCode = 0, wSite = ''
function codeChart(d) {
  const W = d.chart.length, top = Math.max(1, ...d.chart.map(b => b[2] + b[3] + b[4] + b[5]))
  const span = d.step * W, t = x => { const a = new Date(x); return span > 2 * 864e5 ? `${a.getDate()}.${p2(a.getMonth() + 1)}` : `${p2(a.getHours())}:${p2(a.getMinutes())}` }
  const n = innerWidth < 860 ? 3 : 7
  return h('div', { class: 'codes' }, h('div', { class: 'cols', role: 'img', 'aria-label': 'Kody odpowiedzi w czasie, te same liczby są w tabeli poniżej' }, d.chart.map((b, i) => {
    const sum = b[2] + b[3] + b[4] + b[5]
    return tipOn(h('div', { class: 'col' }, h('div', { style: `height:${sum / top * 100}%` }, [5, 4, 3, 2].filter(c => b[c]).map(c => h('i', { class: 'c' + c, style: `flex-grow:${b[c]}` })))),
      () => [h('b', {}, `Żądania: ${nf.format(sum)}`), ...[2, 3, 4, 5].filter(c => b[c]).map(c => h('span', { style: 'display:block' }, `${CLASS[c][1]}: ${nf.format(b[c])}`)), h('span', {}, when(d.from + i * d.step))])
  })), h('div', { class: 'axis solo' }, h('div', {}, Array.from({ length: n }, (_, i) => h('span', { style: `left:${i / (n - 1) * 100}%` }, i === n - 1 ? 'teraz' : t(d.from + span * i / (n - 1)))))), h('p', { class: 'soft num' }, `Najwyższy słupek: ${nf.format(top)}`))
}
async function viewWeb(ok) {
  const d = await api(`web?h=${hrs}&code=${wCode}&site=${encodeURIComponent(wSite)}`)
  if (!ok()) return
  const sum = c => d.codes.filter(x => Math.floor(x.code / 100) === c).reduce((a, x) => a + x.n, 0)
  const pickCode = c => { wCode = wCode === c ? 0 : c; go(false) }
  const known = wCode >= 100 && d.codes.find(x => x.code === wCode)
  const names = d.sites.map(x => x.name)
  if (wSite && !names.includes(wSite)) names.unshift(wSite)
  const sel = h('select', { 'aria-label': 'Strona', onchange: e => { wSite = e.target.value; e.target.blur(); go(false) } }, h('option', { value: '' }, 'Wszystkie strony'), names.map(x => h('option', { value: x, selected: x === wSite }, x)))
  const list = h('ul', { class: 'list', style: 'padding-bottom:10px' })
  let reqs = d.requests
  const paint = k => list.replaceChildren(...reqs.slice(0, 100).map((e, i) => h('li', { class: i < k ? 'new' : '' }, h('button', { class: 'req', onclick: () => openIP(e.ip) },
    codeChip(e.status), h('b', {}, e.target + e.path), h('time', {}, new Date(e.ts).toDateString() === new Date().toDateString() ? clock(e.ts) : when(e.ts)),
    h('span', { class: 'tx' }, `${e.code} · ${e.method || '?'} · ${evName(e)}${!e.name && e.cc ? ', ' + country(e.cc) : ''}`)))))
  paint(0)
  main.replaceChildren(head('Strony', 'Co serwer odpowiedział na każde żądanie.'),
    h('div', { class: 'filters' }, sel, h('div', { class: 'seg' }, h('button', { 'aria-pressed': String(!wCode), onclick: () => { wCode = 0; go(false) } }, 'Wszystkie'),
      [2, 3, 4, 5].map(c => h('button', { 'aria-pressed': String(wCode === c || Math.floor(wCode / 100) === c), onclick: () => pickCode(c) }, h('span', { class: 'code' }, h('i', { class: 'c' + c, 'aria-hidden': 'true' }), `${CLASS[c][1]} ${CLASS[c][0]}: ${nf.format(sum(c))}`))))),
    d.codes.length ? h('section', { class: 'panel' }, codeChart(d)) : '',
    h('div', { class: 'two web' },
      h('section', { class: 'panel' }, h('div', { class: 'feed-head' }, h('h2', {}, wCode ? `Żądania: ${wCode < 10 ? CLASS[wCode][1].toLowerCase() : wCode + (known ? ', ' + known.text.toLowerCase() : '')}` : 'Ostatnie żądania'), wCode ? h('button', { class: 'btn plain', onclick: () => { wCode = 0; go(false) } }, 'Pokaż wszystkie') : ''), reqs.length ? list : empty('Brak takich żądań w tym okresie.')),
      h('div', { class: 'stack' },
        h('section', { class: 'panel' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Kody')), d.codes.length ? h('ul', { class: 'list', style: 'padding-bottom:10px' }, d.codes.map(c => h('li', {}, h('button', { class: 'pick', 'aria-pressed': String(wCode === c.code), onclick: () => pickCode(c.code) }, codeChip(c.code), h('span', {}, c.text), h('b', { class: 'num' }, nf.format(c.n)))))) : empty('Jeszcze nikt nie odwiedził stron.')),
        h('section', { class: 'panel' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Według stron')), d.sites.length ? table([
          { t: 'Strona', f: x => h('button', { class: 'linkish', onclick: () => { wSite = wSite === x.name ? '' : x.name; go(false) } }, x.name) },
          ...[2, 3, 4, 5].map(c => ({ t: CLASS[c][0], r: 1, l: CLASS[c][0], f: x => nf.format(x['c' + c]) }))
        ], d.sites) : empty('Brak danych o stronach.')))))
  onLive = m => {
    const add = m.events.filter(e => e.code && (!wSite || e.target === wSite) && (!wCode || e.status === wCode || Math.floor(e.status / 100) === wCode))
    if (add.length) { reqs = [...add.reverse(), ...reqs].slice(0, 200); if (!list.matches(':focus-within')) paint(add.length) }
    if (m.events.some(e => e.code)) later()
  }
}

async function viewLogins(ok) {
  const d = await api('logins?h=' + hrs)
  if (!ok()) return
  const list = (a, t) => a.length ? h('ul', { class: 'list', style: 'padding-bottom:10px' }, merge(a).slice(0, 60).map(e => evRow(e))) : empty(t)
  main.replaceChildren(head('Logowania', 'Na jakie konta wchodzono i na jakie próbowano wejść.'),
    h('section', { class: 'panel' }, d.accounts.length ? table([
      { t: 'Konto', f: a => h('b', {}, a.user) }, { t: 'Przez', f: a => a.service }, { t: 'Wynik', f: a => a.ok ? 'Ktoś wszedł' : a.fail ? 'Nikt nie wszedł' : 'Nieznany' },
      { t: 'Udane', r: 1, l: 'udane', f: a => nf.format(a.ok) }, { t: 'Nieudane', r: 1, l: 'nieudane', f: a => nf.format(a.fail) }, { t: 'Z ilu adresów', r: 1, l: 'adresy', f: a => nf.format(a.ips) }, { t: 'Ostatnio', f: a => when(a.last) }
    ], d.accounts) : empty('W tym okresie nikt się nie logował.')),
    h('div', { class: 'two' }, h('section', { class: 'panel' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Udane logowania i sesje')), list(d.good, 'Brak.')), h('section', { class: 'panel' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Nieudane próby')), list(d.bad, 'Brak. Cisza i spokój.'))))
  onLive = m => m.events.some(e => e.kind === 'login') && later()
}

let netAgent = ''
const size = b => { const u = ['B', 'kB', 'MB', 'GB', 'TB']; let i = 0; while (b >= 1000 && i < 4) { b /= 1000; i++ } return `${b.toLocaleString('pl-PL', { maximumFractionDigits: b < 10 && i ? 1 : 0 })} ${u[i]}` }
const rate = b => { const u = ['b/s', 'kb/s', 'Mb/s', 'Gb/s']; let i = 0; while (b >= 1000 && i < 3) { b /= 1000; i++ } return `${b.toLocaleString('pl-PL', { maximumFractionDigits: b < 10 && i ? 1 : 0 })} ${u[i]}` }
function netPanel(d) {
  if (!d.agents.length) return h('section', { class: 'panel' }, empty('Ruch pokaże się tu, gdy zgłosi się agent na Linuksie albo router wyśle NetFlow. Jedno i drugie dodasz w zakładce Źródła.'))
  if (d.error) return h('section', { class: 'panel' }, empty(`${d.agent}: ${d.error}.`))
  const p = d.series, last = p[p.length - 1]
  if (p.length < 2) return h('section', { class: 'panel' }, empty('Zbieram pierwsze pomiary, to potrwa kilka sekund.'))
  const W = 1000, H = 190, t0 = p[0][0], t1 = last[0], top = Math.max(1e5, ...p.map(x => Math.max(x[1], x[2]))) * 1.08
  const x = t => (t - t0) / (t1 - t0) * W, y = v => H - v / top * H
  const line = k => p.map((q, i) => `${i ? 'L' : 'M'}${x(q[0]).toFixed(1)} ${y(q[k]).toFixed(1)}`).join('')
  const cross = s('line', { class: 'cross', y1: 0, y2: H, hidden: true })
  const svg = s('svg', { class: 'net', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': `Pobieranie ${rate(last[1])}, wysyłanie ${rate(last[2])}` },
    [.25, .5, .75].map(g => s('line', { class: 'grid', x1: 0, x2: W, y1: H * g, y2: H * g })),
    s('path', { d: line(1) + `L${W} ${H}L0 ${H}Z`, fill: 'var(--c2)', opacity: .12 }), s('path', { class: 'ln', d: line(1), stroke: 'var(--c2)' }), s('path', { class: 'ln', d: line(2), stroke: 'var(--c3)' }), cross)
  svg.addEventListener('pointermove', e => {
    const b = svg.getBoundingClientRect(), t = t0 + (e.clientX - b.left) / b.width * (t1 - t0)
    const q = p.reduce((a, c) => Math.abs(c[0] - t) < Math.abs(a[0] - t) ? c : a)
    cross.setAttribute('x1', x(q[0])); cross.setAttribute('x2', x(q[0])); cross.removeAttribute('hidden')
    tip.replaceChildren(h('b', {}, `${rate(q[1])} pobieranie`), h('b', {}, `${rate(q[2])} wysyłanie`), h('span', {}, clock(q[0]))); tip.hidden = false
    tip.style.left = Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, e.clientX + 12)) + 'px'; tip.style.top = e.clientY + 16 + 'px'
  })
  svg.addEventListener('pointerleave', () => { tip.hidden = true; cross.setAttribute('hidden', '') })
  return h('div', { class: 'stack' },
    h('section', { class: 'panel pad' }, h('div', { class: 'gauges' }, [[2, 'Pobieranie', last[1]], [3, 'Wysyłanie', last[2]]].map(([c, n, v]) => h('div', {}, h('span', { class: 'code' }, h('i', { class: 'c' + c }), n), h('strong', {}, rate(v)))),
      h('label', { class: 'pickm' }, 'Maszyna', h('select', { onchange: e => { netAgent = e.target.value; e.target.blur(); go(false) } }, d.agents.map(a => h('option', { value: a, selected: a === d.agent }, a))))),
      svg, h('div', { class: 'axis solo' }, h('div', {}, h('span', { style: 'left:0' }, clock(t0)), h('span', { style: 'left:100%' }, 'teraz'))), h('p', { class: 'soft num', style: 'font-size:13px' }, `Góra wykresu: ${rate(top)}`)),
    pathPanel(paths),
    d.usage.length ? h('section', { class: 'panel' }, h('div', { class: 'feed-head' }, h('h2', {}, 'Kto ile zużył w wybranym okresie')), table([
      { t: 'Urządzenie', f: who }, { t: 'Pobrane', r: 1, l: 'pobrane', f: u => size(u.down) }, { t: 'Wysłane', r: 1, l: 'wysłane', f: u => size(u.up) }, { t: 'Razem', r: 1, l: 'razem', f: u => size(u.down + u.up) }
    ], d.usage)) : '')
}
/* skąd → dokąd */
let dnsAll = null, paths = null, pathLive = true, pathBy = 'ip', pathSrc = ''
const flowColor = v => v === 'attack' ? 'var(--attack)' : v === 'watch' ? 'var(--watch)' : 'var(--c2)'
function pathPanel(d) {
  if (!d) return ''
  const amount = v => pathLive ? rate(v) : size(v)
  const seg = (cur, opts, set) => h('div', { class: 'seg' }, opts.map(([k, n]) => h('button', { 'aria-pressed': String(cur === k), onclick: () => { set(k); go(false) } }, n)))
  const period = $('#range').selectedOptions[0].textContent
  return h('section', { class: 'panel' },
    h('div', { class: 'feed-head wrap' }, h('h2', {}, 'Skąd dokąd płynie ruch'), h('strong', { class: 'num' }, `Razem ${amount(d.total)}`)),
    h('div', { class: 'filters pathf' }, seg(pathLive, [[true, 'Teraz'], [false, period]], k => pathLive = k), seg(pathBy, [['ip', 'Adresy docelowe'], ['site', 'Strony'], ['country', 'Kraje']], k => pathBy = k),
      pathSrc && h('button', { class: 'btn', onclick: () => { pathSrc = ''; go(false) } }, 'Pokaż wszystkie źródła')),
    d.links.length ? [sankey(d, amount), h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'sw c2' }), 'Zwykły ruch'), h('span', {}, h('i', { class: 'sw c4' }), 'Podejrzany adres'), h('span', {}, h('i', { class: 'sw c5' }), 'Adres, który atakował')),
      h('details', { class: 'more', open: pathOpen, ontoggle: e => pathOpen = e.target.open }, h('summary', {}, d.count > d.rows.length ? `Lista: ${d.rows.length} największych z ${nf.format(d.count)}` : 'Lista połączeń'), table([
        { t: 'Skąd', f: r => h('span', { class: 'cellname' }, h('b', {}, r.src_name || r.src), h('small', { class: 'num' }, r.src_name ? r.src : '')) },
        { t: 'Dokąd', f: r => h('span', { class: 'cellname' }, h('b', {}, r.dst_name || r.dst), h('small', { class: 'num' }, r.dst_name ? r.dst : '')) },
        { t: 'Ocena', f: r => vlabel(r.verdict) }, { t: 'Usługa', f: r => [r.app, r.port ? `port ${r.port}` : ''].filter(Boolean).join(', ') }, { t: 'Kraj', f: r => country(r.geo.cc) }, { t: pathLive ? 'Prędkość' : 'Dane', r: 1, f: r => amount(r.v) }
      ], d.rows))] : empty(pathLive ? 'Teraz cisza. Wybierz dłuższy okres, żeby zobaczyć historię.' : 'Brak zapisanego ruchu w tym okresie.'))
}
let pathOpen = false
function sankey(d, amount) {
  const W = Math.max(300, Math.min(1560, main.clientWidth || innerWidth) - (innerWidth < 860 ? 60 : 88)), small = W < 700
  const lw = small ? W * .3 : 210, x0 = lw, rw = small ? W * .36 : 270, x1 = W - rw, bar = small ? 6 : 10, gap = 8, slot = small ? 34 : 24
  const H0 = Math.max(240, Math.max(d.sources.length, d.dests.length) * (slot + gap) + 60)
  // najmniejsze węzły dostają miejsce na podpis, reszta dzieli się proporcjonalnie
  const lay = ns => {
    const free = H0 - ns.length * gap, m = new Map(); let k = free / d.total
    for (let i = 0; i < 6; i++) { const fix = ns.filter(n => n.v * k < slot); k = (free - fix.length * slot) / Math.max(1e-9, ns.filter(n => n.v * k >= slot).reduce((a, n) => a + n.v, 0)); if (!isFinite(k) || k < 0) { k = 0; break } }
    return { ns, m, k }
  }
  const L = lay(d.sources), R = lay(d.dests), k = Math.max(1e-12, Math.min(...[L.k, R.k].filter(x => x > 0), H0 / d.total))
  let H = 0
  for (const c of [L, R]) { let y = 0; for (const n of c.ns) { const t = Math.max(2, n.v * k), s = Math.max(slot, t); c.m.set(n.id, { n, y: y + (s - t) / 2, t, mid: y + s / 2, off: 0 }); y += s + gap } c.h = y - gap; H = Math.max(H, c.h) }
  for (const c of [L, R]) for (const p of c.m.values()) { p.y += (H - c.h) / 2; p.mid += (H - c.h) / 2 }
  const cut = (t, n) => { // końcówka adresu (" .31") musi zostać widoczna
    if (t.length <= n) return t
    const e = t.match(/ [.:]\w+$/)?.[0] || ''
    return t.slice(0, Math.max(3, n - 1 - e.length)).trimEnd() + '…' + e
  }
  const chars = Math.floor((lw - 8) / 7.8)
  const order = (m, id) => [...m.keys()].indexOf(id)
  const links = [...d.links].sort((a, b) => order(L.m, a.src) - order(L.m, b.src) || order(R.m, a.dst) - order(R.m, b.dst))
  const label = (id, m) => m.get(id).n.label
  const pos = new Map()
  for (const l of links) { const a = L.m.get(l.src), t = a.t * l.v / a.n.v; pos.set(l, { y0: a.y + a.off, t0: t }); a.off += t }
  for (const l of [...links].sort((a, b) => order(R.m, a.dst) - order(R.m, b.dst) || order(L.m, a.src) - order(L.m, b.src))) { const b = R.m.get(l.dst), t = b.t * l.v / b.n.v; Object.assign(pos.get(l), { y1: b.y + b.off, t1: t }); b.off += t }
  const xm = (x0 + x1) / 2, a0 = x0 + bar, svg = s('svg', { class: 'sankey', viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'group', 'aria-label': 'Ruch od źródeł po lewej do celów po prawej. Te same dane są na liście poniżej.' })
  const paths = links.map(l => {
    const p = pos.get(l)
    const el = s('path', { class: 'rib', fill: flowColor(l.verdict), d: `M${a0} ${p.y0}C${xm} ${p.y0} ${xm} ${p.y1} ${x1} ${p.y1}V${p.y1 + Math.max(1, p.t1)}C${xm} ${p.y1 + Math.max(1, p.t1)} ${xm} ${p.y0 + Math.max(1, p.t0)} ${a0} ${p.y0 + Math.max(1, p.t0)}Z` })
    el.link = l
    return tipOn(el, () => [h('b', {}, amount(l.v)), h('span', {}, `${label(l.src, L.m)} → ${label(l.dst, R.m)}`)])
  })
  const focus = f => paths.forEach(p => p.classList.toggle('dim', !!f && !f(p.link)))
  const node = (p, left) => {
    const n = p.n, other = n.id === '*', act = left ? !other && (() => { pathSrc = pathSrc === n.id ? '' : n.id; tip.hidden = true; go(false) }) : n.ip && (() => openIP(n.ip))
    const tx = left ? x0 - 8 : x1 + bar + 8
    const g = s('g', { class: act ? 'node act' : 'node', tabindex: act ? 0 : null, role: act ? 'button' : null, 'aria-label': `${n.label}, ${amount(n.v)}`, onclick: act || null, onkeydown: e => act && e.key === 'Enter' && act() },
      s('rect', { x: left ? 0 : x1, y: p.mid - Math.max(slot, p.t) / 2, width: left ? a0 : W - x1, height: Math.max(slot, p.t), fill: 'transparent' }),
      s('rect', { x: left ? x0 : x1, y: p.y, width: bar, height: p.t, rx: 2, fill: flowColor(n.verdict) }),
      small ? [s('text', { x: tx, y: p.mid - 3, 'text-anchor': left ? 'end' : 'start' }, cut(n.label, left ? chars : Math.floor((rw - 16) / 7.4))), s('text', { class: 'sub', x: tx, y: p.mid + 12, 'text-anchor': left ? 'end' : 'start' }, amount(n.v))]
        : s('text', { x: tx, y: p.mid + 5, 'text-anchor': left ? 'end' : 'start' }, cut(n.label, left ? chars - 9 : Math.floor((rw - 100) / 7.8)), s('tspan', { class: 'sub', dx: 8 }, amount(n.v))))
    g.addEventListener('pointerenter', () => focus(l => (left ? l.src : l.dst) === n.id)); g.addEventListener('pointerleave', () => focus(null))
    return tipOn(g, () => [h('b', {}, n.label), h('span', {}, [amount(n.v), n.ip && n.ip !== n.label ? n.ip : '', left ? (other ? '' : pathSrc ? 'Kliknij, żeby pokazać wszystkich' : 'Kliknij, żeby zostawić tylko to źródło') : n.ip ? 'Kliknij po szczegóły' : ''].filter(Boolean).join(' · '))])
  }
  svg.append(...paths, ...[...L.m.values()].map(p => node(p, true)), ...[...R.m.values()].map(p => node(p, false)))
  return h('div', { class: 'sankeybox' }, h('div', { class: 'ends' }, h('span', {}, 'Skąd'), h('span', {}, 'Dokąd')), svg)
}
let cf = 'ext'
async function viewConns(ok) {
  const [all, net] = await Promise.all([api('conns'), api(`net?h=${hrs}&agent=${encodeURIComponent(netAgent)}`)])
  netAgent ||= net.agent
  if (admin() && (dnsAll?.key !== hrs || Date.now() - dnsAll.at > 15000)) dnsAll = { rows: await api('dns?h=' + hrs), key: hrs, at: Date.now() }
  const pk = `paths?h=${hrs}&agent=${encodeURIComponent(net.agent)}&live=${pathLive ? 1 : 0}&by=${pathBy}&src=${encodeURIComponent(pathSrc)}`
  if (net.agents.length && (pathLive || paths?.key !== pk || Date.now() - paths.at > 15000)) paths = { ...await api(pk), key: pk, at: Date.now() }
  if (!ok()) return
  const F = { ext: ['Z internetem', c => !c.private], in: ['Przychodzące', c => c.dir === 'in'], out: ['Wychodzące', c => c.dir === 'out'], all: ['Wszystkie', () => true] }
  const r = all.filter(F[cf][1])
  main.replaceChildren(head('Ruch na żywo', 'Ile danych płynie, kto z kim rozmawia i jakie programy trzymają otwarte połączenia.'),
    netPanel(net), dnsAll?.rows.length && admin() ? h('section', { class: 'panel', style: 'margin-top:18px' }, h('div', { class: 'feed-head' }, h('h2', {}, 'O jakie strony pytają urządzenia')), table([
      { t: 'Strona', f: x => h('b', {}, x.domain) }, { t: 'Zapytania', r: 1, l: 'zapytania', f: x => nf.format(x.n) }, { t: 'Zablokowane przez AdGuard', r: 1, l: 'zablokowane', f: x => nf.format(x.blocked) }, { t: 'Urządzenia', r: 1, l: 'urządzenia', f: x => nf.format(x.clients) }
    ], dnsAll.rows.slice(0, 20))) : '', h('h2', { style: 'margin:28px 0 12px' }, 'Otwarte połączenia maszyn z agentem'),
    h('div', { class: 'filters' }, h('div', { class: 'seg' }, Object.entries(F).map(([k, [n, f]]) => h('button', { 'aria-pressed': String(cf === k), onclick: () => { cf = k; go(false) } }, `${n}: ${all.filter(f).length}`)))),
    h('section', { class: 'panel' }, r.length ? table([
      { t: 'Adres', f: who }, { t: 'Ocena', f: c => vlabel(c.verdict) }, { t: 'Kierunek', f: c => c.dir === 'in' ? 'Do Ciebie' : 'Na zewnątrz' }, { t: 'Program', f: c => c.container ? `${c.container} (${c.proc || 'nieznany'})` : c.proc || 'Nieznany' },
      { t: 'Maszyna', f: c => c.agent }, { t: 'Port', r: 1, l: 'port', f: c => String(c.port) }, { t: 'Skąd', f: c => c.private ? 'Sieć lokalna' : place(c.geo) }, { t: 'Od', f: c => when(c.first) }
    ], r.slice(0, 500)) : empty(all.length ? 'Brak takich połączeń.' : 'Żaden agent nie zgłosił jeszcze połączeń.')))
  clearTimeout(viewConns.t)
  viewConns.t = setTimeout(() => view === 'ruch' && !document.hidden && $('#drawer').hidden && !main.querySelector('select:focus') && tip.hidden && go(false), 3000)
  onLive = null
}

function addMachine(d, cmd) {
  const url = location.origin, out = h('div', {})
  const f = h('form', { class: 'form' }, h('label', {}, 'Nazwa maszyny', h('input', { type: 'text', name: 'name', required: true, maxlength: 60, pattern: '[A-Za-z0-9][A-Za-z0-9._\\-]*', title: 'Litery bez polskich znaków, cyfry oraz . _ -', placeholder: 'serwer-2', autocapitalize: 'off', autocomplete: 'off' })),
    h('label', {}, 'System', h('select', { name: 'os' }, h('option', { value: 'l' }, 'Linux'), h('option', { value: 'w' }, 'Windows Server'), h('option', { value: 'd' }, 'Docker (plik .env)'))), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Utwórz polecenie')))
  f.onsubmit = guard(async e => {
    e.preventDefault()
    const v = new FormData(f), n = v.get('name').trim()
    if (d.tokens.some(t => t.name.toLowerCase() === n.toLowerCase()) && !confirm(`${n} ma już token. Nowy unieważni poprzedni. Utworzyć?`)) return
    const { token, name } = await post('tokens', { name: n })
    out.replaceChildren(v.get('os') === 'l' ? cmd('Uruchom na ' + name, `curl -fsSL ${url}/dl/install.sh | sudo sh -s -- ${url} ${token} ${name}`, 'Polecenie widać tylko teraz. Agent sam znajdzie SSH, nginx, kontenery i połączenia.')
      : v.get('os') === 'w' ? cmd('Uruchom na ' + name, `& ([scriptblock]::Create((irm ${url}/dl/install.ps1))) -Url ${url} -Token ${token} -Name ${name}`, 'Polecenie widać tylko teraz. Uruchom w PowerShellu jako administrator.')
        : cmd('Wpisz do .env na ' + name, `PORTIER_AGENT_TOKEN=${token}\nPORTIER_NAME=${name}`, 'Token widać tylko teraz. Potem uruchom: docker compose up -d'))
  })
  return [h('h2', { style: 'margin-bottom:12px' }, 'Dodaj maszynę'), f, out]
}
function adguardPanel(list) {
  const box = h('div', {}), warn = h('p', { class: 'note', role: 'status', hidden: true })
  const edit = c => {
    const f = h('form', { class: 'form' },
      h('label', { style: 'grid-column:1/-1' }, 'Adres', h('input', { type: 'text', name: 'url', required: true, value: c?.url || '', readonly: !!c, placeholder: 'http://192.168.1.5:3000', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' })),
      h('label', {}, 'Login', h('input', { type: 'text', name: 'user', value: c?.user || '', autocapitalize: 'off', autocomplete: 'off' })),
      h('label', {}, 'Hasło', h('input', { type: 'password', name: 'password', autocomplete: 'new-password', placeholder: c ? 'Bez zmian' : '' })),
      h('label', { style: 'grid-column:1/-1' }, 'Nazwa (nieobowiązkowa)', h('input', { type: 'text', name: 'name', maxlength: 40, value: c?.name || '', placeholder: 'serwer-dom' })),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'insecure', checked: !!c?.insecure }), 'Zaakceptuj własny certyfikat (HTTPS)'))
    const go1 = h('button', { class: 'btn main' }, 'Sprawdź i zapisz'), bad = h('p', { class: 'err', role: 'alert', hidden: true, style: 'grid-column:1/-1' })
    f.append(bad, h('div', { class: 'acts' }, go1, (c || list.length > 0) && h('button', { class: 'btn plain', type: 'button', onclick: () => box.replaceChildren(addBtn()) }, 'Anuluj')))
    f.onsubmit = guard(async e => {
      e.preventDefault(); const v = new FormData(f); go1.disabled = true; go1.textContent = 'Sprawdzam połączenie'; bad.hidden = true
      try {
        const { warning } = await post('adguard', { url: v.get('url'), user: v.get('user'), password: v.get('password'), name: v.get('name'), insecure: v.has('insecure') })
        agNote = warning; toast('AdGuard podłączony'); setTimeout(() => view === 'zrodla' && go(false), 1500)
      } catch (e) { if (e.message === 'auth') throw e; bad.textContent = (e.message === 'Failed to fetch' ? 'Brak połączenia z serwerem' : e.message.replace(/^./, x => x.toUpperCase())) + '.'; bad.hidden = false
      } finally { go1.disabled = false; go1.textContent = 'Sprawdź i zapisz' }
    })
    box.replaceChildren(f); f.querySelector(c ? '[name=user]' : '[name=url]').focus({ preventScroll: true })
  }
  const addBtn = () => h('button', { class: 'btn', onclick: () => edit() }, 'Dodaj AdGuard')
  if (agNote) { warn.textContent = agNote; warn.hidden = false; agNote = '' }
  box.append(addBtn())
  return [h('h2', {}, 'AdGuard'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Nazwy stron zamiast adresów i kto o co pytał. Użyj tego samego loginu i hasła, co do panelu AdGuarda.'), warn,
    list.length ? h('ul', { class: 'kv', style: 'margin-bottom:12px' }, list.map(c => h('li', { style: 'align-items:center' }, h('span', {}, c.name || c.url.replace(/^https?:\/\//, ''), h('small', { class: 'soft', style: 'display:block;font-weight:400' }, [c.name && c.url, c.state, c.env && 'z pliku .env'].filter(Boolean).join(' · '))),
      c.env ? '' : h('span', { class: 'rowacts' }, h('button', { class: 'btn plain', onclick: () => edit(c) }, 'Zmień'), h('button', { class: 'btn plain', 'aria-label': 'Odłącz ' + (c.name || c.url), onclick: guard(async () => { if (!confirm(`Odłączyć ${c.name || c.url}?`)) return; await api('adguard?url=' + encodeURIComponent(c.url), { method: 'DELETE' }); toast('Odłączono'); go(false) }) }, 'Odłącz'))))) : '', box]
}
let agNote = ''
// Wspólny formularz: najpierw próba połączenia, potem zapis; błąd zostaje na ekranie.
function connectForm(fields, label, send, cancel) {
  const bad = h('p', { class: 'err', role: 'alert', hidden: true, style: 'grid-column:1/-1' }), b = h('button', { class: 'btn main' }, label)
  const f = h('form', { class: 'form' }, fields, bad, h('div', { class: 'acts' }, b, cancel && h('button', { class: 'btn plain', type: 'button', onclick: cancel }, 'Anuluj')))
  f.onsubmit = guard(async e => {
    e.preventDefault(); b.disabled = true; b.textContent = 'Sprawdzam'; bad.hidden = true
    try { await send(new FormData(f)); setTimeout(() => view === 'zrodla' && go(false), 1200) }
    catch (e) { if (e.message === 'auth') throw e; bad.textContent = (e.message === 'Failed to fetch' ? 'Brak połączenia z serwerem' : e.message.replace(/^./, x => x.toUpperCase())) + '.'; bad.hidden = false }
    finally { b.disabled = false; b.textContent = label }
  })
  return f
}
// Ustawienia z panelu mają pierwszeństwo; po odłączeniu wracają te z .env, jeśli są.
function settingBox(c, info, open, off) {
  const box = h('div', {}), idle = () => box.replaceChildren(h('div', { class: 'acts' }, h('button', { class: 'btn' + (c.from ? '' : ' main'), onclick: () => { box.replaceChildren(open(idle)); box.querySelector('input')?.focus({ preventScroll: true }) } }, c.from ? 'Zmień' : 'Podłącz'),
    c.from === 'panel' && h('button', { class: 'btn plain', onclick: guard(async () => { if (!confirm('Odłączyć?')) return; await off(); toast('Odłączono'); go(false) }) }, 'Odłącz')))
  idle()
  return [c.from ? h('p', { style: 'margin-bottom:12px;overflow-wrap:anywhere' }, h('b', {}, c.url.replace(/^https?:\/\//, '')), h('small', { class: 'soft', style: 'display:block' }, [info, c.from === 'env' && 'z pliku .env'].filter(Boolean).join(' · '))) : '', box]
}
const wide = { style: 'grid-column:1/-1' }
function unifiPanel(c) {
  return [h('h2', {}, 'UniFi'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Nazwy urządzeń i powiadomienia o nowych. Klucz API utworzysz w UniFi Network, w ustawieniach integracji.'),
    settingBox(c, c.state, cancel => connectForm([
      h('label', wide, 'Adres konsoli', h('input', { type: 'text', name: 'url', required: true, value: c.url, placeholder: 'https://192.168.1.1', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' })),
      h('label', wide, 'Klucz API', h('input', { type: 'password', name: 'key', autocomplete: 'new-password', placeholder: c.from ? 'Bez zmian' : '' })),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'insecure', checked: c.from ? !!c.insecure : true }), 'Zaakceptuj własny certyfikat konsoli')
    ], 'Sprawdź i zapisz', async v => { await post('config/unifi', { url: v.get('url'), key: v.get('key'), insecure: v.has('insecure') }); toast('UniFi podłączone') }, cancel), () => api('config/unifi', { method: 'DELETE' })),
    h('details', { style: 'margin-top:14px' }, h('summary', { style: 'cursor:pointer;font-weight:600' }, 'Co jeszcze włączyć w UniFi'), h('ol', { class: 'steps' },
      h('li', {}, `Logowania, zagrożenia i zapora: wysyłanie logów do serwera SIEM, adres ${location.hostname}, port 5514.`),
      h('li', {}, `Ruch całej sieci: NetFlow (IPFIX) w Settings, CyberSecure, Traffic Logging, adres ${location.hostname}, port 2055, wersja 10, próbkowanie wyłączone.`)))]
}
function ntfyPanel(c) {
  const off = c.report === 'off'
  return [h('h2', {}, 'Powiadomienia ntfy'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Alarmy i raport dzienny na telefon. Przy zapisie wyślę próbne powiadomienie.'),
    settingBox(c, off ? 'bez raportu dziennego' : `raport o ${c.report}`, cancel => connectForm([
      h('label', wide, 'Adres z tematem', h('input', { type: 'text', name: 'url', required: true, value: c.url, placeholder: 'https://ntfy.example.com/portier', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' })),
      h('label', wide, 'Token (jeśli ntfy wymaga logowania)', h('input', { type: 'password', name: 'token', autocomplete: 'new-password', placeholder: c.token ? 'Bez zmian' : '' })),
      c.token ? h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'drop' }), 'Usuń zapisany token') : '',
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'daily', checked: !off }), 'Wysyłaj raport dzienny'),
      h('label', {}, 'Godzina raportu', h('input', { type: 'time', name: 'report', value: off ? '08:00' : c.report }))
    ], 'Wyślij próbne i zapisz', async v => { await post('config/ntfy', { url: v.get('url'), token: v.get('token'), report: v.has('daily') ? v.get('report') : 'off', drop_token: v.has('drop') }); toast('Zapisano. Sprawdź telefon') }, cancel), () => api('config/ntfy', { method: 'DELETE' }))]
}
function tokenPanel(d) {
  const old = d.agents.filter(a => a.shared).map(a => a.name)
  return [h('h2', {}, 'Tokeny maszyn'), d.tokens.length ? h('ul', { class: 'kv', style: 'margin:12px 0' }, d.tokens.map(t => h('li', { style: 'align-items:center' }, h('span', {}, t.name, h('small', { class: 'soft', style: 'display:block;font-weight:400' }, t.last ? 'używany ' + when(t.last) : 'jeszcze nieużyty')),
    h('button', { class: 'btn plain', onclick: guard(async () => { if (!confirm(`Odebrać token maszynie ${t.name}? Przestanie wysyłać dane.`)) return; await api('tokens?name=' + encodeURIComponent(t.name), { method: 'DELETE' }); go(false) }) }, 'Odbierz')))) : h('p', { class: 'soft', style: 'margin:10px 0' }, 'Żadna maszyna nie ma jeszcze własnego tokenu.'),
  h('p', { class: 'soft', style: 'margin:10px 0' }, !d.shared ? 'Wspólny token jest wyłączony.' : old.length ? `Wspólnego tokenu używają jeszcze: ${old.join(', ')}. Daj im własne, potem go wyłącz.` : 'Wspólny token działa, ale nikt go nie używa. Możesz go wyłączyć.'),
  h('button', { class: 'btn', onclick: guard(async () => { if (d.shared && old.length && !confirm(`Te maszyny przestaną wysyłać dane: ${old.join(', ')}. Wyłączyć?`)) return; await post('shared', { on: !d.shared }); go(false) }) }, d.shared ? 'Wyłącz wspólny token' : 'Włącz wspólny token')]
}
function tilePanel(cmd) {
  const out = h('div', {}), url = location.origin
  const show = guard(async () => {
    const { key } = await api('tile')
    out.replaceChildren(cmd('Wklej do services.yaml', `- Portier:
    icon: ${url}/icon.svg
    href: ${url}
    description: Kto i po co się łączy
    widget:
      type: customapi
      url: ${url}/api/status
      refreshInterval: 30000
      headers:
        Authorization: Bearer ${key}
      mappings:
        - field: stan
          label: Stan
        - field: sprawy
          label: Do sprawdzenia
          format: number
        - field: atakuje
          label: Atakuje
          format: number
        - field: zalogowani
          label: Logowania
          format: number`, 'Klucz pokazuje tylko te liczby. Nie da się nim wejść do panelu.'),
      h('button', { class: 'btn plain', style: 'margin-top:8px', onclick: guard(async () => { await post('tile'); toast('Nowy klucz, stary już nie działa'); show() }) }, 'Zmień klucz'))
  })
  return [h('h2', {}, 'Kafelek na stronę domową'), h('p', { class: 'soft', style: 'margin:10px 0 14px' }, 'Stan Portiera obok reszty usług, dla strony zbudowanej na Homepage.'), h('button', { class: 'btn', onclick: show }, 'Pokaż konfigurację'), out]
}
async function viewSources(ok) {
  const [d, ags, cfg] = await Promise.all([api('sources'), admin() ? api('adguard') : [], admin() ? api('config') : null])
  if (!ok()) return
  const url = location.origin, now = Date.now()
  const cmd = (t, c, note) => h('div', { class: 'copy' }, h('h2', {}, t), h('p', { class: 'soft' }, note), h('pre', {}, c),
    h('div', {}, h('button', { class: 'btn', onclick: guard(async () => { if (!navigator.clipboard) throw new Error('Skopiuj ręcznie: kopiowanie wymaga HTTPS'); await navigator.clipboard.writeText(c); toast('Skopiowano') }) }, 'Kopiuj')))
  main.replaceChildren(head('Źródła', 'Skąd Portier wie, co się dzieje. Nierozpoznane linie też tu widać, żeby nic nie ginęło po cichu.'),
    h('section', { class: 'panel' }, d.agents.length ? table([
      { t: 'Maszyna', f: a => h('b', {}, a.name) }, { t: 'Rodzaj', f: a => ({ linux: 'Linux', windows: 'Windows', syslog: 'Syslog', api: 'API', netflow: 'NetFlow', adguard: 'AdGuard' })[a.os] || a.os }, { t: 'Stan', f: a => a.os === 'syslog' ? 'Wysyła, gdy coś się dzieje' : a.os === 'netflow' && now - a.last < 600000 ? 'Działa' : now - a.last < 60000 ? 'Działa' : h('b', {}, 'Milczy') }, { t: 'Ostatnio', f: a => when(a.last) },
      { t: '', f: a => admin() && now - a.last > 60000 && h('button', { class: 'btn plain', 'aria-label': 'Usuń ' + a.name, onclick: guard(async () => { await api('agents?name=' + encodeURIComponent(a.name), { method: 'DELETE' }); toast('Usunięto: ' + a.name); go(false) }) }, 'Usuń') }
    ], d.agents) : empty('Żadna maszyna jeszcze się nie zgłosiła. Dodaj pierwszą poniżej.')),
    d.sources.length ? h('section', { class: 'panel', style: 'margin-top:18px' }, table([
      { t: 'Źródło', f: x => h('span', { class: 'cellname' }, h('b', {}, x.name), h('small', {}, x.agent)) }, { t: 'Rozpoznane jako', f: x => x.format || 'Nic o dostępie' }, { t: 'Linie', r: 1, l: 'linie', f: x => nf.format(x.lines) }, { t: 'Zdarzenia', r: 1, l: 'zdarzenia', f: x => nf.format(x.events) },
      { t: 'Nierozpoznane', f: x => x.lines > x.known ? h('details', {}, h('summary', {}, nf.format(x.lines - x.known) + ', pokaż przykład'), h('pre', {}, x.sample)) : '' }, { t: 'Ostatnio', f: x => when(x.last) }
    ], d.sources)) : '',
    admin() ? h('div', { class: 'two' },
      h('section', { class: 'panel pad' }, addMachine(d, cmd)),
      h('section', { class: 'panel pad' }, tokenPanel(d)),
      h('section', { class: 'panel pad' }, unifiPanel(cfg.unifi)),
      h('section', { class: 'panel pad' }, ntfyPanel(cfg.ntfy)),
      h('section', { class: 'panel pad' }, adguardPanel(ags)),
      h('section', { class: 'panel pad' }, h('h2', {}, 'Cokolwiek innego'), h('p', { class: 'soft', style: 'margin-top:10px' }, `Router, NAS, drukarka: skieruj syslog na ${location.hostname}, port 5514 (UDP lub TCP). Portier poszuka w nim adresów, kont i wyników logowania.`)),
      h('section', { class: 'panel pad' }, h('h2', {}, 'Kopia zapasowa'), h('p', { class: 'soft', style: 'margin:10px 0 14px' }, 'Ustawienia to konta, tokeny, urządzenia i oceny adresów. Trzymaj plik w bezpiecznym miejscu, bo zawiera dane do logowania.'), h('div', { class: 'acts' }, h('a', { class: 'btn main', href: 'api/backup' }, 'Pobierz ustawienia'), h('a', { class: 'btn', href: 'api/backup?full=1' }, 'Pobierz wszystko z historią'))),
      h('section', { class: 'panel pad' }, tilePanel(cmd))) : h('p', { class: 'empty' }, 'Nowe maszyny może dodać admin.'))
  onLive = null
}

const openReport = guard(async () => {
  const { report, ntfy, at } = await api('report'), dr = $('#drawer')
  if (dr.hidden) { back = document.activeElement; history.pushState({ d: 1 }, '') }
  cur = ''
  dr.replaceChildren(h('div', { class: 'd-head' }, h('h1', {}, report.title.replace('Portier: ', '').replace(/^./, c => c.toUpperCase())), h('button', { class: 'icon-btn', 'aria-label': 'Zamknij', onclick: () => history.back() }, icon('close'))),
    h('p', { class: 'soft', style: 'margin-top:8px' }, 'Ostatnie 24 godziny.'), h('div', { class: 'story' }, report.lines.map(l => h('p', {}, l))),
    h('p', { class: 'soft' }, !ntfy ? 'Żeby dostawać raport na telefon, podłącz ntfy w zakładce Źródła.' : at === 'off' ? 'Codzienne wysyłanie jest wyłączone.' : `Codziennie o ${at} trafia na ntfy.`),
    ntfy && admin() ? h('p', { style: 'margin-top:14px' }, h('button', { class: 'btn main', onclick: guard(async () => { await post('report'); toast('Wysłano na ntfy') }) }, 'Wyślij teraz')) : '')
  dr.hidden = $('#shade').hidden = false; document.body.style.overflow = 'hidden'; dr.scrollTop = 0; dr.focus()
})

/* ---------- Szczegóły adresu ---------- */
let cur = '', back = null
const openIP = guard(async ip => {
  const dr = $('#drawer')
  if (dr.hidden) { back = document.activeElement; history.pushState({ d: 1 }, '') }
  cur = ip; await paintIP(); dr.hidden = $('#shade').hidden = false
  document.body.style.overflow = 'hidden'; dr.scrollTop = 0; dr.focus()
})
async function paintIP() {
  const ip = cur, [d, t, book, dns] = await Promise.all([api('ip?ip=' + encodeURIComponent(ip)), api(`timeline?h=${hrs}&ip=${encodeURIComponent(ip)}`), api('addresses'), admin() ? api(`dns?h=${hrs}&ip=${encodeURIComponent(ip)}`) : []])
  if (cur !== ip) return
  const i = d.info, saved = book.find(b => b.ip === ip)
  const again = async () => { await paintIP(); go(false) }
  const kv = (l, f) => h('ul', { class: 'kv' }, l.map(f))
  const res = x => [x.ok ? `udane ${nf.format(x.ok)}` : '', x.fail ? `nieudane ${nf.format(x.fail)}` : ''].filter(Boolean).join(', ') || 'wynik nieznany'
  $('#drawer').replaceChildren(...kids([
    h('div', { class: 'd-head' }, h('div', {}, h('h1', {}, i.name || i.ip), i.name ? h('p', { class: 'ip' }, i.ip) : ''), h('button', { class: 'icon-btn', 'aria-label': 'Zamknij', onclick: () => history.back() }, icon('close'))),
    h('div', { class: 'story' }, d.story.map(x => h('p', {}, x)), d.domain ? h('p', {}, 'Nazwa widziana w sieci: ' + d.domain + '.') : null, d.moved[0] + d.moved[1] ? h('p', {}, `Przesłane dane: odebrał ${size(d.moved[0])}, wysłał ${size(d.moved[1])}.`) : null),
    h('div', { class: 'meter' }, vlabel(i.verdict), h('i', { 'aria-hidden': 'true' }, h('u', { style: `width:${i.score}%;background:${color(i.manual ? 'normal' : i.verdict)}` })), h('span', { class: 'soft num' }, i.manual ? `Ustawione ręcznie, Portier dałby ${i.score}/100` : `Zagrożenie ${i.score}/100`)),
    admin() && h('div', { class: 'panel pad' }, h('h2', { style: 'margin-bottom:12px' }, saved ? 'Twoje oznaczenie' : 'Kto to jest?'), addrForm(saved ? { ...saved, saved: true } : { ip, name: i.name && !i.name.startsWith('Sieć lokalna') ? i.name : '', trusted: i.verdict === 'known', rating: i.manual && i.verdict !== 'known' ? i.verdict : '' }, false, again)),
    t.lanes.length ? h('section', {}, h('h2', {}, 'Kiedy'), h('div', { class: 'panel' }, soloLane(t))) : '',
    d.conns.length ? h('section', {}, h('h2', {}, 'Podłączony teraz'), kv(d.conns, c => h('li', {}, h('span', {}, `${c.dir === 'in' ? 'Do' : 'Z'}: ${c.container || c.proc || 'nieznany program'} na ${c.agent}`), h('span', {}, `port ${c.port}`)))) : '',
    d.users.length ? h('section', {}, h('h2', {}, 'Konta'), kv(d.users, u => h('li', {}, h('span', {}, u.name), h('span', {}, res(u))))) : '',
    d.codes.length ? h('section', {}, h('h2', {}, 'Co odpowiedział serwer'), kv(d.codes, c => h('li', {}, h('span', {}, codeChip(c.code), ' ', c.text), h('span', {}, `${nf.format(c.n)}×`)))) : '',
    d.sites.length ? h('section', {}, h('h2', {}, 'Czego chciał od stron'), kv(d.sites, x => h('li', {}, h('span', {}, x.name), h('span', {}, `${nf.format(x.n)} żądań, odrzucone ${nf.format(x.fail)}`)))) : '',
    dns.length ? h('section', {}, h('h2', {}, 'O jakie strony pytał'), kv(dns.slice(0, 20), x => h('li', {}, h('span', {}, x.domain), h('span', {}, `${nf.format(x.n)}×${x.blocked ? `, zablokowane ${nf.format(x.blocked)}` : ''}`)))) : '',
    h('section', {}, h('h2', {}, 'Historia'), d.events.length ? merge(d.events).slice(0, 120).map(e => h('details', { class: 'raw' }, h('summary', {}, h('span', {}, e.code ? [codeChip(e.status, e.code), ' '] : null, e.text, e.times > 1 ? ` ×${e.times}` : ''), h('time', {}, when(e.ts))), h('pre', {}, [e.path && `${e.method} ${e.path} → ${e.status}${e.code ? ` (${e.code})` : ''}`, e.ua && 'Program: ' + e.ua, `Maszyna: ${e.agent} · ${e.source}`, e.raw].filter(Boolean).join('\n')))) : h('p', { class: 'soft' }, 'Brak zdarzeń.'))]))
}
function soloLane(t) { const l = lanes(t, 1); const w = l.querySelector('.who'); if (w) { w.remove(); l.querySelector('.lane').style.gridTemplateColumns = l.querySelector('.axis').style.gridTemplateColumns = 'minmax(0,1fr)'; l.querySelector('.axis>i').remove() } return l }
function closeIP() { if ($('#drawer').hidden) return; $('#drawer').hidden = $('#shade').hidden = true; cur = ''; document.body.style.overflow = ''; tip.hidden = true; if (back?.isConnected) back.focus({ preventScroll: true }) }
addEventListener('popstate', closeIP)
$('#shade').onclick = () => history.back()
$('#drawer').addEventListener('keydown', e => {
  if (e.key === 'Escape') history.back()
  if (e.key !== 'Tab') return
  const f = [...$('#drawer').querySelectorAll('button,input,summary,a')], a = f[0], z = f[f.length - 1]
  if (e.shiftKey && (document.activeElement === a || document.activeElement === $('#drawer'))) { e.preventDefault(); z.focus() }
  else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus() }
})

/* ---------- Start ---------- */
let es, me = {}, installer = null
addEventListener('beforeinstallprompt', e => { e.preventDefault(); installer = e })
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {})
const admin = () => me.role === 'admin'
const ROLE = { admin: 'Admin', podglad: 'Podgląd' }
const WHY = { rola: 'To konto nie ma dostępu do Portiera. Poproś admina o rolę w Keycloak.', niedostepny: 'Keycloak teraz nie odpowiada. Zaloguj się kontem lokalnym.', sso: 'Logowanie przez Keycloak się nie udało. Spróbuj jeszcze raz.' }
const field = (t, a) => h('label', {}, t, h('input', { required: true, ...a }))
const post = (path, body, method = 'POST') => api(path, { method, body: JSON.stringify(body || {}) })
function gate(...kids) { // ekran przed wejściem do panelu
  es?.close(); es = null; seq++; closeIP(); $('#top').hidden = true
  main.replaceChildren(h('div', { class: 'login' }, h('img', { src: 'icon.svg', alt: '' }), h('h1', {}, 'Portier'), kids))
  main.querySelector('input')?.focus()
}
async function showLogin() {
  if (main.querySelector('.login form[data-in]')) return
  const why = location.hash.startsWith('#blad=') ? WHY[location.hash.slice(6)] : ''
  if (why) history.replaceState(null, '', '#teraz')
  const err = h('p', { class: 'err', hidden: !why, role: 'alert' }, why)
  const code = h('input', { name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, type: 'text' })
  const codeL = h('label', { hidden: true }, 'Kod z aplikacji', code)
  const f = h('form', { class: 'stackform', 'data-in': true }, field('Login', { type: 'text', name: 'user', autocomplete: 'username', autocapitalize: 'off' }), field('Hasło', { type: 'password', name: 'password', autocomplete: 'current-password' }), codeL, err, h('button', { class: 'btn main' }, 'Zaloguj'))
  f.onsubmit = async e => {
    e.preventDefault()
    const r = await fetch('api/login', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(f))) }).catch(() => null)
    if (r?.ok) {
      const { need } = await r.json()
      if (need !== 'code') return start()
      codeL.hidden = false; err.hidden = true; code.required = true; code.focus(); return
    }
    err.textContent = !r ? 'Brak połączenia z serwerem.' : r.status === 429 ? 'Za dużo prób. Odczekaj minutę.' : codeL.hidden ? 'Zły login lub hasło.' : 'Zły login, hasło lub kod. Każdy kod działa tylko raz.'
    err.hidden = false; code.value = ''
  }
  gate(f)
  const o = await fetch('api/options').then(r => r.json()).catch(() => ({}))
  if (o.sso && f.isConnected) f.before(h('a', { class: 'btn', href: 'auth/start', style: 'text-align:center;text-decoration:none' }, 'Zaloguj przez Keycloak'), h('p', { class: 'soft', style: 'text-align:center' }, 'albo kontem lokalnym'))
}
async function mfaForm(done) {
  const d = await post('mfa/start')
  const f = h('form', { class: 'stackform' }, h('p', {}, 'Zeskanuj kod w aplikacji uwierzytelniającej, np. Aegis, Google Authenticator lub Bitwarden.'),
    h('img', { class: 'qr', src: d.qr, alt: 'Kod QR do konfiguracji MFA', width: 220, height: 220 }), h('details', {}, h('summary', {}, 'Nie mogę zeskanować'), h('pre', {}, d.secret)),
    field('Kod z aplikacji', { type: 'text', name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7 }), h('button', { class: 'btn main' }, 'Włącz MFA'))
  f.onsubmit = guard(async e => { e.preventDefault(); await post('mfa/enable', { code: new FormData(f).get('code') }); toast('MFA włączone'); done() })
  return f
}
const logout = guard(async () => { await post('logout'); closeAll(); showLogin() })
function closeAll() { $('#drawer').hidden = $('#shade').hidden = true; cur = ''; document.body.style.overflow = '' }

const openMe = guard(async () => {
  const dr = $('#drawer')
  me = await api('me')
  const users = admin() ? await api('users') : []
  const again = () => openMe()
  const pw = h('form', { class: 'form' }, field('Obecne hasło', { type: 'password', name: 'old', autocomplete: 'current-password' }), field('Nowe hasło (min. 10 znaków)', { type: 'password', name: 'new', minlength: 10, autocomplete: 'new-password' }), h('div', { class: 'acts' }, h('button', { class: 'btn' }, 'Zmień hasło')))
  pw.onsubmit = guard(async e => { e.preventDefault(); await post('password', Object.fromEntries(new FormData(pw))); pw.reset(); toast('Hasło zmienione') })
  const nu = h('form', { class: 'form' }, field('Login', { type: 'text', name: 'name', autocapitalize: 'off', autocomplete: 'off' }), field('Hasło na start (min. 10 znaków)', { type: 'text', name: 'password', minlength: 10, autocomplete: 'off' }),
    h('label', {}, 'Rola', h('select', { name: 'role' }, h('option', { value: 'podglad' }, 'Podgląd: tylko patrzy'), h('option', { value: 'admin' }, 'Admin: może wszystko'))), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Dodaj konto')))
  nu.onsubmit = guard(async e => { e.preventDefault(); await post('users', Object.fromEntries(new FormData(nu))); toast('Konto dodane'); again() })
  const act = (name, action, value, ask) => guard(async () => { if (ask && !confirm(ask)) return; await post('users', { name, action, value }, 'PATCH'); if (name === me.name && !me.sso) { closeAll(); return showLogin() } toast('Zapisano'); again() })
  const mfaBox = h('div', {})
  if (dr.hidden) { back = document.activeElement; history.pushState({ d: 1 }, '') }
  cur = ''
  dr.replaceChildren(
    h('div', { class: 'd-head' }, h('div', {}, h('h1', {}, me.name), h('p', { class: 'ip' }, `${ROLE[me.role]}${me.sso ? ', logowanie przez Keycloak' : ''}`)), h('button', { class: 'icon-btn', 'aria-label': 'Zamknij', onclick: () => history.back() }, icon('close'))),
    h('p', { style: 'margin-top:14px;display:flex;gap:8px;flex-wrap:wrap' }, installer && h('button', { class: 'btn main', onclick: guard(async () => { await installer.prompt(); installer = null; openMe() }) }, 'Zainstaluj aplikację'), h('button', { class: 'btn', onclick: logout }, 'Wyloguj')),
    me.sso ? '' : h('section', {}, h('h2', {}, 'MFA'), me.mfa ? h('p', { class: 'soft' }, 'Włączone. Nowy telefon? Poproś admina o wyzerowanie MFA.') : mfaBox),
    me.sso ? '' : h('section', {}, h('h2', {}, 'Hasło'), h('div', { class: 'panel pad' }, pw)),
    admin() ? h('section', {}, h('h2', {}, 'Konta lokalne'), h('div', { class: 'panel' }, h('ul', { class: 'list users' }, users.map(u => h('li', {}, h('div', {}, h('b', {}, u.name), h('small', {}, u.mfa ? 'MFA włączone' : 'Bez MFA')),
      h('select', { 'aria-label': 'Rola konta ' + u.name, onchange: async e => { await act(u.name, 'role', e.target.value)(); if (!dr.hidden) again() } }, Object.entries(ROLE).map(([k, n]) => h('option', { value: k, selected: k === u.role }, n))),
      u.mfa ? h('button', { class: 'btn plain', onclick: act(u.name, 'mfa', '', `Wyzerować MFA konta ${u.name}? Ustawi je od nowa przy logowaniu.`) }, 'Wyzeruj MFA') : '',
      h('button', { class: 'btn plain', onclick: act(u.name, 'delete', '', `Usunąć konto ${u.name}?`) }, 'Usuń')))))) : '',
    admin() ? h('section', {}, h('h2', {}, 'Nowe konto'), h('div', { class: 'panel pad' }, nu)) : '')
  if (!me.mfa && !me.sso) mfaBox.append(h('button', { class: 'btn main', onclick: guard(async () => mfaBox.replaceChildren(await mfaForm(again))) }, 'Włącz MFA'))
  dr.hidden = $('#shade').hidden = false; document.body.style.overflow = 'hidden'; dr.focus()
})
function connect() {
  es?.close(); es = new EventSource('api/stream')
  const l = $('#live')
  es.onopen = () => { l.className = 'live on'; l.textContent = 'Na żywo' }
  es.onerror = () => { l.className = 'live off'; l.textContent = 'Brak łączności'; if (es.readyState === 2) { setTimeout(() => api('state').then(connect).catch(() => { if (es) setTimeout(connect, 5000) }), 3000) } }
  es.onmessage = e => { const m = JSON.parse(e.data); m.events ||= []; onLive?.(m) }
}
async function start() {
  try { me = await api('me') } catch (e) { if (e.message !== 'auth') gate(h('p', { class: 'soft' }, 'Nie mogę połączyć się z serwerem. Sprawdź, czy masz sieć lub VPN do domu.'), h('button', { class: 'btn main', onclick: start }, 'Spróbuj ponownie')); return }
  if (me.setup) return guard(async () => gate(h('p', { class: 'soft' }, 'Jeszcze jedno zabezpieczenie: kod z telefonu przy logowaniu.'), await mfaForm(start)))()
  main.replaceChildren(); $('#me').textContent = me.name
  $('#top').hidden = false; view = ''
  await go(); if (!$('#top').hidden) connect()
}
$('#nav').append(...VIEWS.map(([id, n, ic]) => h('a', { href: '#' + id }, icon(ic), n)))
$('#me').onclick = openMe
$('#range').onchange = e => { hrs = +e.target.value; go(false) }
addEventListener('hashchange', () => go())
document.addEventListener('visibilitychange', () => { if (!document.hidden && !$('#top').hidden) go(false) })
start()
