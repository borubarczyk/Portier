// Wspólne klocki panelu. Dane z logów piszą obcy ludzie, więc wszystko trafia
// do strony przez textContent, nigdy przez innerHTML.
import { T, raw, named, LOC, lang, setLang, ATTRS } from './tlumacz.js'
export { T, raw, named, LOC, lang }
export const $ = s => document.querySelector(s)
const NS = 'http://www.w3.org/2000/svg'
function fill(el, attrs, kids) {
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue
    if (k.startsWith('on')) el.addEventListener(k.slice(2), v)
    else el.setAttribute(k, v === true ? '' : ATTRS.includes(k) ? T(v) : v)
  }
  el.append(...VERBATIM.has(el.localName) ? flat(kids) : flat(kids).map(T))
  return el
}
// Wpisy z logów i polecenia do skopiowania zostają dosłowne.
const VERBATIM = new Set(['pre', 'textarea'])
const flat = k => k.flat(4).filter(x => x !== null && x !== undefined && x !== false && x !== '')
export const kids = flat
export const h = (t, a, ...k) => fill(document.createElement(t), a, k)
export const s = (t, a, ...k) => fill(document.createElementNS(NS, t), a, k)

// Stan wspólny dla modułów; funkcje wpisuje app.js, żeby uniknąć zapętlonych importów.
export const st = { me: {}, view: '', live: null, installer: null }
export const app = {}
export const admin = () => st.me.role === 'admin'
export const main = $('#main')
export const narrow = () => innerWidth < 900

export const VERDICT = { known: 'Znany', normal: 'Zwykły', watch: 'Podejrzany', attack: 'Atakuje' }
export const ORDER = { attack: 0, watch: 1, normal: 2, known: 3 }
export const color = v => `var(--${VERDICT[v] ? v : 'normal'})`
// Kształt mówi to samo co kolor, żeby dało się odróżnić bez kolorów.
export function markPath(v, r) {
  if (v === 'attack') return `M0 ${-r}L${r} 0L0 ${r}L${-r} 0Z`
  if (v === 'watch') return `M0 ${-r}L${r} ${r * .8}L${-r} ${r * .8}Z`
  if (v === 'known') return `M${-r * .85} ${-r * .85}H${r * .85}V${r * .85}H${-r * .85}Z`
  return `M${-r} 0A${r} ${r} 0 1 0 ${r} 0A${r} ${r} 0 1 0 ${-r} 0Z`
}
export const mark = v => s('svg', { class: 'mk', viewBox: '-6 -6 12 12', 'aria-hidden': 'true' }, s('path', { d: markPath(v, 5.2), fill: color(v) }))
export const vlabel = v => h('span', { class: 'v' }, mark(v), VERDICT[v] || VERDICT.normal)
export const SEV = ['Zwykłe', 'Warte uwagi', 'Ostrzeżenie', 'Krytyczne']
// Pilność alarmu: co sprawdzić najpierw.
export const URG = { 3: ['s3', 'Pilne'], 2: ['s2', 'Ważne'], 1: ['s1', 'Może poczekać'] }
export const urg = n => h('span', { class: 'v' }, h('i', { class: 'sev ' + URG[n][0], 'aria-hidden': 'true' }), n === 3 ? h('b', {}, URG[n][1]) : URG[n][1])
export const sev = n => h('span', { class: 'v' }, h('i', { class: 'sev s' + n, 'aria-hidden': 'true' }), SEV[n])

const ICON = {
  close: 'M6 6l12 12M18 6L6 18', back: 'M14 6l-6 6 6 6', filter: 'M4 6h16M7 12h10M10 18h4', more: 'M5 12h.01M12 12h.01M19 12h.01', plus: 'M12 5v14M5 12h14', minus: 'M5 12h14', fit: 'M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5', search: 'M10.5 17a6.5 6.5 0 1 0 0-13 6.5 6.5 0 0 0 0 13M15.5 15.5L20 20',
  przeglad: 'M4 4h7v7H4zM13 4h7v4h-7zM13 10h7v10h-7zM4 13h7v7H4z', zdarzenia: 'M4 6h16M4 12h16M4 18h10', alarmy: 'M12 4L2.8 19.5h18.4zM12 10v4.5M12 17v.01', ruch: 'M4 8h13l-3.5-3.5M20 16H7l3.5 3.5'
}
export const icon = n => s('svg', { class: 'ic', viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true' }, s('path', { d: ICON[n] }))

const regions = new Intl.DisplayNames([LOC], { type: 'region' })
export const country = cc => { try { return cc && cc.length === 2 ? regions.of(cc) : '' } catch { return '' } }
export const nf = new Intl.NumberFormat(LOC)
export const place = g => g ? [g.city, country(g.cc)].filter(Boolean).join(', ') : ''
export const p2 = n => String(n).padStart(2, '0')
const months = new Intl.DateTimeFormat('en-US', { month: 'short', day: 'numeric' })
export const day = d => lang === 'pl' ? `${d.getDate()}.${p2(d.getMonth() + 1)}` : months.format(d)
export const clock = t => { const d = new Date(t); return `${p2(d.getHours())}:${p2(d.getMinutes())}:${p2(d.getSeconds())}` }
export function when(t) {
  if (!t) return ''
  const d = new Date(t), n = new Date(), a = (n - d) / 1000
  if (a < 45) return 'przed chwilą'
  if (a < 3600) return `${Math.max(1, Math.round(a / 60))} min temu`
  const hm = `${p2(d.getHours())}:${p2(d.getMinutes())}`
  if (d.toDateString() === n.toDateString()) return `dziś ${hm}`
  if (d.toDateString() === new Date(n - 864e5).toDateString()) return `wczoraj ${hm}`
  return `${day(d)} ${hm}`
}
export const exact = t => t ? new Date(t).toLocaleString(LOC, { dateStyle: 'medium', timeStyle: 'medium', hourCycle: 'h23' }) : ''
export function span(ms) {
  const s = Math.round(ms / 1000), m = Math.floor(s / 60), h = Math.floor(m / 60), d = Math.floor(h / 24)
  if (s < 4) return 'kilka sekund'
  if (m < 1) return `${s} s`
  if (h < 1) return m < 10 && s % 60 ? `${m} min ${s % 60} s` : `${m} min`
  if (lang === 'en') return d < 1 ? `${h} h ${m % 60} min` : `${d} ${d === 1 ? 'day' : 'days'} ${h % 24} h`
  return d < 1 ? `${h} godz. ${m % 60} min` : `${d} ${d === 1 ? 'dzień' : 'dni'} ${h % 24} godz.`
}
export const stamp = t => new Date(t).toDateString() === new Date().toDateString() ? clock(t) : when(t)
const units = (u, d) => b => { let i = 0; while (b >= 1000 && i < u.length - 1) { b /= 1000; i++ } return `${b.toLocaleString(LOC, { maximumFractionDigits: b < d && i ? 1 : 0 })} ${u[i]}` }
export const size = units(['B', 'kB', 'MB', 'GB', 'TB'], 10), rate = units(['b/s', 'kb/s', 'Mb/s', 'Gb/s'], 10)
export const codeChip = (c, t) => h('span', { class: 'code', title: t || null }, h('i', { class: 'c' + Math.floor(c / 100), 'aria-hidden': 'true' }), String(c))
export const cap = t => t ? t[0].toUpperCase() + t.slice(1) : ''

// Serwer przedłuża sesję tylko po działaniu człowieka, a nie przez odświeżanie w tle.
let human = Date.now(), told = 0
for (const n of ['pointerdown', 'keydown', 'wheel', 'touchmove']) addEventListener(n, () => { human = Date.now() }, { passive: true, capture: true })
setInterval(() => { if (human > told && document.body.classList.contains('in')) api('me').catch(() => {}) }, 60000)
export async function api(path, opt = {}) {
  const headers = opt.method ? { 'Content-Type': 'application/json' } : {}
  if (human > told) { told = Date.now(); headers['X-Portier-Czlowiek'] = '1' }
  const r = await fetch('api/' + path, { ...opt, headers })
  if (r.status === 401) { app.showLogin(); throw new Error('auth') }
  const d = await r.json()
  if (!r.ok) throw new Error(d.error || 'Coś poszło nie tak')
  return d
}
export const post = (path, body, method = 'POST') => api(path, { method, body: JSON.stringify(body || {}) })
let toastT
export function toast(m) { const t = $('#toast'); t.textContent = T(m); t.hidden = false; clearTimeout(toastT); toastT = setTimeout(() => t.hidden = true, 3500) }
export const guard = f => async (...a) => { try { await f(...a) } catch (e) { if (e.message !== 'auth') toast(e.message === 'Failed to fetch' ? 'Brak połączenia z serwerem' : cap(e.message)) } }

/* dymek */
export const tip = $('#tip')
export function tipAt(x, y, ...nodes) {
  tip.replaceChildren(...kids(nodes)); tip.hidden = false
  const b = tip.getBoundingClientRect()
  tip.style.left = Math.max(8, Math.min(innerWidth - b.width - 8, x + 14)) + 'px'
  tip.style.top = (y + b.height + 22 > innerHeight ? y - b.height - 12 : y + 16) + 'px'
}
export function tipOn(el, make) {
  el.addEventListener('pointermove', e => tipAt(e.clientX, e.clientY, make()))
  el.addEventListener('focus', () => { const b = el.getBoundingClientRect(); tipAt(b.right, b.top, make()) })
  for (const n of ['pointerleave', 'blur']) el.addEventListener(n, () => tip.hidden = true)
  return el
}

/* układ */
export const empty = (t, ...k) => h('div', { class: 'empty' }, h('p', {}, t), k)
// Nagłówek sekcji: węzeł i linia. Prawa strona to przyciski albo liczba.
export const sec = (title, ...right) => h('div', { class: 'sec' }, h('h2', {}, title), h('i', { class: 'wire', 'aria-hidden': 'true' }), right.length ? h('div', { class: 'sec-r' }, right) : null)
export const panel = (title, right, ...body) => hoist(h('section', { class: 'panel' }, title ? sec(title, ...[right].flat().filter(Boolean)) : null, body))
export const head = (t, sub, ...right) => h('div', { class: 'page-head' }, h('div', {}, h('h1', {}, t), sub ? h('p', {}, sub) : null), right.length ? h('div', { class: 'acts' }, right) : null)
export const seg = (cur, opts, set, label) => h('div', { class: 'seg', role: 'group', 'aria-label': label || null }, opts.map(([k, n]) => h('button', { type: 'button', 'aria-pressed': String(cur === k), onclick: () => set(k) }, n)))
// Nazwy języków zawsze we własnym języku.
export const langPick = () => h('div', { class: 'seg langs', role: 'group', 'aria-label': 'Język' }, [['pl', 'Polski'], ['en', 'English']].map(([k, n]) => h('button', { type: 'button', lang: k, 'aria-pressed': String(lang === k), onclick: () => lang === k || setLang(k) }, raw(n))))
export const btn = (t, f, cls = '') => h('button', { type: 'button', class: 'btn ' + cls, onclick: f }, t)
export const two = (a, b) => h('span', { class: 'cellname' }, h('b', {}, a), b ? h('small', { class: 'num' }, b) : null)

// Tabela: sortowanie po kliknięciu nagłówka, cały wiersz otwiera szczegóły.
// Kolumna: t tytuł, f treść, s wartość do sortowania, r do prawej, l etykieta na telefonie.
const sorts = new Map()
// Nazwy plików eksportu. Tabela spoza tej listy nie ma przycisku.
const FILES = { ev: 'zdarzenia', al: 'alarmy', ips: 'adresy', req: 'zadania-www', sites: 'strony', acc: 'logowania', conn: 'polaczenia', p2p: 'torrent', p2pg: 'programy-torrent', flow: 'ruch', use: 'zuzycie-danych', dns: 'zapytania-dns', dev: 'urzadzenia', ag: 'maszyny', src: 'zrodla', ports: 'otwarte-porty', pgone: 'zamkniete-porty', certs: 'certyfikaty', good: 'udane-logowania', bad: 'nieudane-logowania', blk: 'blokady', blklog: 'zmiany-blokad', sesje: 'sesje', dziennik: 'dziennik-dzialan', book: 'ksiazka-adresowa' }
const p4 = t => { const d = new Date(t); return `${d.getFullYear()}-${p2(d.getMonth() + 1)}-${p2(d.getDate())} ${clock(t)}` }
// Komórka do pliku: liczba, data albo tekst.
function cellValue(c, r) {
  const v = c.n ? null : (c.x || c.s)?.(r) // x: wartość do pliku, gdy na ekranie jest skrót; n: sortuje się po czasie, ale to nie data
  if (typeof v === 'number' && v > 1e12 && v < 1e14) return new Date(v)
  if (c.x) return typeof v === 'number' ? v : T(v ?? '')
  const n = h('span', {}, c.f(r))
  for (const x of n.querySelectorAll('.cellname,.score')) x.replaceWith([...x.children].map(y => y.textContent.trim()).filter(Boolean).join(' · '))
  const t = n.textContent.replace(/[\s\u00a0\u202f]+/g, ' ').trim()
  return typeof v === 'number' && t.replace(/[ ,.]/g, '') === String(v) ? v : t
}
async function download(id, cols, rows) {
  const { xlsx } = await import('./xlsx.js'), use = cols.filter(c => c.t)
  const file = await xlsx(`Portier ${FILES[id]}`, use.map(c => T(c.t)), rows.map(r => use.map(c => cellValue(c, r))))
  const a = h('a', { href: URL.createObjectURL(file), download: `portier-${FILES[id]}-${p4(Date.now()).slice(0, 16).replace(' ', '-').replace(':', '')}.xlsx` })
  document.body.append(a); a.click(); a.remove(); setTimeout(() => URL.revokeObjectURL(a.href), 60000)
  toast(`Zapisano wierszy: ${nf.format(rows.length)}`)
}
// Przenosi „Eksport XLSX” do linii tytułu albo filtrów, żeby nie zajmował osobnego wiersza.
export function hoist(box) {
  const t = box.querySelector('.tbl'), save = t?.save, sec = box.querySelector('.sec'), row = box.querySelector('.tools-row')
  if (!save || save.closest('.sec,.tools-row')) return box
  if (sec) { let r = sec.querySelector('.sec-r'); if (!r) sec.append(r = h('div', { class: 'sec-r' })); r.append(save) } else if (row) { save.classList.toggle('end', !row.querySelector('.end')); row.append(save) } else return box
  t.querySelector('.tbl-x')?.remove()
  return box
}
// opt: all pobiera komplet z serwera, gdy lista pokazuje tylko część; extra to
// kolumny, które trafiają tylko do pliku.
export function table(id, cols, rows, open, step = 100, opt = {}) {
  let max = step, list = rows
  const box = h('div', { class: 'tbl' })
  const save = box.save = FILES[id] && rows.length && opt.file !== false ? btn('Eksport XLSX', guard(async () => {
    save.disabled = true
    try { await download(id, [...cols, ...(opt.extra || [])], opt.all ? await opt.all() : list) } finally { save.disabled = false }
  }), 'plain sm') : null
  const paint = () => {
    const so = sorts.get(id), c = so && cols[so.i]
    const val = c && (c.s || c.f); list = c ? [...rows].sort((a, b) => { const x = val(a), y = val(b); return (typeof x === 'number' && typeof y === 'number' ? x - y : String(T(x) ?? '').localeCompare(String(T(y) ?? ''), LOC, { numeric: true })) * so.d }) : rows
    box.replaceChildren(...(save && !save.closest('.sec,.tools-row') ? [h('div', { class: 'tbl-x' }, save)] : []), h('div', { class: 'scroll' }, h('table', {}, h('thead', {}, h('tr', {}, cols.map((c, i) => {
      const on = so?.i === i, can = c.s || c.r
      return h('th', { class: c.r ? 'r' : null, scope: 'col', 'aria-sort': on ? (so.d > 0 ? 'ascending' : 'descending') : null }, can ? h('button', { type: 'button', onclick: () => { sorts.set(id, { i, d: on ? -so.d : (c.r ? -1 : 1) }); paint() } }, c.t, h('i', { class: 'arr' + (on ? so.d > 0 ? ' up' : ' dn' : ''), 'aria-hidden': 'true' })) : c.t)
    }))), h('tbody', {}, list.slice(0, max).map(r => h('tr', { class: open ? 'go' : null, tabindex: open ? 0 : null, onclick: open ? e => { if (!e.target.closest('button,a,summary,select') && !String(getSelection())) open(r) } : null, onkeydown: open ? e => { if (e.key === 'Enter' && e.target === e.currentTarget) open(r) } : null },
      cols.map(c => { const v = c.f(r); const td = h('td', { class: [c.r ? 'r' : '', v === 0 || v === '0' ? 'zero' : '', c.c || ''].join(' ').trim() || null, 'data-l': c.l || null }, v); if (c.c === 'grow') td.title = td.textContent; return td })))))),
    ...(list.length > max ? [h('div', { class: 'more-row' }, btn(`Pokaż więcej (${nf.format(list.length - max)})`, () => { max += step * 3; paint() }))] : []))
  }
  paint()
  return box
}

/* wykres słupkowy w czasie: kolejne serie jedna na drugiej */
export function bars({ data, from, step, series, height = 120, label, pick }) {
  const n = data.length, sum = b => series.reduce((a, x) => a + (b[x.i] || 0), 0), top = Math.max(1, ...data.map(sum)), span = step * n
  const f = x => { const a = new Date(x); return span > 2 * 864e5 ? day(a) : `${p2(a.getHours())}:${p2(a.getMinutes())}` }
  const ticks = narrow() ? 3 : 7
  return h('div', { class: 'bars' }, h('div', { class: 'cols', style: `height:${height}px`, role: 'img', 'aria-label': label }, data.map((b, i) => tipOn(h('div', { class: 'col' + (pick ? ' go' : ''), onclick: pick ? () => pick(from + i * step, from + (i + 1) * step) : null },
    h('div', { style: `height:${sum(b) / top * 100}%` }, [...series].reverse().filter(x => b[x.i]).map(x => h('i', { style: `flex-grow:${b[x.i]};background:${x.color}` })))),
  () => [h('b', {}, nf.format(sum(b))), ...series.filter(x => b[x.i]).map(x => h('span', { class: 'ln' }, `${x.name}: ${nf.format(b[x.i])}`)), h('span', { class: 'ln' }, when(from + i * step))]))),
  h('div', { class: 'axis' }, Array.from({ length: ticks }, (_, i) => h('span', { style: `left:${i / (ticks - 1) * 100}%` }, i === ticks - 1 ? 'teraz' : f(from + span * i / (ticks - 1))))),
  h('div', { class: 'legend' }, series.length > 1 ? series.map(x => h('span', {}, h('i', { class: 'sw', style: `background:${x.color}` }), x.name)) : null, h('span', { class: 'end' }, `Najwyższy słupek: ${nf.format(top)}`)))
}
export const SEVS = SEV.map((name, i) => ({ i, name, color: `var(--s${i})` }))
// Pole nie dla zapamiętanych danych: przeglądarka i menedżery haseł wpisywałyby
// w nie login i hasło osoby, która właśnie jest zalogowana.
export const NOFILL = { autocomplete: 'off', readonly: true, 'data-1p-ignore': true, 'data-bwignore': true, 'data-lpignore': 'true', 'data-form-type': 'other', onfocus: e => { e.target.readOnly = false } }
