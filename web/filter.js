// Jeden filtr dla wszystkich widoków. Zapisuje się w adresie strony, więc
// działa „wstecz”, można go dodać do zakładek i wysłać komuś.
import { $, h, api, app, st, icon, guard, nf, seg, btn, narrow, kids, raw, T, LOC, lang } from './ui.js'

export const FIELDS = {
  ip: ['Adres lub sieć', 'ip'], verdict: ['Ocena', 'ip'], country: ['Kraj', 'ip'], org: ['Operator', 'ip'], scope: ['Skąd', 'ip'], list: ['Lista zagrożeń', 'ip'],
  agent: ['Maszyna', 'ev'], kind: ['Rodzaj', 'ev'], outcome: ['Wynik', 'ev'], user: ['Konto', 'ev'], service: ['Usługa', 'ev'],
  site: ['Strona', 'ev'], code: ['Kod HTTP', 'ev'], tag: ['Powód', 'ev'], source: ['Źródło', 'ev'], method: ['Metoda HTTP', 'ev']
}
export const HOURS = { 1: 'Ostatnia godzina', 6: 'Ostatnie 6 godzin', 24: 'Ostatnia doba', 72: 'Ostatnie 3 dni', 168: 'Ostatnie 7 dni', 720: 'Ostatnie 30 dni' }
export const F = { q: '', h: 24, terms: [] } // terms: {f, v, not, label}
const labels = new Map() // ładne nazwy wartości, np. DE → Niemcy
const key = t => (t.not ? '-' : '') + t.f + ':' + t.v

export function params(extra = {}) {
  const p = new URLSearchParams({ h: F.h })
  if (F.q) p.set('q', F.q)
  for (const t of F.terms) p.append('f', key(t))
  for (const [k, v] of Object.entries(extra)) if (v !== '' && v !== null && v !== undefined) p.append(k, v)
  return p.toString()
}
export function hash(view = st.view) {
  const p = new URLSearchParams()
  if (F.q) p.set('q', F.q)
  if (F.h !== 24) p.set('h', F.h)
  for (const t of F.terms) p.append('f', key(t))
  const x = p.toString()
  return '#' + view + (x ? '?' + x : '')
}
export function readHash() {
  const [view, qs] = location.hash.slice(1).split('?')
  if (view.startsWith('ustawienia')) return view // filtr czeka na powrót do widoków
  const p = new URLSearchParams(qs || '')
  F.q = p.get('q') || ''
  F.h = HOURS[p.get('h')] ? +p.get('h') : 24
  F.terms = p.getAll('f').map(x => { const not = x[0] === '-', y = not ? x.slice(1) : x, i = y.indexOf(':'); return { f: y.slice(0, i), v: y.slice(i + 1), not } }).filter(t => FIELDS[t.f] && t.v)
  return view
}
export function commit(view) { const x = hash(view); if (x !== location.hash) history.pushState(null, '', x); app.route() }
export const active = () => F.q || F.terms.length
export const hasTerm = (f, v) => F.terms.some(t => t.f === f && t.v === String(v) && !t.not)
export function addTerm(f, v, label, not = false) {
  v = String(v); if (label) labels.set(f + ':' + v, label)
  F.terms = F.terms.filter(t => !(t.f === f && t.v === v)); F.terms.push({ f, v, not })
}
export function toggleTerm(f, v, label) {
  if (hasTerm(f, v)) F.terms = F.terms.filter(t => !(t.f === f && t.v === String(v)))
  else addTerm(f, v, label)
  commit()
}
// Przejście do widoku z podanym warunkiem, np. z licznika na przeglądzie.
export function show(view, terms) { for (const [f, v, l] of terms) addTerm(f, v, l); commit(view) }

const NAMES = { list: { ipsum: 'IPsum', spamhaus: 'Spamhaus DROP', tor: 'Sieć Tor' }, verdict: { known: 'Znany', normal: 'Zwykły', watch: 'Podejrzany', attack: 'Atakuje' }, scope: { lan: 'Sieć lokalna', wan: 'Internet' }, outcome: { ok: 'Udane', fail: 'Nieudane' }, kind: { web: 'Żądania WWW', login: 'Logowania', logout: 'Rozłączenia', sudo: 'Polecenia sudo', conn: 'Połączenia', net: 'Zapora i sieć' } }
const regions = new Intl.DisplayNames([LOC], { type: 'region' })
export const valueLabel = (f, v) => labels.get(f + ':' + v) || NAMES[f]?.[v] || (f === 'country' && /^[A-Z]{2}$/.test(v) ? regions.of(v) : v)

// Pola, których wartości to dane, a nie nasze napisy.
const DATA = ['ip', 'agent', 'user', 'site', 'org', 'method']
export const shown = (f, label) => DATA.includes(f) && typeof label === 'string' ? raw(label) : label

let pop
export function closePop() { pop?.remove(); pop = null }
function openPop(anchor, ...body) {
  closePop()
  pop = h('div', { class: 'pop', role: 'dialog', 'aria-label': 'Dodaj filtr' }, body)
  document.body.append(pop)
  if (!narrow()) { const b = anchor.getBoundingClientRect(); pop.style.left = Math.max(8, Math.min(innerWidth - pop.offsetWidth - 12, b.left)) + 'px'; pop.style.top = b.bottom + 6 + 'px' }
}
function pickField(anchor) {
  const row = g => Object.entries(FIELDS).filter(([, x]) => x[1] === g).map(([f, [n]]) => h('button', { type: 'button', class: 'opt', onclick: () => pickValue(anchor, f) }, n))
  openPop(anchor, h('b', { class: 'pop-t' }, 'Filtruj według'), h('div', { class: 'opts2' }, h('div', {}, h('small', {}, 'Adres'), row('ip')), h('div', {}, h('small', {}, 'Zdarzenie'), row('ev'))))
  pop.querySelector('button').focus()
}
export function pickValue(anchor, f) {
  let not = false, timer
  const list = h('div', { class: 'opts' }), inp = h('input', { type: 'search', placeholder: f === 'ip' ? 'np. 10.0.0.0/8 albo adres' : 'Szukaj wartości', 'aria-label': 'Szukaj wartości', autocapitalize: 'off', spellcheck: 'false' })
  const add = (v, l) => { addTerm(f, v, l, not); closePop(); commit() }
  const load = guard(async () => {
    const own = inp.value.trim(), here = own && lang !== 'pl' && !DATA.includes(f) // serwer szuka w polskich nazwach
    const l = (await api('facets?' + params({ field: f, s: here ? '' : own }))).filter(x => !here || `${x.v} ${T(x.label)}`.toLowerCase().includes(own.toLowerCase()))
    if (!list.isConnected) return
    list.replaceChildren(...kids([l.map(x => h('button', { type: 'button', class: 'opt', onclick: () => add(x.v, x.label) }, h('span', {}, shown(f, x.label)), h('small', { class: 'num' }, nf.format(x.n)))),
      f === 'code' && !own ? ['2xx', '3xx', '4xx', '5xx'].map(x => h('button', { type: 'button', class: 'opt', onclick: () => add(x) }, h('span', {}, `Wszystkie ${x}`))) : null,
      own && !l.some(x => x.v === own) && f !== 'verdict' ? h('button', { type: 'button', class: 'opt', onclick: () => add(own) }, h('span', {}, `Użyj: ${own}`)) : null,
      !l.length && !own ? h('p', { class: 'soft pad-s' }, 'Brak wartości w tym okresie.') : null]))
  })
  const top = () => h('div', { class: 'pop-h' }, h('button', { type: 'button', class: 'icon-btn sm', 'aria-label': 'Wróć', onclick: () => pickField(anchor) }, icon('back')), h('b', {}, FIELDS[f][0]))
  const mode = h('div', {}); const pm = () => mode.replaceChildren(seg(not, [[false, 'jest'], [true, 'nie jest']], k => { not = k; pm() }, 'Tryb')); pm()
  inp.oninput = () => { clearTimeout(timer); timer = setTimeout(load, 200) }
  inp.onkeydown = e => { if (e.key === 'Enter' && inp.value.trim()) { const o = list.querySelector('.opt'); o?.click() } }
  openPop(anchor, top(), h('div', { class: 'pop-m' }, mode, inp), list); inp.focus(); load()
}
document.addEventListener('pointerdown', e => { if (pop && !pop.contains(e.target) && !e.target.closest('.add-f')) closePop() })
document.addEventListener('keydown', e => { if (e.key === 'Escape' && pop) { closePop(); e.stopPropagation() } }, true)

// notHere: pola, które w danym widoku nie mają znaczenia; chip jest wtedy przygaszony.
export function paintBar(notHere = []) {
  const bar = $('#filters')
  const chips = F.terms.map(t => h('span', { class: 'chip' + (t.not ? ' not' : '') + (notHere.includes(t.f) ? ' off' : ''), title: notHere.includes(t.f) ? 'Ten warunek nie dotyczy danych w tym widoku' : null },
    h('small', {}, FIELDS[t.f][0] + (t.not ? ' nie jest' : '')), h('b', {}, shown(t.f, valueLabel(t.f, t.v))),
    h('button', { type: 'button', 'aria-label': `Usuń filtr ${FIELDS[t.f][0]}: ${valueLabel(t.f, t.v)}`, onclick: () => { F.terms = F.terms.filter(x => x !== t); commit() } }, icon('close'))))
  const add = h('button', { type: 'button', class: 'btn add-f', 'aria-label': 'Dodaj filtr', onclick: () => pop ? closePop() : pickField(add) }, icon('filter'), h('span', {}, 'Filtr'))
  $('#addf').replaceChildren(add)
  bar.hidden = !active()
  bar.replaceChildren(...chips, ...(active() ? [btn('Wyczyść wszystko', () => { F.q = ''; F.terms = []; $('#q').value = ''; commit() }, 'plain')] : []))
  const q = $('#q'); if (document.activeElement !== q) q.value = F.q
  $('#range').value = F.h
}
