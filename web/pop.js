// Karty w rogu ekranu: alarm albo atak, niezależnie od otwartego widoku.
import { h, mark, raw, named, country, URG, T, icon } from './ui.js'
import { openAlert, openIP } from './details.js'

const box = h('div', { id: 'pops', 'aria-live': 'polite' }), KEY = { alerts: 'portier-karta-alarm', attacks: 'portier-karta-atak' }
document.body.append(box)
const on = k => { try { return localStorage.getItem(KEY[k]) !== 'nie' } catch { return true } }
const QUIET = 10 * 60000 // po zamknięciu karty o ataku tyle ciszy
let quietUntil = 0, attack = null

function card(cls, body, open, close, ms) {
  const el = h('div', { class: 'popc ' + cls, role: 'status' }, h('button', { type: 'button', class: 'popc-b', onclick: () => { gone(); open() } }, body), h('button', { type: 'button', class: 'icon-btn', 'aria-label': T('Zamknij'), onclick: () => { gone(); close?.() } }, icon('close')))
  let t = 0
  const gone = () => { clearTimeout(t); el.remove() }, arm = () => { clearTimeout(t); if (ms) t = setTimeout(() => { gone(); close?.(true) }, ms) }
  el.addEventListener('pointerenter', () => clearTimeout(t)); el.addEventListener('pointerleave', arm)
  arm(); box.prepend(el)
  while (box.children.length > 3) box.lastElementChild.remove()
  return { el, arm }
}
export function popAlerts(list) {
  if (!on('alerts')) return
  for (const a of list.slice(0, 3)) card('u' + (a.urg || 2), [h('i', { class: 'sev s' + (a.urg || 2), 'aria-hidden': 'true' }), h('span', {}, h('small', {}, URG[a.urg || 2][1]), h('b', {}, a.title, a.where && !a.title.includes(a.where) ? h('span', { class: 'soft' }, ' · ', raw(a.where)) : null), h('span', { class: 'soft' }, a.todo || a.text))], () => openAlert(a.id), null, a.urg === 3 ? 0 : 15000)
}
// Boty pukają bez przerwy, więc ataki mają jedną kartę, która się odświeża.
export function popAttacks(events) {
  const bad = events.filter(e => e.verdict === 'attack' && e.ip && !(e.outcome === 'fail' && ['threat', 'fw_block'].includes(e.tag)) && (e.outcome === 'fail' || e.sev > 0))
  if (!bad.length || !on('attacks')) return
  if (attack && !attack.card.el.isConnected) attack = null
  if (!attack && (Date.now() < quietUntil || document.hidden)) return
  const seen = attack?.seen || new Map()
  for (const e of bad) seen.set(e.ip, e)
  const e = bad[0], others = seen.size - 1
  const body = [mark('attack'), h('span', {}, h('small', {}, 'Próba ataku'), h('b', {}, named(e.name || e.ip), e.cc ? h('span', { class: 'soft' }, ' ', country(e.cc)) : null), h('span', { class: 'soft' }, e.text, raw(e.agent ? ` · ${e.agent}` : '')), others ? h('span', { class: 'soft' }, `Inne atakujące adresy: ${others}`) : null)]
  if (attack) { attack.ip = e.ip; attack.seen = seen; attack.card.el.querySelector('.popc-b').replaceChildren(...h('div', {}, body).childNodes); return }
  attack = { ip: e.ip, seen }
  const me = attack
  attack.card = card('atk', body, () => { quietUntil = Date.now() + QUIET; attack = null; openIP(me.ip) }, () => { quietUntil = Date.now() + QUIET; attack = null }, 20000)
}
export const clearPops = () => { box.replaceChildren(); attack = null }
export const popChecks = () => [['alerts', 'Pokazuj karty o alarmach'], ['attacks', 'Pokazuj karty o próbach ataku (najwyżej jedna na 10 minut)']].map(([k, n]) => h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: on(k), onchange: e => { try { localStorage.setItem(KEY[k], e.target.checked ? 'tak' : 'nie') } catch { /* tryb prywatny */ } } }), n))
