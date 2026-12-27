// Pierwsze kroki: lista przychodzi z serwera (start.go), tu tylko ją rysujemy.
import { h, st, app, api, post, admin, guard, btn, toast, cap, T } from './ui.js'

let last = null
const load = async () => last = await api('start')
const left = n => `Pierwsze kroki: ${n === 1 ? 'został 1' : n < 5 ? `zostały ${n}` : `zostało ${n}`}`

// Dyskretny link na Przeglądzie. Nie czeka na odpowiedź, żeby nie opóźniać widoku.
export function startLink() {
  if (!admin()) return null
  const a = h('a', { class: 'startlink soft', href: '#ustawienia', hidden: true })
  const paint = d => { if (!(a.hidden = !d || d.hidden || !d.left)) a.textContent = T(left(d.left)) }
  paint(last); load().then(paint).catch(() => {})
  return a
}
export async function startPanel(open) {
  if (!admin()) return null
  const d = await load()
  if (d.hidden || !d.left) return null
  const send = body => guard(async () => { await post('start', body); app.reload() })
  return h('details', { class: 'panel start', open }, h('summary', {}, h('b', {}, left(d.left)), h('span', { class: 'soft num' }, `${d.steps.filter(x => x.done).length} z ${d.steps.length} gotowe`)),
    h('ul', {}, d.steps.map(x => h('li', { class: x.done ? 'done' : x.skipped ? 'skipped' : null }, h('i', { 'aria-hidden': 'true' }),
      h('span', { class: 'cellname' }, h('b', {}, x.name, h('span', { class: 'sr' }, x.done ? ' (gotowe)' : x.skipped ? ' (pominięte)' : ' (do zrobienia)')), h('small', {}, x.done ? x.state || 'Gotowe' : x.skipped ? 'Pominięte' : x.state && x.id !== 'agent' ? `${cap(x.state)}. ${x.why}` : x.why)),
      x.done ? null : h('span', { class: 'rowacts' }, x.skipped ? btn('Przywróć', send({ id: x.id, skip: false }), 'plain') : [x.skip ? btn('Pomiń', send({ id: x.id, skip: true }), 'plain') : null, h('a', { class: 'btn', href: '#' + x.link }, x.act)])))),
    h('div', { class: 'acts' }, btn('Ukryj tę listę', guard(async () => { await post('start', { hidden: true }); toast('Wróci przyciskiem w sekcji „O systemie”'); app.reload() }), 'plain')))
}
export const startAgain = () => last?.hidden ? btn('Pokaż pierwsze kroki', guard(async () => { await post('start', { hidden: false }); location.hash = '#ustawienia' })) : null
