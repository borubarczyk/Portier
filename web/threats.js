// Listy zagrożeń: przełączniki w Ustawieniach i opis w szczegółach adresu.
import { h, api, app, post, guard, toast, btn, nf, when, exact, cap } from './ui.js'

const link = l => h('a', { href: l.home, target: '_blank', rel: 'noopener noreferrer' }, 'Strona listy')
const state = l => [l.entries ? `Wpisy: ${nf.format(l.entries)}. Pobrana ${when(l.fetched)}.` : l.on && !l.err ? 'Pobierze się w ciągu minuty.' : 'Jeszcze nie pobrana.', l.credit ? ` ${l.credit}.` : '']

export async function threatSettings() {
  const lists = await api('lists')
  return [h('ul', { class: 'tlists' }, lists.map(l => h('li', {},
    h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: l.on, onchange: guard(async e => { const on = e.target.checked; try { await post('lists', { id: l.id, on }); toast(on ? 'Lista włączona' : 'Lista wyłączona') } finally { app.reload() } }) }), h('b', {}, l.name)),
    h('p', {}, l.what), h('p', { class: 'soft note-s' }, state(l), ' ', link(l)),
    l.on && l.err ? h('p', { class: 'err' }, `${cap(l.err)}. ${l.entries ? 'Działa poprzednia wersja. ' : ''}Portier spróbuje znowu za około godzinę.`) : null))),
    h('div', { class: 'acts' }, btn('Pobierz teraz', guard(async e => { e.target.disabled = true; try { await post('lists/refresh') } finally { app.reload() } const bad = (await api('lists')).filter(l => l.on && l.err); toast(bad.length ? 'Nie udało się pobrać: ' + bad.map(l => l.name).join(', ') : 'Listy są aktualne') })))]
}
export const threatPart = lists => [lists.map(l => h('div', { class: 'tlist' }, h('p', {}, h('b', {}, l.name), l.points ? `, ${l.points} pkt` : ', bez punktów'), h('p', {}, l.means), h('p', { class: 'soft note-s' }, `Lista pobrana: ${exact(l.fetched)}. `, link(l)))),
  h('p', { class: 'soft note-s' }, 'Portier porównał adres z listą u siebie, nikogo o niego nie pytał. Punkty za listę nie słabną, znikają razem z wpisem.')]
