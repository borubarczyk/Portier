// Certyfikaty stron: sekcja w widoku Strony, szczegóły i ustawienia.
import { h, app, api, post, admin, guard, toast, btn, empty, panel, table, two, exact, when, narrow, raw, T, LOC } from './ui.js'
import { F } from './filter.js'
import { open, fact, facts, part, chain, close, redraw, goTo, openEntity } from './details.js'
import { connectForm } from './forms.js'

const STATE = { ok: ['ok', 'Ważny'], own: ['ok', 'Ważny, własny'], soon: ['bad', 'Kończy się'], expired: ['bad', 'Wygasł'], name: ['bad', 'Zła nazwa'], early: ['bad', 'Jeszcze nieważny'], err: ['silent', 'Nie odczytano'], wait: ['silent', 'Czeka na sprawdzenie'], foreign: ['silent', 'Bez własnego certyfikatu'], off: ['skipped', 'Wyłączony'] }
const chip = c => h('span', { class: 'v' }, h('i', { class: 'led ' + STATE[c.state][0], 'aria-hidden': 'true' }), STATE[c.state][0] === 'bad' ? h('b', {}, STATE[c.state][1]) : STATE[c.state][1])
const urgent = c => STATE[c.state][0] === 'bad'
const left = c => {
  const d = (c.to - Date.now()) / 864e5
  return !c.got ? 'Nieznane' : d < 0 ? 'Wygasł' : d < 1 ? 'Mniej niż dzień' : `${Math.floor(d)} ${Math.floor(d) === 1 ? 'dzień' : 'dni'}`
}
const until = c => c.got ? (d => narrow() ? `${left(c)}, ${d}` : two(left(c), d))('do ' + new Date(c.to).toLocaleDateString(LOC)) : h('span', { class: 'soft' }, 'Nieznane')
const cols = [{ t: 'Strona', s: c => c.name, f: c => h('b', {}, raw(c.name)) }, { t: 'Stan', s: c => STATE[c.state][1], f: chip }, { t: 'Zostało', l: 'zostało', s: c => c.got ? c.to : 9e15, f: until }]
const refresh = () => { redraw(); app.reload() }
const busy = (t, f, cls) => { const b = btn(t, guard(async () => { b.disabled = true; b.textContent = T('Sprawdzam'); try { await f() } finally { b.disabled = false; b.textContent = T(t); b.focus({ preventScroll: true }) } }), cls); return b }
const checkAll = () => busy('Sprawdź teraz', async () => { const { done } = await post('certs/check'); toast(done ? 'Certyfikaty sprawdzone' : 'Sprawdzanie trwa dalej w tle. Zajrzyj za chwilę'); app.reload() })

// Zdrowe certyfikaty zajmują jedną linię; w tabeli są tylko te, które wymagają uwagi.
let certsAll = false
export async function certPanel() {
  const all = await api('certs'), bad = all.filter(urgent), q = F.q.toLowerCase()
  const l = all.filter(c => c.state !== 'off' && (bad.length || !q || [c.name, c.issuer].join(' ').toLowerCase().includes(q)))
  const right = [admin() && !narrow() && btn('Ustawienia', () => goTo('ustawienia/certyfikaty'), 'plain'), admin() && all.length ? checkAll() : null]
  const fine = c => STATE[c.state][0] === 'ok', good = l.filter(fine), odd = l.filter(c => !fine(c)), next = good.filter(c => c.got).sort((a, b) => a.to - b.to)[0]
  const rows = certsAll || q ? l : odd
  const line = good.length && !q ? h('div', { class: 'tools-row' }, h('span', { class: 'v' }, h('i', { class: 'led ok', 'aria-hidden': 'true' }), `Ważne: ${good.length}`), next ? h('span', { class: 'soft' }, 'najbliższy koniec: ', raw(next.name), ', ', left(next)) : null, btn(certsAll ? 'Pokaż tylko wymagające uwagi' : 'Pokaż wszystkie', () => { certsAll = !certsAll; app.reload() }, 'plain sm')) : null
  return panel('Certyfikaty', right, line, rows.length || good.length && !q ? !rows.length ? null : table('certs', [...cols, { t: 'Wystawił', s: c => c.issuer, f: c => raw(c.issuer) }, { t: 'Sprawdzono', l: 'sprawdzono', s: c => c.checked, f: c => when(c.checked) }], rows, c => openCert(c.addr), Math.max(6, bad.length)) : empty(all.length && q ? 'Żaden certyfikat nie pasuje do wyszukiwania.' : 'Portier sam znajdzie Twoje strony w logach serwera WWW. Pojawią się tu, gdy ktoś będzie z nich korzystał przez co najmniej dobę.'))
}

const setOff = (c, off) => guard(async () => { if (off && !confirm(`Nie sprawdzać już ${c.name}? Alarmy o tym certyfikacie znikną.`)) return; await post('certs', { addr: c.addr, off }, 'PATCH'); if (!off) await post('certs/check', { addr: c.addr }).catch(() => {}); toast(off ? 'Wyłączono' : 'Włączono'); refresh() })()
const drop = c => guard(async () => { if (!confirm(c.seen ? `Usunąć własny wpis ${c.name}? Domena zostanie na liście, bo jest w logach.` : `Usunąć ${c.name}?`)) return; await api('certs?addr=' + encodeURIComponent(c.addr), { method: 'DELETE' }); toast('Usunięto'); if (!c.seen) close(); else redraw(); app.reload() })()
const TRUST = { '': 'Zaufany', self: 'Wystawiony samodzielnie', unknown: 'Nieznany' }

export const openCert = app.openCert = addr => open('Certyfikat', 'k' + addr, async () => {
  const c = (await api('certs')).find(x => x.addr === addr)
  if (!c) throw new Error('tej domeny nie ma już na liście')
  const site = c.name.replace(/:\d+$/, '')
  return [h('div', { class: 'd-head' }, h('h1', {}, raw(c.name)), h('p', {}, chip(c)), h('div', { class: 'acts' },
    admin() && !c.off ? busy('Sprawdź teraz', async () => { const x = await post('certs/check', { addr }); toast(STATE[x.state][1]); refresh() }, 'main') : null,
    admin() && c.blocked && !c.manual ? btn('To mój serwer, sprawdzaj', guard(async () => { await post('certs', { addr }); refresh() })) : null,
    c.seen ? btn('Ruch na stronie', () => openEntity('site', site), 'plain') : null,
    admin() ? btn(c.off ? 'Włącz sprawdzanie' : 'Wyłącz', () => setOff(c, !c.off), c.off ? 'main' : 'plain') : null, admin() && c.manual ? btn('Usuń', () => drop(c), 'plain') : null)),
  h('div', { class: 'story' }, h('p', {}, c.text)),
  c.todo?.length ? part('Co zrobić', h('ol', { class: 'steps' }, c.todo.map(x => h('li', {}, x)))) : null,
  c.got ? part('Certyfikat', facts(fact('Ważny do', exact(c.to)), fact('Zostało', left(c)), fact('Ważny od', exact(c.from)), fact('Wystawił', raw(c.issuer) || 'Nie podano'), fact('Wystawca', TRUST[c.trust]), fact('Pasuje do nazwy', c.match ? 'Tak' : 'Nie'), fact('Nazwy w certyfikacie', raw(c.names?.join(', ')) || 'Brak'), fact('Odcisk SHA-256', c.fp))) : null,
  part('Skąd to wiemy', chain([
    c.seen ? { d: `Domena jest w logach serwera WWW${c.agent ? ' na ' + c.agent : ''}. Ostatnia udana odpowiedź: ${when(c.seen)}.` } : null,
    c.manual ? { d: 'Adres dodał admin w Ustawieniach.' } : null,
    c.off ? null : { d: 'Serwer Portiera raz na dobę łączy się ze stroną i czyta jej certyfikat. Przy kłopotach robi to co 6 godzin. Nie wysyła nic poza powitaniem TLS.' },
    c.got ? { t: 'Odczytano ' + when(c.got), d: c.direct ? `Wprost z maszyny ${c.agent} (${c.ip}), bo pod adresem z DNS nie odpowiedziała ta strona.` : `Odpowiedział adres ${c.ip}.` } : null,
    c.err && c.checked ? { t: 'Ostatnia próba ' + when(c.checked), d: c.err + '.' } : null]))]
})

export async function certSettings() {
  const l = await api('certs')
  const f = connectForm(h('label', { class: 'wide' }, 'Adres strony', h('input', { type: 'text', name: 'addr', required: true, maxlength: 300, placeholder: 'nas.example.com:5001', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' }), h('small', { class: 'soft' }, 'Bez portu sprawdzę 443. Nadają się też nazwy i adresy z sieci domowej.')), 'Dodaj i sprawdź',
    async v => { const c = await post('certs', { addr: v.get('addr') }); toast(`${c.name}: ${c.err ? c.err : STATE[c.state][1].toLowerCase()}`) })
  return [['Sprawdzane strony', 'Nic nie trzeba ustawiać. Portier bierze z logów serwera WWW do 50 domen, z których naprawdę ktoś korzysta. Alarm przychodzi 21, 7 i 1 dzień przed końcem certyfikatu, po wygaśnięciu i gdy certyfikat jest na inną nazwę.',
    l.length ? [table('certset', [...cols.slice(0, 2), { t: 'Skąd', s: c => c.manual ? 0 : 1, f: c => c.manual ? 'Dodana ręcznie' : ['Z logów', raw(c.agent ? ', ' + c.agent : '')] }, { t: '', f: c => h('span', { class: 'rowacts' }, btn(c.off ? 'Włącz' : 'Wyłącz', () => setOff(c, !c.off), 'plain'), c.manual ? btn('Usuń', () => drop(c), 'plain') : null) }], l, c => openCert(c.addr), 25), h('div', { class: 'acts', style: 'margin-top:12px' }, checkAll())] : [empty('Nie ma jeszcze żadnej strony. Domeny pojawią się same, gdy ktoś będzie z nich korzystał przez co najmniej dobę.'), h('div', { class: 'acts' }, checkAll())]],
  ['Dodaj stronę', 'Dla stron, których nie ma w logach, np. NAS-a, routera albo serwera poczty z TLS.', f]]
}
