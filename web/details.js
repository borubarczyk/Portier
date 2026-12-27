// Panel szczegółów. Każdą pozycję w każdym widoku da się tu otworzyć, a z niej
// przejść dalej; „Wstecz” cofa o jeden krok, a nie zamyka całości.
import { $, h, s, st, app, api, post, admin, kids, icon, guard, toast, btn, empty, sec, two, table, bars, SEVS, mark, vlabel, sev, color, VERDICT, country, place, nf, when, exact, stamp, size, codeChip, cap, tip } from './ui.js'
import { F, FIELDS, addTerm, hash, params, valueLabel } from './filter.js'
import { addrForm, ratingOf } from './forms.js'

const dr = $('#drawer'), shade = $('#shade')
let stack = [], back = null, seq = 0

async function render() {
  const my = ++seq, top = stack[stack.length - 1], keep = dr.dataset.key === top.key ? dr.scrollTop : 0
  const body = kids([await top.make()])
  if (my !== seq || !stack.length) return
  tip.hidden = true
  dr.replaceChildren(h('div', { class: 'd-bar' }, stack.length > 1 ? h('button', { class: 'icon-btn', 'aria-label': 'Wstecz', onclick: () => { stack.pop(); render() } }, icon('back')) : null, h('span', { class: 'soft' }, top.kind), h('button', { class: 'icon-btn', 'aria-label': 'Zamknij', onclick: close }, icon('close'))), ...body)
  dr.dataset.key = top.key; dr.setAttribute('aria-label', top.kind)
  if (dr.hidden) { dr.hidden = shade.hidden = false; document.body.style.overflow = 'hidden' }
  dr.scrollTop = keep; if (!dr.contains(document.activeElement)) dr.focus()
}
const open = (kind, key, make) => guard(async () => {
  if (!stack.length) { back = document.activeElement; history.pushState({ d: 1 }, '') }
  if (stack[stack.length - 1]?.key !== key) stack.push({ kind, key, make })
  try { await render() } catch (e) { stack.pop(); if (!stack.length) { if (history.state?.d) history.back() } throw e }
})()
export function close() { if (history.state?.d) history.back(); else hide() }
export function hide() { stack = []; seq++; if (dr.hidden) return; dr.hidden = shade.hidden = true; dr.replaceChildren(); delete dr.dataset.key; document.body.style.overflow = ''; tip.hidden = true; if (back?.isConnected) back.focus({ preventScroll: true }) }
export const isOpen = () => !dr.hidden
export const redraw = () => stack.length ? render() : null
shade.onclick = close
dr.addEventListener('keydown', e => {
  if (e.key === 'Escape') close()
  if (e.key !== 'Tab') return
  const f = [...dr.querySelectorAll('button,input,select,summary,a,[tabindex="0"]')].filter(x => x.offsetParent), a = f[0], z = f[f.length - 1]
  if (e.shiftKey && (document.activeElement === a || document.activeElement === dr)) { e.preventDefault(); z.focus() } else if (!e.shiftKey && document.activeElement === z) { e.preventDefault(); a.focus() }
})
// Filtr ze szczegółów zastępuje wpis panelu w historii przeglądarki.
function filterBy(f, v, label, view) {
  addTerm(f, v, label); hide()
  const x = hash(view || (['ustawienia', 'urzadzenia', 'zrodla'].includes(st.view) ? 'zdarzenia' : st.view))
  history.state?.d ? history.replaceState(null, '', x) : history.pushState(null, '', x)
  app.route()
}
export function goTo(view, terms = []) { for (const [f, v, l] of terms) addTerm(f, v, l); hide(); const x = hash(view); history.state?.d ? history.replaceState(null, '', x) : history.pushState(null, '', x); app.route() }

/* klocki */
// Fakt: nazwa, wartość i ewentualnie co można z nią zrobić.
const fact = (n, v, o = {}) => v === null || v === undefined || v === '' ? null : h('div', { class: 'fact' }, h('dt', {}, n), h('dd', {}, o.open ? h('button', { type: 'button', class: 'linkish', onclick: o.open }, v) : h('span', {}, v), o.f ? h('button', { type: 'button', class: 'mini', title: 'Pokaż tylko takie', onclick: () => filterBy(o.f, o.v ?? v, o.l) }, 'Filtruj') : null))
const facts = (...k) => h('dl', { class: 'facts' }, k)
const part = (t, ...k) => { const b = kids(k); return b.length ? h('section', { class: 'd-part' }, sec(t), b) : null }
// Łańcuch węzłów: skąd wiemy to, co wiemy.
export const chain = steps => h('ol', { class: 'chain' }, kids(steps).map(x => h('li', { class: x.cls || null }, x.t ? h('b', {}, x.t) : null, h('span', {}, x.d || x))))
const evTable = (id, l) => table(id, [
  { t: 'Kiedy', f: e => h('span', { class: 'num' }, stamp(e.ts)) }, { t: 'Co się stało', f: e => h('span', {}, e.code ? [codeChip(e.status, e.code), ' '] : null, e.text) }
], l, e => openEvent(e.id), 30)
const rows = (l, f, act) => h('ul', { class: 'kv' }, l.map(x => { const [a, b, m] = f(x); return h('li', {}, act ? h('button', { type: 'button', class: 'linkish', onclick: () => act(x) }, m || null, a) : h('span', {}, m || null, a), h('span', { class: 'num' }, b)) }))
const res = x => [x.ok ? `udane ${nf.format(x.ok)}` : '', x.fail ? `nieudane ${nf.format(x.fail)}` : ''].filter(Boolean).join(', ') || `${nf.format(x.n)}×`

/* zdarzenie */
export const openEvent = id => open('Zdarzenie', 'e' + id, async () => {
  const d = await api('event?id=' + id), e = d.event
  return [h('div', { class: 'd-head' }, h('h1', {}, e.text), h('p', { class: 'soft' }, exact(e.ts))),
    part('Skąd to wiemy', chain([...d.why.map(x => ({ d: x })), d.info ? { t: `Ocena adresu: ${VERDICT[d.info.verdict]}`, d: h('button', { type: 'button', class: 'linkish', onclick: () => openIP(e.ip) }, `Zobacz, z czego wynika ${d.info.score}/100`), cls: 'last ' + d.info.verdict } : null])),
    part('Dane', facts(
      fact('Adres', e.ip && (e.name ? `${e.name} (${e.ip})` : e.ip), { open: () => openIP(e.ip), f: 'ip', v: e.ip }), fact('Kraj', country(e.cc), { f: 'country', v: e.cc, l: country(e.cc) }),
      fact('Konto', e.user, { open: () => openEntity('user', e.user), f: 'user' }), fact('Rodzaj', d.kind, { f: 'kind', v: e.kind, l: d.kind }), fact('Usługa', d.service, { open: () => openEntity('service', e.service, d.service), f: 'service', v: e.service, l: d.service }),
      fact(e.kind === 'web' || e.path ? 'Strona' : 'Cel', e.target, e.kind === 'net' ? {} : { open: () => openEntity('site', e.target), f: 'site' }), fact('Żądanie', e.path && `${e.method} ${e.path}`), fact('Odpowiedź', e.code && [codeChip(e.status), ' ', e.code], { f: 'code', v: e.status, l: `${e.status} ${e.code}` }),
      fact('Port', !e.path && e.status ? String(e.status) : ''), fact('Wynik', { ok: 'Udane', fail: 'Nieudane' }[e.outcome], { f: 'outcome', v: e.outcome }), fact('Powód', d.tag, { f: 'tag', v: e.tag, l: d.tag }), fact('Program gościa', e.ua),
      fact('Maszyna', e.agent, { open: () => openEntity('agent', e.agent), f: 'agent' }), fact('Źródło', e.source, { open: () => openSource(e.agent, e.source), f: 'source' }), fact('Waga', sev(e.sev)))),
    e.raw ? part('Oryginalny wpis z logu', h('pre', {}, e.raw)) : null,
    d.near.length ? part('Ten sam adres, 10 minut przed i po', evTable('near', d.near)) : null]
})

/* adres */
export const openIP = ip => open('Adres', 'i' + ip, async () => {
  const [d, t, book, dns] = await Promise.all([api('ip?h=' + F.h + '&ip=' + encodeURIComponent(ip)), api(`entity?h=${F.h}&f=${encodeURIComponent('ip:' + ip)}`), api('addresses'), admin() ? api(`dns?h=${F.h}&ip=${encodeURIComponent(ip)}`) : []])
  const i = d.info, saved = book.find(b => b.ip === ip), sum = d.why.reduce((a, x) => a + x.points, 0)
  const again = () => { redraw(); app.reload() }
  return [h('div', { class: 'd-head' }, h('h1', {}, i.name || i.ip), h('p', { class: 'soft num' }, i.name ? i.ip : ''), h('div', { class: 'acts' }, btn('Pokaż tylko ten adres', () => filterBy('ip', ip, i.name ? `${i.name} (${ip})` : ip)), btn('Wszystkie zdarzenia', () => filterBy('ip', ip, i.name ? `${i.name} (${ip})` : ip, 'zdarzenia'), 'plain'))),
    h('div', { class: 'story' }, d.story.map(x => h('p', {}, x)), d.domain ? h('p', {}, 'Nazwa widziana w sieci: ' + d.domain + '.') : null, d.moved[0] + d.moved[1] ? h('p', {}, `Przesłane dane: odebrał ${size(d.moved[0])}, wysłał ${size(d.moved[1])}.`) : null),
    part('Z czego wynika ocena', h('div', { class: 'meter' }, vlabel(i.verdict), h('i', { 'aria-hidden': 'true' }, h('u', { style: `width:${i.score}%;background:${color(i.manual ? 'normal' : i.verdict)}` }), h('b', { style: 'left:20%' }), h('b', { style: 'left:60%' })), h('span', { class: 'num' }, `${i.score}/100`)),
      d.why.length ? h('table', { class: 'plain' }, h('thead', {}, h('tr', {}, h('th', {}, 'Powód'), h('th', { class: 'r' }, 'Ile razy'), h('th', { class: 'r' }, 'Punkty'))), h('tbody', {}, d.why.map(x => h('tr', {}, h('td', {}, x.text), h('td', { class: 'r' }, nf.format(x.count)), h('td', { class: 'r' }, x.points.toLocaleString('pl-PL')))), h('tr', {}, h('td', {}, h('b', {}, 'Razem')), h('td', {}), h('td', { class: 'r' }, h('b', {}, `${Math.min(100, Math.round(sum))}`))))) : h('p', { class: 'soft' }, 'Nic podejrzanego, więc zero punktów.'),
      h('p', { class: 'soft note-s' }, i.manual ? 'Tę ocenę ustawiono ręcznie, więc punkty jej nie zmieniają.' : `Od 20 punktów adres jest podejrzany, od 60 uznajemy, że atakuje. Punkty słabną o połowę co ${d.half.toLocaleString('pl-PL')} dni bez nowych zdarzeń.`)),
    admin() ? part(saved ? 'Twoje oznaczenie' : 'Oznacz ten adres', addrForm(saved ? { ...saved, saved: true } : { ip, name: i.name && !i.name.startsWith('Sieć lokalna') ? i.name : '', trusted: i.verdict === 'known', rating: i.manual && i.verdict !== 'known' ? i.verdict : '' }, false, again)) : saved ? part('Oznaczenie', h('p', {}, [saved.name, saved.group, VERDICT[ratingOf(saved)]].filter(Boolean).join(' · '))) : null,
    t.n ? part('Kiedy', bars({ data: t.chart, from: t.from, step: t.step, series: SEVS, height: 70, label: 'Zdarzenia w czasie' })) : null,
    part('Dane', facts(fact('Położenie', place(i.geo), { f: 'country', v: i.geo.cc, l: country(i.geo.cc) }), fact('Operator', i.geo.org, { f: 'org' }), fact('Sieć', i.private ? 'Lokalna' : 'Internet', { f: 'scope', v: i.private ? 'lan' : 'wan' }), fact('Pierwszy raz', exact(i.first)), fact('Ostatnio', exact(i.last)), fact('Żądania WWW', i.web ? `${nf.format(i.web)}, odrzucone ${nf.format(i.web_err)}` : ''), fact('Logowania', i.login_ok + i.login_fail ? `udane ${nf.format(i.login_ok)}, nieudane ${nf.format(i.login_fail)}` : ''))),
    d.conns.length ? part('Podłączony teraz', rows(d.conns, c => [`${c.dir === 'in' ? 'Do' : 'Z'}: ${c.container || c.proc || 'nieznany program'} na ${c.agent}`, `port ${c.port}`], c => openConn(c))) : null,
    d.users.length ? part('Konta', rows(d.users, u => [u.name, res(u)], u => openEntity('user', u.name))) : null,
    d.codes.length ? part('Co odpowiedział serwer', rows(d.codes, c => [c.text, `${nf.format(c.n)}×`, codeChip(c.code)])) : null,
    d.sites.length ? part('Odwiedzane strony', rows(d.sites, x => [x.name, `${nf.format(x.n)}×, odrzucone ${nf.format(x.fail)}`], x => openEntity('site', x.name))) : null,
    dns.length ? part('O jakie strony pytał (DNS)', rows(dns.slice(0, 25), x => [x.domain, `${nf.format(x.n)}×${x.blocked ? `, zablokowane ${nf.format(x.blocked)}` : ''}`])) : null,
    d.events.length ? part('Historia', evTable('iphist', d.events)) : null]
})

/* dowolna cecha: konto, strona, maszyna, usługa… */
export const openEntity = (f, v, label) => open(FIELDS[f][0], f + v, async () => {
  const d = await api(`entity?h=${F.h}&f=${encodeURIComponent(f + ':' + v)}`), T = d.top, l = label || valueLabel(f, v)
  const topL = (t, k, act) => k !== f && T[k].length ? part(t, rows(T[k], x => [x.label, res(x), k === 'ip' ? mark(x.verdict) : null], act)) : null
  return [h('div', { class: 'd-head' }, h('h1', {}, l), h('div', { class: 'acts' }, btn('Filtruj cały panel', () => filterBy(f, v, l)), btn('Wszystkie zdarzenia', () => filterBy(f, v, l, 'zdarzenia'), 'plain'))),
    !d.n ? empty('W wybranym okresie nic się tu nie działo. Wybierz dłuższy okres u góry.') : [
      h('div', { class: 'nums' }, [['Zdarzenia', d.n], ['Adresy', d.ips], ['Udane logowania', d.ok], ['Nieudane', d.fail], ['Błędy serwera', d.errors]].filter(x => x[1]).map(([n, x]) => h('div', {}, h('strong', {}, nf.format(x)), h('span', {}, n)))),
      part('Kiedy', bars({ data: d.chart, from: d.from, step: d.step, series: SEVS, height: 90, label: 'Zdarzenia w czasie' }), facts(fact('Pierwszy raz w tym okresie', exact(d.first)), fact('Ostatnio', exact(d.last)))),
      topL('Adresy', 'ip', x => openIP(x.name)), topL('Konta', 'user', x => openEntity('user', x.name)), topL('Strony', 'site', x => openEntity('site', x.name)),
      d.codes.length ? part('Kody odpowiedzi', rows(d.codes, c => [c.text, `${nf.format(c.n)}×`, codeChip(c.code)])) : null, T.path.length ? part('Najczęstsze żądania', rows(T.path, x => [x.name, `${nf.format(x.n)}×`])) : null,
      topL('Usługi', 'service', x => openEntity('service', x.name, x.label)), topL('Maszyny', 'agent', x => openEntity('agent', x.name)), topL('Powody', 'tag', x => openEntity('tag', x.name, x.label)),
      part('Ostatnie zdarzenia', evTable('ent', d.events))]]
})

/* alarm */
export const ack = (id, undo) => guard(async () => { await api(`ack?id=${id}${undo ? '&undo=1' : ''}`, { method: 'POST' }); toast(undo ? 'Alarm otwarty ponownie' : 'Oznaczono jako sprawdzone'); redraw(); app.reload() })()
export const openAlert = id => open('Alarm', 'a' + id, async () => {
  const d = await api('alert?id=' + id), a = d.alert
  return [h('div', { class: 'd-head' }, h('h1', {}, a.title), h('p', { class: 'soft' }, exact(a.ts)), h('div', { class: 'acts' }, admin() ? a.ack ? btn('Otwórz ponownie', () => ack(id, true)) : btn('Oznacz jako sprawdzone', () => ack(id), 'main') : null, a.ip ? btn('Pokaż adres', () => openIP(a.ip)) : null)),
    h('div', { class: 'story' }, h('p', {}, a.text)),
    part('Dlaczego ten alarm', chain([d.why ? { t: 'Warunek', d: d.why } : null, { t: 'Spełniony', d: exact(a.ts) }, d.info ? { t: `Ocena adresu dziś: ${VERDICT[d.info.verdict]}`, d: `${d.info.score}/100`, cls: 'last ' + d.info.verdict } : null, a.ack ? { t: 'Sprawdzone', d: [a.ack_by, exact(a.ack_ts)].filter(Boolean).join(', ') || 'automatycznie' } : null, a.muted ? { t: 'Wyciszony', d: 'Adres oznaczono później jako zaufany.' } : null])),
    part('Dane', facts(fact('Ważność', sev(a.sev)), fact('Rodzaj', a.kind), fact('Adres', a.ip, { open: () => openIP(a.ip), f: 'ip' }))),
    d.events.length ? part('Co działo się w ciągu godziny przed alarmem', evTable('al', d.events)) : null]
})

/* połączenie, przepływ, urządzenie, źródło */
export const openConn = c => open('Otwarte połączenie', ['c', c.agent, c.dir, c.proc, c.ip, c.port].join('|'), async () => [
  h('div', { class: 'd-head' }, h('h1', {}, `${c.container || c.proc || 'Nieznany program'} ${c.dir === 'in' ? '←' : '→'} ${c.name || c.ip}`)),
  part('Skąd to wiemy', chain([{ d: `Agent na ${c.agent} co 3 sekundy czyta listę otwartych połączeń systemu.` }, { d: c.dir === 'in' ? `Program nasłuchuje na porcie ${c.port}, więc to ktoś połączył się do niego.` : 'Program nie nasłuchuje na tym porcie, więc sam rozpoczął połączenie.' }])),
  part('Dane', facts(fact('Adres', c.name ? `${c.name} (${c.ip})` : c.ip, { open: () => openIP(c.ip), f: 'ip', v: c.ip }), fact('Ocena', vlabel(c.verdict || 'normal')), fact('Kierunek', c.dir === 'in' ? 'Przychodzące' : 'Wychodzące'), fact('Program', c.proc || 'Nieznany'), fact('Kontener', c.container), fact('Port', String(c.port)), fact('Maszyna', c.agent, { open: () => openEntity('agent', c.agent), f: 'agent' }), fact('Równoległe połączenia', String(c.open)), fact('Położenie', place(c.geo)), fact('Operator', c.geo?.org), fact('Otwarte od', exact(c.first))))])
export const openFlow = (r, amount, agent) => open('Przepływ danych', ['p', r.src, r.dst, r.port].join('|'), async () => [
  h('div', { class: 'd-head' }, h('h1', {}, `${r.src_name || r.src} → ${r.dst_name || r.dst}`)),
  part('Skąd to wiemy', chain([{ d: agent.endsWith('(NetFlow)') ? `Router przysłał podsumowanie tej rozmowy (${agent}).` : `Agent na ${agent} policzył pakiety na karcie sieciowej.` }, { d: 'Stronę, która zaczęła rozmowę, rozpoznajemy po numerach portów: serwer ma zwykle niższy.' }, r.dst_name && r.dst_name.includes('.') ? { d: 'Nazwa pochodzi z zapytania DNS albo z początku połączenia TLS.' } : null])),
  part('Dane', facts(fact('Skąd', r.src_name ? `${r.src_name} (${r.src})` : r.src, { open: () => openIP(r.src) }), fact('Dokąd', r.dst_name ? `${r.dst_name} (${r.dst})` : r.dst, { open: () => openIP(r.dst) }), fact('Ocena drugiej strony', vlabel(r.verdict)), fact('Usługa', r.app), fact('Port', r.port ? String(r.port) : ''), fact('Kraj', country(r.geo.cc)), fact('Operator', r.geo.org), fact('Ilość', amount(r.v))))])
export const devName = d => d.custom || d.name || (d.vendor ? 'Urządzenie ' + d.vendor : 'Nieznane urządzenie')
export const openDevice = mac => open('Urządzenie', 'd' + mac, async () => {
  const d = (await api('devices')).devices.find(x => x.mac === mac)
  if (!d) throw new Error('tego urządzenia nie ma już na liście')
  const save = name => guard(async () => { await post('devices', { mac, name }, 'PUT'); toast('Zapisano'); redraw(); app.reload() })()
  const f = h('form', { class: 'form' }, h('label', { class: 'wide' }, 'Nazwa', h('input', { type: 'text', name: 'n', value: d.custom, placeholder: d.name || 'Drukarka, piętro 2', maxlength: 80 })), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, d.known ? 'Zapisz nazwę' : 'Zapisz i oznacz jako znane'), btn('Usuń z listy', guard(async () => { if (!confirm('Usunąć? Gdy urządzenie wróci, będzie znów nowe.')) return; await api('devices?mac=' + encodeURIComponent(mac), { method: 'DELETE' }); close(); app.reload() }), 'plain')))
  f.onsubmit = e => { e.preventDefault(); save(new FormData(f).get('n')) }
  return [h('div', { class: 'd-head' }, h('h1', {}, devName(d)), h('p', {}, d.known ? 'Znane urządzenie' : h('b', { class: 'v' }, mark('watch'), 'Nowe, niepotwierdzone'))), admin() ? part('Oznacz', f) : null,
    part('Dane', facts(fact('Adres IP', d.ip, { open: () => openIP(d.ip) }), fact('Adres sprzętowy (MAC)', d.mac), fact('Producent', d.vendor || (d.random ? 'Ukryty: urządzenie używa losowego adresu' : 'Nieznany')), fact('Nazwa z UniFi', d.name), fact('Połączenie', d.how), fact('Sieć', d.guest ? 'Dla gości' : ''), fact('Pierwszy raz', exact(d.first)), fact('Ostatnio', exact(d.last)))),
    part('Skąd to wiemy', chain([{ d: 'Urządzenie rozpoznajemy po adresie sprzętowym, bo adres IP może się zmienić.' }, { d: d.how || d.name ? 'Zobaczyło je UniFi.' : 'Zobaczył je agent w tablicy sąsiadów sieciowych serwera.' }, d.vendor ? { d: 'Producenta podaje początek adresu sprzętowego według rejestru IEEE.' } : null]))]
})
export const STATE = { ok: 'Rozpoznawane', partial: 'Częściowo', none: 'Nic o dostępie', silent: 'Cisza', skipped: 'Pomijane' }
export const stateChip = x => h('span', { class: 'v' }, h('i', { class: 'led ' + x, 'aria-hidden': 'true' }), STATE[x])
export const openSource = (agent, name) => open('Źródło danych', 's' + agent + '|' + name, async () => {
  const d = await api('source?' + new URLSearchParams({ agent, name })), x = d.source
  const skip = on => guard(async () => { await post('source', { agent, name, skip: on }); toast(on ? 'Agent przestanie to czytać w ciągu minuty' : 'Agent wróci do czytania w ciągu minuty'); redraw(); app.reload() })()
  return [h('div', { class: 'd-head' }, h('h1', {}, name), h('p', { class: 'soft' }, agent), h('div', { class: 'acts' }, btn('Zdarzenia z tego źródła', () => goTo('zdarzenia', [['source', name], ['agent', agent]])), admin() ? x.state === 'skipped' ? btn('Czytaj znowu', () => skip(false), 'main') : btn('Pomijaj to źródło', () => skip(true), x.can_skip && !x.events ? 'main' : 'plain') : null)),
    part('Co to znaczy', h('p', {}, stateChip(x.state)), h('p', {}, x.why), x.hint ? h('p', {}, x.hint) : null, x.can_skip && !x.events && x.state !== 'skipped' ? h('p', { class: 'soft' }, 'Możesz je bezpiecznie pominąć. Zmniejszy to ruch między agentem a serwerem i niczego nie ukryje.') : null),
    part('Dane', facts(fact('Linie', nf.format(x.lines)), fact('Zdarzenia', nf.format(x.events)), fact('Bez informacji o dostępie', nf.format(x.lines - x.known)), fact('Rozpoznany format', x.format), fact('Ostatnio', exact(x.last)), fact('Liczone od', exact(d.since)))),
    d.patterns.length ? part('Najczęstsze nierozpoznane wpisy', h('p', { class: 'soft' }, 'Podobne linie są połączone, a pokazany jest ostatni przykład.'), h('div', { class: 'pats' }, d.patterns.map(p => h('details', { open: d.patterns.length < 4 }, h('summary', {}, h('span', { class: 'cut' }, p.text), h('b', { class: 'num' }, `${nf.format(p.n)}×`)), h('pre', {}, p.text)))), d.other ? h('p', { class: 'soft' }, `Oraz ${nf.format(d.other)} innych.`) : null) : null,
    d.events.length ? part('Ostatnie rozpoznane zdarzenia', evTable('src', d.events)) : null]
})
export const openGroup = l => open('Adresy w jednym miejscu', 'g' + l.map(x => x.ip).join(), async () => [h('div', { class: 'd-head' }, h('h1', {}, place(l[0]) || 'To samo miejsce'), h('p', { class: 'soft' }, `Adresy: ${l.length}`)),
  table('grp', [{ t: 'Adres', s: p => p.name || p.ip, f: p => two(p.name || p.ip, p.name && p.ip) }, { t: 'Ocena', f: p => vlabel(p.v) }, { t: 'Położenie', s: place, f: place }, { t: 'Ostatnio', r: 1, s: p => p.last, f: p => when(p.last) }], l, p => openIP(p.ip))])
export const openReport = () => open('Raport', 'raport', async () => {
  const { report, ntfy, at } = await api('report')
  return [h('div', { class: 'd-head' }, h('h1', {}, cap(report.title.replace('Portier: ', ''))), h('p', { class: 'soft' }, 'Ostatnie 24 godziny')), chain(report.lines.map(l => ({ d: l }))),
    h('p', { class: 'soft' }, !ntfy ? 'Żeby dostawać raport na telefon, podłącz ntfy w Ustawieniach.' : at === 'off' ? 'Codzienne wysyłanie jest wyłączone.' : `Codziennie o ${at} trafia na ntfy.`),
    ntfy && admin() ? btn('Wyślij teraz', guard(async () => { await post('report'); toast('Wysłano na ntfy') }), 'main') : null]
})
