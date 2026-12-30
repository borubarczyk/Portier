// Panel szczegółów. Każdą pozycję w każdym widoku da się tu otworzyć, a z niej
// przejść dalej; „Wstecz” cofa o jeden krok, a nie zamyka całości.
import { $, h, s, st, app, api, post, admin, kids, icon, guard, toast, btn, empty, sec, two, table, bars, SEVS, mark, vlabel, sev, urg, color, VERDICT, country, place, nf, when, exact, stamp, size, rate, codeChip, cap, tip, span, raw, named, LOC, T } from './ui.js'
import { F, FIELDS, addTerm, hash, params, valueLabel, shown } from './filter.js'
import { addrForm, ratingOf } from './forms.js'
import { threatPart } from './threats.js'
import { blockPart } from './blocks.js'
import { askDNS } from './dns.js'

const dr = $('#drawer'), shade = $('#shade')
let stack = [], back = null, seq = 0

async function render() {
  const my = ++seq, top = stack[stack.length - 1], keep = dr.dataset.key === top.key ? dr.scrollTop : 0
  const body = kids([await top.make()])
  if (my !== seq || !stack.length) return
  tip.hidden = true
  dr.replaceChildren(h('div', { class: 'd-bar' }, stack.length > 1 ? h('button', { class: 'icon-btn', 'aria-label': 'Wstecz', onclick: () => { stack.pop(); render() } }, icon('back')) : null, h('span', { class: 'soft' }, top.kind), h('button', { class: 'icon-btn', 'aria-label': 'Zamknij', onclick: close }, icon('close'))), ...body)
  dr.dataset.key = top.key; dr.setAttribute('aria-label', T(top.kind))
  if (dr.hidden) { dr.hidden = shade.hidden = false; document.body.style.overflow = 'hidden' }
  dr.scrollTop = keep; if (!dr.contains(document.activeElement)) dr.focus()
}
export const open = (kind, key, make) => guard(async () => {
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
// Wartość z filtrem bez osobnej etykiety to dana (konto, maszyna), więc zostaje surowa.
export const fact = (n, v, o = {}) => v === null || v === undefined || v === '' ? null : h('div', { class: 'fact' }, h('dt', {}, n), h('dd', {}, o.open ? h('button', { type: 'button', class: 'linkish', onclick: o.open }, o.f ? shown(o.f, v) : v) : h('span', {}, o.f ? shown(o.f, v) : v), o.f ? h('button', { type: 'button', class: 'mini', title: 'Pokaż tylko takie', onclick: () => filterBy(o.f, o.v ?? v, o.l) }, 'Filtruj') : null))
export const facts = (...k) => h('dl', { class: 'facts' }, k)
export const part = (t, ...k) => { const b = kids(k); return b.length ? h('section', { class: 'd-part' }, sec(t), b) : null }
// Łańcuch węzłów: skąd wiemy to, co wiemy.
export const chain = steps => h('ol', { class: 'chain' }, kids(steps).map(x => h('li', { class: x.cls || null }, x.t ? h('b', {}, x.t) : null, h('span', {}, x.d || x))))
const evTable = (id, l) => table(id, [
  { t: 'Kiedy', f: e => h('span', { class: 'num' }, stamp(e.ts)) }, { t: 'Co się stało', f: e => h('span', {}, e.code ? [codeChip(e.status, e.code), ' '] : null, e.text) }
], l, e => openEvent(e.id), 30, { file: false })
const rows = (l, f, act) => h('ul', { class: 'kv' }, l.map(x => { const [a, b, m] = f(x); return h('li', {}, act ? h('button', { type: 'button', class: 'linkish', onclick: () => act(x) }, m || null, a) : h('span', {}, m || null, a), h('span', { class: 'num' }, b)) }))
const res = x => [x.ok ? `udane ${nf.format(x.ok)}` : '', x.fail ? `nieudane ${nf.format(x.fail)}` : ''].filter(Boolean).join(', ') || `${nf.format(x.n)}×`

// Szczegóły złożone z samych faktów: [nazwa, wartość, co otwiera].
export const openFacts = (kind, key, title, sub, list, why, ...acts) => open(kind, key, async () => [h('div', { class: 'd-head' }, h('h1', {}, title), sub ? h('p', { class: 'soft' }, sub) : null, h('div', { class: 'acts' }, acts)),
  part('Dane', facts(list.map(([n, v, act]) => fact(n, v, act ? { open: act } : {})))), part('Skąd to wiemy', chain(why.map(d => ({ d }))))])

/* zdarzenie */
export const openEvent = id => open('Zdarzenie', 'e' + id, async () => {
  const d = await api('event?id=' + id), e = d.event
  return [h('div', { class: 'd-head' }, h('h1', {}, e.text), h('p', { class: 'soft' }, exact(e.ts))),
    part('Skąd to wiemy', chain([...d.why.map(x => ({ d: x })), d.info ? { t: `Ocena adresu: ${VERDICT[d.info.verdict]}`, d: h('button', { type: 'button', class: 'linkish', onclick: () => openIP(e.ip) }, `Zobacz, z czego wynika ${d.info.score}/100`), cls: 'last ' + d.info.verdict } : null])),
    part('Dane', facts(
      fact('Adres', e.ip && nameIP(e.name, e.ip), { open: () => openIP(e.ip), f: 'ip', v: e.ip }), fact('Kraj', country(e.cc), { f: 'country', v: e.cc, l: country(e.cc) }),
      fact('Konto', e.user, { open: () => openEntity('user', e.user), f: 'user' }), fact('Rodzaj', d.kind, { f: 'kind', v: e.kind, l: d.kind }), fact('Usługa', d.service, { open: () => openEntity('service', e.service, d.service), f: 'service', v: e.service, l: d.service }),
      fact(e.kind === 'web' || e.path ? 'Strona' : e.service === 'windows-local' ? 'Komputer' : 'Cel', e.target, e.kind === 'net' || e.service === 'windows-local' ? {} : { open: () => openEntity('site', e.target), f: 'site' }), fact('Żądanie', raw(e.path && `${e.method} ${e.path}`)), fact('Odpowiedź', e.code && [codeChip(e.status), ' ', e.code], { f: 'code', v: e.status, l: `${e.status} ${e.code}` }),
      fact('Port', !e.path && e.status ? String(e.status) : ''), fact('Wynik', { ok: 'Udane', fail: 'Nieudane' }[e.outcome], { f: 'outcome', v: e.outcome }), fact('Powód', d.tag, { f: 'tag', v: e.tag, l: d.tag }), fact(e.kind === 'net' ? 'Reguła zapory' : e.service === 'windows-local' ? 'Program' : 'Program gościa', raw(e.ua)),
      fact('Maszyna', e.agent, { open: () => openEntity('agent', e.agent), f: 'agent' }), fact('Źródło', e.source, { open: () => openSource(e.agent, e.source), f: 'source' }), fact('Waga', sev(e.sev)))),
    d.conn ? part('Przebieg połączenia', h('p', { class: 'soft' }, 'Kiedy się skończyło, ile danych przesłano i czy ktoś się zalogował.'), btn('Pokaż przebieg', () => openConn(d.conn))) : null,
    e.raw ? part('Oryginalny wpis z logu', h('pre', {}, e.raw)) : null,
    d.near.length ? part('Ten sam adres, 10 minut przed i po', evTable('near', d.near)) : null]
})

/* co robi urządzenie: zużycie, rozmówcy, programy i alarmy */
const USE = [{ i: 0, name: 'Pobrane', color: 'var(--c2)' }, { i: 1, name: 'Wysłane', color: 'var(--c3)' }]
async function usageParts(ip, mac = '') {
  const d = await api('usage?' + new URLSearchParams({ ip, mac, h: F.h })), all = d.down + d.up, warn = d.alerts.filter(a => !a.ack && !a.muted)
  const pace = d.usual < 0 ? 'Za mało historii, żeby powiedzieć, co jest typowe. Potrzeba trzech dni.' : d.today > d.usual * 3 && d.today > 1e8 ? `W ostatniej dobie ${size(d.today)}, dużo więcej niż zwykle (${size(d.usual)}).` : `W ostatniej dobie ${size(d.today)}, zwykle ${size(d.usual)}.`
  return [d.alerts.length ? part('Alarmy', h('ul', { class: 'kv' }, d.alerts.map(a => h('li', {}, h('button', { type: 'button', class: 'linkish', onclick: () => openAlert(a.id) }, h('i', { class: 'sev s' + (a.ack || a.muted ? 0 : a.urg) }), ' ', a.title), h('span', { class: 'num' }, when(a.ts)))))) : null,
    part('Zużycie danych', all ? [h('p', {}, `Pobrane ${size(d.down)}, wysłane ${size(d.up)}. `, h('span', { class: 'soft' }, pace)), bars({ data: d.data, from: d.from, step: d.step, series: USE, height: 90, label: 'Zużycie danych w czasie', fmt: size })] : h('p', { class: 'soft' }, 'Brak pomiaru w tym okresie. Ruch mierzy agent albo router przez NetFlow.')),
    d.peers.length ? part('Z kim rozmawia najwięcej', h('ul', { class: 'kv' }, d.peers.map(p => h('li', {}, h('button', { type: 'button', class: 'linkish', onclick: () => openFlow(ip, p.ip, d.agent) }, mark(p.verdict), named(p.name || p.ip), p.geo.cc ? h('span', { class: 'soft' }, ' ', country(p.geo.cc)) : null), h('span', { class: 'num' }, `↓ ${size(p.down)}  ↑ ${size(p.up)}`))))) : null,
    d.owner ? part('Programy z otwartym połączeniem', d.progs.length ? h('ul', { class: 'kv' }, d.progs.map(p => h('li', {}, h('span', {}, raw(p.who), p.label ? [' (', p.label, ')'] : ''), h('span', { class: 'num' }, nf.format(p.n))))) : h('p', { class: 'soft' }, 'Teraz żaden.')) : null, warn]
}
const usagePart = async (ip, mac) => (await usageParts(ip, mac)).slice(0, -1)

/* adres */
export const openIP = ip => open('Adres', 'i' + ip, async () => {
  const [d, t, book, dns] = await Promise.all([api('ip?h=' + F.h + '&ip=' + encodeURIComponent(ip)), api(`entity?h=${F.h}&f=${encodeURIComponent('ip:' + ip)}`), api('addresses'), admin() ? api(`dns?h=${F.h}&ip=${encodeURIComponent(ip)}`) : []])
  const i = d.info, saved = book.find(b => b.ip === ip), sum = d.why.reduce((a, x) => a + x.points, 0), use = i.private ? await usagePart(ip) : null
  const again = () => { redraw(); app.reload() }
  return [h('div', { class: 'd-head' }, h('h1', {}, named(i.name || i.ip)), h('p', { class: 'soft num' }, i.name ? i.ip : ''), h('div', { class: 'acts' }, btn('Pokaż tylko ten adres', () => filterBy('ip', ip, i.name ? `${i.name} (${ip})` : ip)), btn('Wszystkie zdarzenia', () => filterBy('ip', ip, i.name ? `${i.name} (${ip})` : ip, 'zdarzenia'), 'plain'))),
    h('div', { class: 'story' }, d.story.map(x => h('p', {}, x)), d.dns ? h('p', {}, 'Nazwa z serwera DNS ', raw(d.dns.server), ': ', raw(d.dns.name), '.') : null, d.domain ? h('p', {}, 'Nazwa widziana w sieci: ', raw(d.domain + '.')) : null, d.moved[0] + d.moved[1] ? h('p', {}, `Przesłane dane: odebrał ${size(d.moved[0])}, wysłał ${size(d.moved[1])}.`) : null),
    admin() && !i.private ? blockPart(ip) : null, use,
    d.conns.length ? part('Połączenia', h('p', {}, d.conns.some(c => c.state === 'live') ? h('b', {}, 'Połączony teraz.') : `Teraz niepołączony. Ostatnio ${when(Math.max(...d.conns.map(c => c.last)))}.`, d.conns.some(c => c.login.state === 'ok') ? ' Ktoś zalogował się z tego adresu.' : ''), table('ipconn', connCols(true).filter((_, i) => [0, 2, 3, 5, 7].includes(i)), d.conns, c => openConn(c.id), 8)) : null,
    part('Z czego wynika ocena', h('div', { class: 'meter' }, vlabel(i.verdict), h('i', { 'aria-hidden': 'true' }, h('u', { style: `width:${i.score}%;background:${color(i.manual ? 'normal' : i.verdict)}` }), h('b', { style: 'left:20%' }), h('b', { style: 'left:60%' })), h('span', { class: 'num' }, `${i.score}/100`)),
      d.why.length ? h('table', { class: 'plain' }, h('thead', {}, h('tr', {}, h('th', {}, 'Powód'), h('th', { class: 'r' }, 'Ile razy'), h('th', { class: 'r' }, 'Punkty'))), h('tbody', {}, d.why.map(x => h('tr', {}, h('td', {}, x.text), h('td', { class: 'r' }, nf.format(x.count)), h('td', { class: 'r' }, x.points.toLocaleString(LOC)))), h('tr', {}, h('td', {}, h('b', {}, 'Razem')), h('td', {}), h('td', { class: 'r' }, h('b', {}, `${Math.min(100, Math.round(sum))}`))))) : h('p', { class: 'soft' }, 'Nic podejrzanego, więc zero punktów.'),
      h('p', { class: 'soft note-s' }, i.manual ? 'Tę ocenę ustawiono ręcznie, więc punkty jej nie zmieniają.' : `Od 20 punktów adres jest podejrzany, od 60 uznajemy, że atakuje. Punkty słabną o połowę co ${d.half.toLocaleString(LOC)} dni bez nowych zdarzeń.`)),
    d.lists.length ? part('Na listach zagrożeń', threatPart(d.lists)) : null,
    admin() ? part(saved ? 'Twoje oznaczenie' : 'Oznacz ten adres', addrForm(saved ? { ...saved, saved: true } : { ip, name: i.name && !i.name.startsWith('Sieć lokalna') ? i.name : '', trusted: i.verdict === 'known', rating: i.manual && i.verdict !== 'known' ? i.verdict : '' }, false, again)) : saved ? part('Oznaczenie', h('p', {}, raw([saved.name, saved.group].filter(Boolean).join(' · ')), saved.name || saved.group ? ' · ' : '', VERDICT[ratingOf(saved)])) : null,
    t.n ? part('Kiedy', bars({ data: t.chart, from: t.from, step: t.step, series: SEVS, height: 70, label: 'Zdarzenia w czasie' })) : null,
    part('Dane', facts(fact('Położenie', place(i.geo), { f: 'country', v: i.geo.cc, l: country(i.geo.cc) }), fact('Operator', i.geo.org, { f: 'org' }), fact('Sieć', i.private ? 'Lokalna' : 'Internet', { f: 'scope', v: i.private ? 'lan' : 'wan' }), fact('Pierwszy raz', exact(i.first)), fact('Ostatnio', exact(i.last)), fact('Żądania WWW od początku', i.web ? `${nf.format(i.web)}, odrzucone ${nf.format(i.web_err)}` : ''), fact('Logowania od początku', i.login_ok + i.login_fail ? `udane ${nf.format(i.login_ok)}, nieudane ${nf.format(i.login_fail)}` : ''))),
    admin() ? askDNS(ip, i.private) : null,
    d.users.length ? part('Konta', rows(d.users, u => [raw(u.name), res(u)], u => openEntity('user', u.name))) : null,
    d.codes.length ? part('Co odpowiedział serwer', rows(d.codes, c => [c.text, `${nf.format(c.n)}×`, codeChip(c.code)])) : null,
    d.sites.length ? part('Odwiedzane strony', rows(d.sites, x => [raw(x.name), `${nf.format(x.n)}×, odrzucone ${nf.format(x.fail)}`], x => openEntity('site', x.name))) : null,
    dns.length ? part('O jakie strony pytał (DNS)', rows(dns.slice(0, 25), x => [raw(x.domain), `${nf.format(x.n)}×${x.blocked ? `, zablokowane ${nf.format(x.blocked)}` : ''}`])) : null,
    d.events.length ? part('Historia', evTable('iphist', d.events)) : null]
})

/* dowolna cecha: konto, strona, maszyna, usługa… */
export const openEntity = (f, v, label) => open(FIELDS[f][0], f + v, async () => {
  const d = await api(`entity?h=${F.h}&f=${encodeURIComponent(f + ':' + v)}`), T = d.top, l = label || valueLabel(f, v)
  const topL = (t, k, act) => k !== f && T[k].length ? part(t, rows(T[k], x => [k === 'ip' ? named(x.label) : shown(k, x.label), res(x), k === 'ip' ? mark(x.verdict) : null], act)) : null
  return [h('div', { class: 'd-head' }, h('h1', {}, shown(f, l)), h('div', { class: 'acts' }, btn('Filtruj cały panel', () => filterBy(f, v, l)), btn('Wszystkie zdarzenia', () => filterBy(f, v, l, 'zdarzenia'), 'plain'))),
    !d.n ? empty('W wybranym okresie nic się tu nie działo. Wybierz dłuższy okres u góry.') : [
      h('div', { class: 'nums' }, [['Zdarzenia', d.n], ['Adresy', d.ips], ['Udane logowania', d.ok], ['Nieudane', d.fail], ['Błędy serwera', d.errors]].filter(x => x[1]).map(([n, x]) => h('div', {}, h('strong', {}, nf.format(x)), h('span', {}, n)))),
      part('Kiedy', bars({ data: d.chart, from: d.from, step: d.step, series: SEVS, height: 90, label: 'Zdarzenia w czasie' }), facts(fact('Pierwszy raz w tym okresie', exact(d.first)), fact('Ostatnio', exact(d.last)))),
      topL('Adresy', 'ip', x => openIP(x.name)), topL('Konta', 'user', x => openEntity('user', x.name)), topL('Strony', 'site', x => openEntity('site', x.name)),
      d.codes.length ? part('Kody odpowiedzi', rows(d.codes, c => [c.text, `${nf.format(c.n)}×`, codeChip(c.code)])) : null, T.path.length ? part('Najczęstsze żądania', rows(T.path, x => [raw(x.name), `${nf.format(x.n)}×`])) : null,
      topL('Usługi', 'service', x => openEntity('service', x.name, x.label)), topL('Maszyny', 'agent', x => openEntity('agent', x.name)), topL('Powody', 'tag', x => openEntity('tag', x.name, x.label)),
      part('Ostatnie zdarzenia', evTable('ent', d.events))]]
})

/* alarm */
const mutePart = (a, short) => {
  const pick = h('select', { 'aria-label': T('Na jak długo') }, [[1, 'na dobę'], [7, 'na 7 dni'], ...short ? [] : [[30, 'na 30 dni'], [0, 'na stałe']]].map(([v, n]) => h('option', { value: v, selected: v === 7 }, n)))
  return part('Nie alarmuj o tym więcej', h('p', { class: 'soft' }, 'Dotyczy tylko tej sprawy w tym miejscu. Kolejne takie alarmy zapiszą się w historii, ale nie zadzwonią. Cofniesz to w Ustawieniach, w „Ocena i alarmy”.', short ? ' To może być oznaka włamania, więc najdłużej na 7 dni.' : ''),
    h('div', { class: 'acts' }, pick, btn('Wycisz', guard(async () => { await post('mutes', { id: a.id, days: +pick.value }); toast('Wyciszono'); app.count(); redraw(); app.reload() }))))
}
export const ack = (id, undo) => guard(async () => { await api(`ack?id=${id}${undo ? '&undo=1' : ''}`, { method: 'POST' }); toast(undo ? 'Alarm otwarty ponownie' : 'Oznaczono jako sprawdzone'); app.count(); redraw(); app.reload() })()
export const openAlert = id => open('Alarm', 'a' + id, async () => {
  const d = await api('alert?id=' + id), a = d.alert
  const flow = d.flow ? await flowParts(d.flow.a, d.flow.b, d.flow.agent, a.ts).catch(() => null) : null
  return [h('div', { class: 'd-head' }, h('h1', {}, a.title), h('p', { class: 'soft' }, exact(a.ts)), h('div', { class: 'acts' }, admin() ? a.ack ? btn('Otwórz ponownie', () => ack(id, true)) : btn('Oznacz jako sprawdzone', () => ack(id), 'main') : null, a.ip ? btn('Pokaż adres', () => openIP(a.ip)) : null, d.cert ? btn('Pokaż certyfikat', () => app.openCert(d.cert)) : null, d.flow ? btn('Pokaż, co to za ruch', () => openFlow(d.flow.a, d.flow.b, d.flow.agent, a.ts)) : null, d.port ? btn('Pokaż port', () => app.openPort(d.port)) : null)),
    h('div', { class: 'story' }, h('p', {}, a.text)),
    a.todo && !flow ? part('Co zrobić', h('p', {}, a.todo)) : null, flow ? [flow.main, flow.rest] : null,
    part('Dlaczego ten alarm', chain([d.why ? { t: 'Warunek', d: d.why } : null, { t: 'Spełniony', d: exact(a.ts) }, d.info ? { t: `Ocena adresu dziś: ${VERDICT[d.info.verdict]}`, d: `${d.info.score}/100`, cls: 'last ' + d.info.verdict } : null, a.ack ? { t: 'Sprawdzone', d: raw([a.ack_by, exact(a.ack_ts)].filter(Boolean).join(', ')) || 'automatycznie' } : null, a.muted ? { t: 'Wyciszony', d: 'Adres oznaczono później jako zaufany.' } : null])),
    part('Dane', facts(fact('Pilność', urg(a.urg)), fact('Rodzaj', a.kind), fact('Gdzie', raw(a.where)), fact('Adres', a.ip, { open: () => openIP(a.ip), f: 'ip' }))),
    d.mute && admin() && !a.muted ? mutePart(a, d.mute.short) : null,
    d.events.length ? part('Co działo się w ciągu godziny przed alarmem', evTable('al', d.events)) : null]
})

/* połączenie, przepływ, urządzenie, źródło */
// Odpowiedź „nie wiadomo” zawsze podaje powód, żeby nie wyglądała na błąd.
const CST = { live: ['ok', 'Trwa'], ended: ['', 'Zakończone'], unknown: ['bad', 'Nie wiadomo'] }
export const connState = c => h('span', { class: 'v' }, h('i', { class: 'led ' + CST[c.state][0], 'aria-hidden': 'true' }), c.state === 'live' ? h('b', {}, CST.live[1]) : CST[c.state][1])
export const connWho = c => c.container || c.proc || 'Nieznany program'
const whoT = c => raw(c.container || c.proc) || connWho(c)
// „nazwa (adres)” albo sam adres.
const nameIP = (n, ip) => n ? [named(n), ` (${ip})`] : ip
const connEnd = c => c.ended || (c.state === 'live' ? Date.now() : c.last)
export const connSpan = c => span(connEnd(c) - c.first)
export const connData = c => c.down < 0 ? h('span', { class: 'soft' }, 'Nie zmierzono') : h('span', { class: 'num' }, `↓ ${size(c.down)}  ↑ ${size(c.up)}`)
export const connLogin = l => l.state === 'ok' ? h('b', {}, l.text) : h('span', { class: l.state === 'fail' ? null : 'soft' }, l.text)
export const connCols = own => [
  own ? null : { t: 'Adres', s: c => c.name || c.ip, f: c => h('span', { class: 'cellname' }, h('b', { class: 'v' }, mark(c.verdict), named(c.name || c.ip)), h('small', { class: 'num' }, c.name ? c.ip : c.private ? 'Sieć lokalna' : country(c.geo.cc))) },
  { t: 'Program', s: connWho, f: c => two(whoT(c), `${c.label ? c.label.split(' (')[0] + ', ' : ''}port ${c.port}`) },
  { t: 'Maszyna', x: c => (c.dir === 'in' ? 'do ' : 'z ') + c.agent, s: c => c.dir, f: c => h('span', {}, c.dir === 'in' ? '→ ' : '← ', raw(c.agent)) },
  { t: 'Stan', s: c => c.state, f: connState },
  { t: 'Początek', s: c => c.first, f: c => h('span', { class: 'num' }, stamp(c.first)) },
  { t: 'Koniec', s: connEnd, x: c => c.ended || '', f: c => c.ended ? h('span', { class: 'num' }, stamp(c.ended)) : '' },
  { t: 'Trwało', l: 'trwało', s: c => connEnd(c) - c.first, f: connSpan },
  { t: 'Dane', s: c => c.down + c.up, f: connData },
  { t: 'Logowanie', l: 'logowanie', s: c => c.login.state, f: c => connLogin(c.login) }].filter(Boolean)
const ans = (t, v, why) => h('div', { class: 'ans' }, h('dt', {}, t), h('dd', {}, h('b', {}, v), why ? h('p', { class: 'soft' }, why) : null))
const inbound = c => c.dir === 'in'
export const openConn = id => open('Połączenie', 'c' + id, async () => {
  const { conn: c, metered } = await api('conn?id=' + id), netflow = 'Pokaże je router, jeśli włączysz w nim NetFlow lub IPFIX na port 2055 Portiera.'
  return [h('div', { class: 'd-head' }, h('h1', {}, named(c.name || c.ip), inbound(c) ? ' → ' : ' ← ', whoT(c)), h('p', { class: 'soft' }, inbound(c) ? `Ktoś połączył się z ${c.agent}.` : `${c.agent} połączył się na zewnątrz.`), h('div', { class: 'acts' }, btn('Pokaż adres', () => openIP(c.ip)), btn('Wszystkie połączenia adresu', () => goTo('polaczenia', [['ip', c.ip, c.name ? `${c.name} (${c.ip})` : c.ip]]), 'plain'))),
    part('Najważniejsze', h('dl', { class: 'answers' },
      ans('Czy trwa teraz?', connState(c), c.state === 'unknown' ? `Agent na ${c.agent} milczy, więc nie wiadomo, czy połączenie nadal trwa. Ostatnio widziane ${exact(c.last)}.` : ''),
      ans('Kiedy się zaczęło?', exact(c.first)),
      ans('Kiedy się skończyło?', c.ended ? exact(c.ended) : c.state === 'live' ? 'Jeszcze się nie skończyło' : 'Nie wiadomo', c.lost ? 'Dokładny koniec przypadł, gdy agent nie wysyłał danych. To ostatnia chwila, w której połączenie na pewno trwało.' : ''),
      ans('Ile trwało?', connSpan(c), c.n > 1 ? `W tym czasie łączył się ${nf.format(c.n)} razy z przerwami krótszymi niż minuta.` : ''),
      ans('Który program?', [whoT(c), raw(c.container && c.proc ? ` (${c.proc})` : '')], c.label),
      ans('Ile danych przesłano?', c.down < 0 ? 'Nie zmierzono' : `Maszyna odebrała ${size(c.down)}, wysłała ${size(c.up)}`, c.down >= 0 ? 'To wartość zmierzona od chwili, gdy Portier zobaczył połączenie. Przy bardzo dużym ruchu może być zaniżona.' : metered ? 'Połączenie było za krótkie albo nie dało się go pewnie dopasować do zmierzonego ruchu.' : `Agent na tej maszynie nie mierzy ruchu. Zaktualizuj go albo uruchom z prawami administratora. ${netflow}`),
      ans('Czy ktoś się zalogował?', c.login.text, c.login.why)),
      c.login.event ? btn('Pokaż logowanie', () => openEvent(c.login.event)) : null),
    part('Skąd to wiemy', chain([{ d: `Agent na ${c.agent} co 3 sekundy czyta listę otwartych połączeń TCP systemu. Krótszych może nie zauważyć.` }, { d: inbound(c) ? `Program nasłuchuje na porcie ${c.port}, więc to ktoś połączył się do niego.` : 'Program nie nasłuchuje na tym porcie, więc sam rozpoczął połączenie.' }, { d: c.state === 'live' ? 'Połączenie jest na ostatniej liście, więc trwa.' : c.ended ? 'Połączenie zniknęło z listy, więc się skończyło.' : 'Agent przestał przysyłać listę.' }])),
    part('Dane', facts(fact('Adres', nameIP(c.name, c.ip), { open: () => openIP(c.ip), f: 'ip', v: c.ip }), fact('Ocena', vlabel(c.verdict)), fact('Położenie', place(c.geo)), fact('Operator', raw(c.geo.org)), fact('Maszyna', c.agent, { open: () => openEntity('agent', c.agent), f: 'agent' }), fact('Port', String(c.port)), fact('Najwięcej równoległych', nf.format(c.peak))))]
})
export const openP2P = g => open('Program torrent', 'p' + g.agent + '|' + g.who, async () => {
  const d = await api('conns?' + params({ group: g.agent + '|' + g.who })), n = d.groups.find(x => x.agent === g.agent && x.who === g.who) || g
  return [h('div', { class: 'd-head' }, h('h1', {}, raw(n.who), ' na ', raw(n.agent)), h('p', { class: 'soft' }, 'To inni użytkownicy sieci torrent, z którymi program wymienia pliki. Tak działa każdy klient torrentów, więc same połączenia nie są powodem do niepokoju.')),
    h('div', { class: 'nums' }, [['Trwa', nf.format(n.live)], ['Zakończone', nf.format(n.ended)], ['Adresy', nf.format(n.ips)], ['Dane', n.down < 0 ? 'Nie zmierzono' : `↓ ${size(n.down)} ↑ ${size(n.up)}`]].map(([a, b]) => h('div', {}, h('strong', {}, b), h('span', {}, a)))),
    part('Połączenia', table('p2p', [connCols()[0], ...connCols().slice(3, 5), ...connCols().slice(6, 8)], d.rows, c => openConn(c.id), 40, { all: async () => (await api('conns?all=1&' + params({ group: g.agent + '|' + g.who }))).rows }), d.total > d.rows.length ? h('p', { class: 'soft' }, `Widać ${d.rows.length} z ${nf.format(d.total)}.`) : null, h('p', { class: 'soft note-s' }, 'To połączenia trwające teraz oraz te, które przesłały ponad 20 MB albo prowadziły do adresu z listy zagrożeń. Trzymamy je 2 dni, a sumy tak długo jak resztę historii.'))]
})
// Co to za ruch: program, kierunek danych, druga strona i co z tym zrobić.
const LVL = { ok: 'known', ask: 'watch', bad: 'attack', unknown: 'normal' }
const HOW = { conn: 'Agent widział to połączenie na liście systemu.', udp: 'Agent widział, że ten program zajmuje port, którym szły dane.', port: 'Ten program czeka na porcie, którym idzie ten ruch.', guess: 'To domysł po porcie i programach działających na tej maszynie.' }
const askAt = at => at ? { at } : {}
const cmd = t => h('pre', { style: 'white-space:pre-wrap;overflow-wrap:anywhere' }, t)
// Polecenie, które pokaże program, zanim zrobi to agent.
const findCmd = d => d.os === 'windows' ? [`Get-NetTCPConnection -RemoteAddress ${d.peer} | Select-Object State,LocalPort,@{n='Program';e={(Get-Process -Id $_.OwningProcess).Path}}`, d.local ? `Get-NetUDPEndpoint -LocalPort ${d.local} | Select-Object LocalPort,@{n='Program';e={(Get-Process -Id $_.OwningProcess).Path}}` : ''].filter(Boolean).join('\n') : [`sudo ss -tunp | grep '${d.peer}'`, d.local ? `sudo ss -ulnp | grep ':${d.local} '` : ''].filter(Boolean).join('\n')
async function flowParts(a, b, agent, at) {
  const d = await api('flow?' + new URLSearchParams({ a, b, agent, h: F.h, ...askAt(at) })), i = d.info, s = d.sum, all = s.down + s.up, x = d.hist
  const us = () => named(d.in_name || d.in), them = () => named(d.peer_name || d.peer)
  const way = !all ? 'Jeszcze nie zmierzono' : s.down > s.up * 1.5 ? ['Głównie przychodzą do ', us()] : s.up > s.down * 1.5 ? ['Głównie wychodzą z ', us()] : 'Po równo w obie strony'
  const who = d.progs[0], active = x.data.filter(v => v[0] + v[1] > 0).length * x.step / 36e5
  const act = v => v.kind === 'web' ? [h('button', { type: 'button', class: 'linkish', onclick: () => openEntity('site', v.target) }, raw(v.target)), `żądania: ${nf.format(v.n)}, udane: ${nf.format(v.ok)}`] : [[v.target, raw(v.user ? ` · ${v.user}` : '')], `logowania: ${nf.format(v.n)}, udane: ${nf.format(v.ok)}`]
  const main = part('Najważniejsze', h('dl', { class: 'answers' },
    ans('Czy to pożądane?', h('span', { class: 'v' }, mark(LVL[d.level]), d.title), d.why.map((t, n) => [n ? ' ' : '', t])),
    ans('Który program?', d.progs.length ? d.progs.map((p, n) => [n ? ', ' : '', p.conn ? h('button', { type: 'button', class: 'linkish', onclick: () => openConn(p.conn) }, raw(p.who)) : raw(p.who), p.label ? [' (', p.label, ')'] : '']) : 'Nie wiadomo', who ? HOW[who.how] : ''),
    who?.path ? ans('Gdzie leży ten program?', h('span', { style: 'overflow-wrap:anywhere' }, raw(who.path)), 'To plik na dysku maszyny. Nieznany folder, np. tymczasowy, to powód do sprawdzenia.') : null,
    ans('Kiedy?', !x.first ? 'Brak zapisu w tym okresie' : x.last > x.first ? `od ${stamp(x.first)} do ${stamp(x.last + 36e5)}` : `około ${stamp(x.first)}`, x.first ? `Dane szły przez ${nf.format(active)} godz. Znamy godzinę, a nie minuty.` : ''),
    ans('Jak?', d.port ? [d.service ? [d.service, ', '] : '', `port ${d.port}`] : 'Bez portu', d.served ? ['Druga strona połączyła się z ', us(), '.'] : [us(), ' prawdopodobnie zaczął tę rozmowę.']),
    ans('W którą stronę idą dane?', way, all ? [`Odebrane ${size(s.down)}, wysłane ${size(s.up)}.`, !at && d.now[0] + d.now[1] ? ` Teraz ↓ ${rate(d.now[0])} ↑ ${rate(d.now[1])}.` : ''] : ''),
    ans('Kto jest po drugiej stronie?', i.private ? 'Urządzenie w Twojej sieci' : [raw(i.geo.org) || 'Nieznany operator', i.geo.cc ? [', ', country(i.geo.cc)] : ''], d.hosting ? 'To firma, która wynajmuje serwery. Jej nazwa nie mówi, kto z tego serwera korzysta.' : i.private ? '' : 'To dostawca internetu albo firma, do której należy adres, a niekoniecznie ta osoba.')))
  const rest = [x.first ? part('Godzina po godzinie', bars({ data: x.data, from: x.from, step: x.step, series: USE, height: 80, label: 'Dane w czasie', fmt: size })) : null,
    d.acts.length ? part('Co ten adres robił u Ciebie w tym czasie', h('p', { class: 'soft' }, 'To często wyjaśnia, po co szły dane: ktoś oglądał zdjęcia, film albo pobierał pliki.'), rows(d.acts, act)) : i.private ? null : part('Co ten adres robił u Ciebie w tym czasie', h('p', { class: 'soft' }, 'Nie ma go w logach stron ani logowań, więc nie korzystał z Twoich stron przez serwer WWW.')),
    i.private || d.level === 'ok' ? null : part('Co możesz zrobić', chain([
      { d: d.progs.length ? 'Sprawdź, czy znasz ten program i czy powinien teraz przesyłać dane.' : d.owner ? ['Jeśli ruch jeszcze trwa, uruchom na ', raw(d.owner), d.os === 'windows' ? ' w PowerShellu jako administrator:' : ' to polecenie:', cmd(findCmd(d))] : 'Sprawdź, co to za urządzenie i co na nim teraz działa.' },
      { d: 'Znasz ten ruch? Oznacz adres jako zaufany, a następnym razem będzie to od razu widać.' },
      { d: 'Nie znasz? Zamknij program i zobacz, czy ruch ustał. Jeśli nie ustał, zablokuj adres.' }]))]
  return { d, us, them, main, rest }
}
export const openFlow = (a, b, agent, at) => open('Przepływ danych', ['p', a, b].join('|'), async () => {
  const { d, us, them, main, rest } = await flowParts(a, b, agent, at), i = d.info, net = agent.endsWith('(NetFlow)')
  return [h('div', { class: 'd-head' }, h('h1', {}, us(), ' ↔ ', them()), h('p', { class: 'soft num' }, raw([d.in, d.peer].join(' ↔ '))), h('div', { class: 'acts' }, btn(admin() && !i.private ? 'Adres: oznacz lub zablokuj' : 'Pokaż adres', () => openIP(d.peer), 'main'), btn('Połączenia tego adresu', () => goTo('polaczenia', [['ip', d.peer, d.peer_name ? `${d.peer_name} (${d.peer})` : d.peer]]), 'plain'))),
    main, rest,
    part('Skąd to wiemy', chain([{ d: net ? `Router przysłał podsumowanie tej rozmowy (${agent}).` : `Agent na ${agent} policzył pakiety na karcie sieciowej.` }, { d: at ? 'Dane liczymy za dobę przed alarmem, z dokładnością do godziny.' : 'Dane liczymy za okres wybrany u góry, z dokładnością do godziny.' }, { d: 'Stronę, która zaczęła rozmowę, rozpoznajemy po numerach portów: serwer ma zwykle niższy. Przy torrentach bywa to mylące.' }, { d: 'Portier widzi adresy, ilość danych i program, ale nie treść.' }])),
    part('Dane', facts(fact('Twoja strona', nameIP(d.in_name, d.in), { open: () => openIP(d.in) }), fact('Druga strona', nameIP(d.peer_name, d.peer), { open: () => openIP(d.peer) }), fact('Ocena drugiej strony', vlabel(i.verdict)), fact('Położenie', place(i.geo)), fact('Maszyna', d.owner, { open: () => openEntity('agent', d.owner) }), fact('Port', d.port ? String(d.port) : ''), fact('Port po Twojej stronie', d.local ? String(d.local) : '')))]
})
export const devName = d => d.custom || d.name || (d.vendor ? 'Urządzenie ' + d.vendor : 'Nieznane urządzenie')
export const devT = d => d.custom || d.name ? raw(devName(d)) : devName(d)
export const openDevice = mac => open('Urządzenie', 'd' + mac, async () => {
  const d = (await api('devices')).devices.find(x => x.mac === mac)
  if (!d) throw new Error('tego urządzenia nie ma już na liście')
  const save = name => guard(async () => { await post('devices', { mac, name }, 'PUT'); toast('Zapisano'); redraw(); app.reload() })()
  const f = h('form', { class: 'form' }, h('label', { class: 'wide' }, 'Nazwa', h('input', { type: 'text', name: 'n', value: d.custom, placeholder: d.name || 'Drukarka, piętro 2', maxlength: 80 })), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, d.known ? 'Zapisz nazwę' : 'Zapisz i oznacz jako znane'), btn('Usuń z listy', guard(async () => { if (!confirm('Usunąć? Gdy urządzenie wróci, będzie znów nowe.')) return; await api('devices?mac=' + encodeURIComponent(mac), { method: 'DELETE' }); close(); app.reload() }), 'plain')))
  f.onsubmit = e => { e.preventDefault(); save(new FormData(f).get('n')) }
  const use = await usagePart(d.ip, mac), mine = admin() ? part(d.known ? 'Nazwa' : 'Oznacz', f) : null
  const guardIt = part('Pilnowanie', h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: d.watch, disabled: !admin(), onchange: guard(async e => { const on = e.target.checked; await post('devices', { mac, watch: on }, 'PUT'); toast(on ? 'Portier pilnuje tego urządzenia' : 'Portier już go nie pilnuje'); app.reload() }) }), 'Alarmuj, gdy to urządzenie zniknie z sieci na dłużej niż 10 minut'), h('p', { class: 'soft note-s' }, 'Włącz dla sprzętu, który ma działać zawsze, np. NAS-a, kamery albo drukarki. Telefon i laptop znikają same, więc wywoływałyby fałszywe alarmy.'))
  return [h('div', { class: 'd-head' }, h('h1', {}, devT(d)), h('p', {}, d.known ? 'Znane urządzenie' : h('b', { class: 'v' }, mark('watch'), 'Nowe, niepotwierdzone'), h('span', { class: 'soft num' }, ' · ', d.ip))), d.known ? null : mine, use, guardIt, d.known ? mine : null,
    part('Dane', facts(fact('Adres IP', d.ip, { open: () => openIP(d.ip) }), fact('Adres sprzętowy (MAC)', d.mac), fact('Producent', raw(d.vendor) || (d.random ? 'Ukryty: urządzenie używa losowego adresu' : 'Nieznany')), fact('Nazwa z UniFi', raw(d.name)), fact('Połączenie', d.how), fact('Sieć', d.guest ? 'Dla gości' : ''), fact('Pierwszy raz', exact(d.first)), fact('Ostatnio', exact(d.last)))),
    part('Skąd to wiemy', chain([{ d: 'Urządzenie rozpoznajemy po adresie sprzętowym, bo adres IP może się zmienić.' }, { d: d.how || d.name ? 'Zobaczyło je UniFi.' : 'Zobaczył je agent w tablicy sąsiadów sieciowych serwera.' }, d.vendor ? { d: 'Producenta podaje początek adresu sprzętowego według rejestru IEEE.' } : null]))]
})
export const STATE = { ok: 'Rozpoznawane', partial: 'Częściowo', none: 'Nic o dostępie', dup: 'Widać w proxy', silent: 'Cisza', noip: 'Bez adresów IP', offer: 'Do włączenia', skipped: 'Pomijane' }
export const stateChip = x => h('span', { class: 'v' }, h('i', { class: 'led ' + x, 'aria-hidden': 'true' }), STATE[x])
export const openSource = (agent, name) => open('Źródło danych', 's' + agent + '|' + name, async () => {
  const d = await api('source?' + new URLSearchParams({ agent, name })), x = d.source
  const skip = on => guard(async () => { await post('source', { agent, name, skip: on }); toast(on ? 'Agent przestanie to czytać w ciągu minuty' : 'Agent wróci do czytania w ciągu minuty'); redraw(); app.reload() })()
  const web = on => guard(async () => { await post('source', { agent, name, web: on }); toast(on ? 'Nowe żądania będą już liczone' : 'Żądania z tego źródła znów są pomijane'); redraw(); app.reload() })()
  const read = on => guard(async () => { if (on && !confirm('Agent zacznie czytać tabelę audit_logs z bazy Nexterma. Włączyć?')) return; await post('source', { agent, name, read: on }); toast(on ? 'Włączono, agent zacznie w ciągu minuty' : 'Wyłączono'); redraw(); app.reload() })()
  return [h('div', { class: 'd-head' }, h('h1', {}, name), h('p', { class: 'soft' }, raw(agent)), h('div', { class: 'acts' }, btn('Zdarzenia z tego źródła', () => goTo('zdarzenia', [['source', name], ['agent', agent]])), admin() && x.state !== 'offer' ? x.state === 'skipped' ? btn('Czytaj znowu', () => skip(false), 'main') : btn('Pomijaj to źródło', () => skip(true), x.can_skip && !x.events ? 'main' : 'plain') : null)),
    part('Co to znaczy', h('p', {}, stateChip(x.state)), h('p', {}, x.why), x.hint ? h('p', {}, x.hint) : null, x.can_skip && !x.events && x.state !== 'skipped' ? h('p', { class: 'soft' }, 'Możesz je bezpiecznie pominąć. Zmniejszy to ruch między agentem a serwerem i niczego nie ukryje.') : null),
    x.offer && admin() ? h('div', { class: 'acts', style: 'margin-top:12px' }, btn(x.on ? 'Przestań czytać' : 'Włącz czytanie', () => read(!x.on), x.on ? '' : 'main')) : null,
    d.probes?.length ? part('Regularne sprawdzanie portu', h('p', { class: 'soft' }, 'Ktoś co chwilę otwiera port SSH i od razu go zamyka, bez logowania. Tak działają programy do monitorowania.'), h('ul', { class: 'kv' }, d.probes.map(p => h('li', {}, h('button', { type: 'button', class: 'linkish', onclick: () => openIP(p.ip) }, raw(p.name || p.ip)), h('span', { class: 'num soft' }, `średnio co ${nf.format(p.every)} s, razem ${nf.format(p.n)}`))))) : null,
    x.dup || x.web ? part('Czytać mimo to?', h('p', { class: 'soft' }, x.web ? 'Włączone. Portier liczy żądania z tego źródła. Jeśli te same widać też w proxy, w Stronach pojawią się podwójnie.' : 'Włącz, jeśli otwierasz tę aplikację wprost, np. po adresie IP i porcie, a nie przez proxy. Jeśli wszyscy wchodzą przez proxy, zostaw wyłączone.'), admin() ? h('div', { class: 'acts' }, btn(x.web ? 'Przestań czytać' : 'Czytaj te żądania', () => web(!x.web), x.web ? '' : 'main')) : null) : null,
    part('Dane', facts(fact('Linie', nf.format(x.lines)), fact('Linie bez adresu IP', x.read ? nf.format(x.read) : ''), fact('Zdarzenia', nf.format(x.events)), fact('Pominięte, bo widać je w proxy', x.dup ? nf.format(x.dup) : ''), fact('Bez informacji o dostępie', nf.format(x.lines - x.known)), fact('Rozpoznany format', x.format), fact('Ostatnio', exact(x.last)), fact('Liczone od', exact(d.since)))),
    d.patterns.length ? part('Najczęstsze nierozpoznane wpisy', h('p', { class: 'soft' }, 'Podobne linie są połączone, a pokazany jest ostatni przykład.'), h('div', { class: 'pats' }, d.patterns.map(p => h('details', { open: d.patterns.length < 4 }, h('summary', {}, h('span', { class: 'cut' }, raw(p.text)), h('b', { class: 'num' }, `${nf.format(p.n)}×`)), h('pre', {}, p.text)))), d.other ? h('p', { class: 'soft' }, `Oraz ${nf.format(d.other)} innych.`) : null) : null,
    d.events.length ? part('Ostatnie rozpoznane zdarzenia', evTable('src', d.events)) : null]
})
export const openGroup = l => open('Adresy w jednym miejscu', 'g' + l.map(x => x.ip).join(), async () => [h('div', { class: 'd-head' }, h('h1', {}, place(l[0]) || 'To samo miejsce'), h('p', { class: 'soft' }, `Adresy: ${l.length}`)),
  table('grp', [{ t: 'Adres', s: p => p.name || p.ip, f: p => two(named(p.name || p.ip), p.name && p.ip) }, { t: 'Ocena', f: p => vlabel(p.v) }, { t: 'Położenie', s: place, f: place }, { t: 'Ostatnio', r: 1, s: p => p.last, f: p => when(p.last) }], l, p => openIP(p.ip))])
export const openReport = () => open('Raport', 'raport', async () => {
  const { report, ntfy, at } = await api('report')
  return [h('div', { class: 'd-head' }, h('h1', {}, cap(report.title.replace('Portier: ', ''))), h('p', { class: 'soft' }, 'Ostatnie 24 godziny')), chain(report.lines.map(l => ({ d: l }))),
    h('p', { class: 'soft' }, !ntfy ? 'Żeby dostawać raport na telefon, podłącz ntfy w Ustawieniach.' : at === 'off' ? 'Codzienne wysyłanie jest wyłączone.' : `Codziennie o ${at} trafia na ntfy.`),
    ntfy && admin() ? btn('Wyślij teraz', guard(async () => { await post('report'); toast('Wysłano na ntfy') }), 'main') : null]
})
export { ans } // klocek dla widoków, które mają własny plik
