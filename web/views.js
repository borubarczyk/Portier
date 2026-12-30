// Widoki do oglądania danych. Konfiguracja jest osobno, w settings.js.
import { h, s, st, app, api, admin, main, kids, icon, guard, btn, empty, sec, panel, head, seg, two, table, hoist, bars, SEVS, URG, urg, mark, vlabel, VERDICT, ORDER, country, place, nf, when, exact, span, clock, stamp, size, rate, codeChip, narrow, tip, raw, named, LOC, T } from './ui.js'
import { F, params, hash, commit, show, hasTerm, toggleTerm, active, HOURS } from './filter.js'
import { openEvent, openIP, openEntity, openAlert, ack, openConn, openP2P, connCols, openFlow, openDevice, devName, devT, openSource, stateChip, openGroup, openReport, isOpen, goTo } from './details.js'
import { certPanel } from './certs.js'
import { makeMap } from './map.js'
import { makeGraph } from './graph.js'
import { lanes, sankey, speed, latency } from './charts.js'
import { topology } from './mapa-sieci.js'
import { blockMark, blocksLink, blocksView, loadMarks } from './blocks.js'
import { startLink } from './start.js'

const nothing = () => active() ? empty('Nic nie pasuje do ustawionych filtrów w tym okresie.', btn('Wyczyść filtry', () => { F.q = ''; F.terms = []; commit() })) : empty('W tym okresie nic się nie wydarzyło. Wybierz dłuższy okres u góry.')
const evName = e => e.name || e.ip || e.user || e.agent
function merge(list) { // kolejne takie same zdarzenia w jednym wierszu
  const out = []
  for (const e of list) {
    const l = out.slice(-6).find(x => x.ip === e.ip && x.text === e.text && x.status === e.status && x.agent === e.agent)
    if (l) l.times++; else out.push({ ...e, times: 1 })
  }
  return out
}
const evRow = (e, isNew) => h('li', { class: isNew ? 'new' : null }, h('button', { type: 'button', class: 'ev', onclick: () => openEvent(e.id) },
  mark(e.verdict), h('b', {}, named(evName(e)), !e.name && e.cc ? h('span', { class: 'soft' }, ' ' + country(e.cc)) : null), h('time', {}, stamp(e.ts)),
  h('span', { class: 'tx' }, e.code ? [codeChip(e.status, e.code), ' '] : null, e.text, e.times > 1 ? h('span', { class: 'x' }, ` ×${e.times}`) : null, raw(e.agent ? ` · ${e.agent}` : ''))))
const DONE = 'Oznacz jako sprawdzone'
const alertRow = a => h('div', { class: 'alert' }, h('button', { type: 'button', class: 'alert-b', title: T(a.text), onclick: () => openAlert(a.id) }, h('i', { class: 'sev s' + a.urg, title: T(URG[a.urg][1]) }), h('span', {}, h('b', {}, a.title, a.where && !a.title.includes(a.where) ? h('span', { class: 'soft' }, ' · ', raw(a.where)) : null), h('span', { class: 'soft' }, a.todo || a.text)), h('time', {}, when(a.ts))), admin() ? btn(DONE, () => ack(a.id), 'sm') : null)
const addrCell = r => two(named(r.name || r.ip), r.name ? r.ip : '')

/* ---------- Przegląd ---------- */
let map, graph, stage = 'mapa', feed = [], feedAll = true, feedOwn = false
export async function overview(ok) {
  const [d, t, g] = await Promise.all([api('state?' + params()), api('timeline?' + params({ short: 1 })), stage === 'siec' ? api('graph?' + params()) : null])
  map ||= await makeMap(openIP, openGroup); graph ||= makeGraph(openIP, a => openEntity('agent', a))
  if (!ok()) return
  feed = d.feed
  const list = h('ul', { class: 'list' }), old = main.querySelector('.feed .list')?.scrollTop || 0
  const paint = n => list.replaceChildren(...merge(feed.filter(e => (feedOwn || !e.self) && (feedAll || e.verdict === 'attack' || e.verdict === 'watch' || e.sev > 0))).slice(0, 70).map((e, i) => evRow(e, i < n)))
  const kpi = (n, l, v, terms, view = 'adresy') => h('button', { type: 'button', class: 'kpi', onclick: () => { ipSide = 'in'; show(view, terms) } }, h('span', {}, v ? mark(v) : null, l), h('strong', {}, n === null ? '?' : nf.format(n || 0)))
  map.set(d.points.filter(p => stage === 'cele' ? p.out : p.in), d.home)
  main.replaceChildren(...kids([
    h('section', { class: 'status ' + d.mood }, h('i', { class: 'beacon', 'aria-hidden': 'true' }), h('div', {}, h('h1', {}, d.head), h('p', {}, (d.demo ? 'Tryb demo, dane są zmyślone. ' : '') + d.sub)), startLink(), btn('Raport z doby', openReport)),
    d.blind ? h('section', { class: 'panel blind' }, mark('watch'), h('p', {}, d.blind), admin() ? btn('Jak włączyć', () => goTo('ustawienia/integracje'), 'sm') : null) : null,
    h('div', { class: 'kpis' }, kpi(d.blind && !d.counts.attack ? null : d.counts.attack, 'Atakujące adresy', 'attack', [['verdict', 'attack']]), kpi(d.counts.watch, 'Podejrzane adresy', 'watch', [['verdict', 'watch']]), kpi(d.logins_ok, 'Udane logowania', '', [['kind', 'login'], ['outcome', 'ok']], 'zdarzenia'), kpi(d.logins_fail, 'Nieudane logowania', '', [['kind', 'login'], ['outcome', 'fail']], 'zdarzenia'), kpi(d.web, 'Żądania do stron', '', [], 'strony')),
    d.alerts.length ? panel('Alarmy do sprawdzenia', d.alerts.length > 4 ? btn(`Wszystkie: ${d.alerts.length}`, () => goTo('alarmy'), 'plain') : null, h('div', { class: 'alerts' }, d.alerts.slice(0, 4).map(alertRow))) : null,
    h('div', { class: 'now' },
      h('section', { class: 'panel' }, sec({ mapa: 'Kto wchodzi', cele: 'Dokąd łączą się moje maszyny', siec: 'Kto z czym się łączy' }[stage], seg(stage, [['mapa', 'Wchodzą'], ['cele', 'Wychodzą'], ['siec', 'Sieć']], k => { stage = k; app.reload() }, 'Widok')), stage === 'siec' ? graph.el : map.el,
        h('div', { class: 'legend' }, ['attack', 'watch', 'normal', 'known'].map(v => h('button', { type: 'button', 'aria-pressed': String(hasTerm('verdict', v)), onclick: () => toggleTerm('verdict', v) }, mark(v), stage === 'mapa' ? `${VERDICT[v]}: ${nf.format(d.counts[v] || 0)}` : VERDICT[v])),
          stage !== 'siec' ? h('span', { class: 'end' }, d.geo ? h('a', { href: 'https://db-ip.com', target: '_blank', rel: 'noopener' }, 'Geolokalizacja: DB-IP') : 'Brak bazy geolokalizacji') : g?.hidden ? h('span', { class: 'end' }, `Ukryte dla czytelności: ${nf.format(g.hidden)}`) : null)),
      h('section', { class: 'panel feed' }, sec('Na żywo', seg(feedAll, [[true, 'Wszystko'], [false, 'Ważne']], k => { feedAll = k; app.reload() }, 'Zakres')), feed.length ? list : nothing(), feedAll && (feedOwn || feed.some(e => e.self)) ? h('div', { class: 'feed-own' }, btn(feedOwn ? 'Ukryj ruch do panelu Portiera' : 'Pokaż ruch do panelu Portiera', () => { feedOwn = !feedOwn; app.reload() }, 'plain sm')) : null)),
    panel('Aktywność adresów', btn('Cała oś czasu', () => goTo('os'), 'plain'), lanes(t, 8, openIP))]))
  if (g) graph.set(g)
  paint(0); list.scrollTop = old
  return m => {
    for (const e of m.events) { if (e.self && !feedOwn) { if (!active()) feed.unshift(e); continue } const out = e.kind === 'conn' && e.method === 'out'; if (stage === 'siec') graph.fly(e); else if (out === (stage === 'cele')) map.fly(e); if (!active()) feed.unshift(e) }
    feed.length = Math.min(feed.length, 400)
    if (m.events.length && !active() && list.isConnected && list.scrollTop < 30 && !list.matches(':focus-within')) paint(m.events.length > 5 ? 0 : 1)
    m.alerts?.length ? app.reload() : app.later()
  }
}

/* ---------- Zdarzenia ---------- */
const evTabs = cur => seg(cur, [['zdarzenia', 'Lista'], ['os', 'Oś czasu']], k => { location.hash = hash(k) }, 'Widok')
export async function events(ok) {
  const d = await api('events?' + params())
  if (!ok()) return
  let l = d.events
  const box = h('div', {}), slot = h('span', { class: 'slot' }), more = h('div', { class: 'more-row' })
  const paint = () => {
    box.replaceChildren(l.length ? table('ev', [
      { t: 'Czas', x: e => e.ts, f: e => h('time', {}, stamp(e.ts)) }, { t: 'Waga', x: e => SEVS[e.sev].name, f: e => h('i', { class: 'sev s' + e.sev, title: SEVS[e.sev].name }), c: 'tight' }, { t: 'Adres', f: e => e.ip ? h('span', { class: 'v' }, mark(e.verdict), two(named(e.name || e.ip), e.name ? e.ip : country(e.cc))) : h('span', { class: 'soft' }, 'Bez adresu') },
      { t: 'Co się stało', f: e => h('span', {}, e.code ? [codeChip(e.status, e.code), ' '] : null, e.text), c: 'grow' }, { t: 'Konto', f: e => raw(e.user) }, { t: 'Maszyna', f: e => raw(e.agent) }, { t: 'Źródło', f: e => e.source }
    ], l, e => openEvent(e.id), 100000, { all: async () => (await api('events?all=1&' + params())).events, extra: [{ t: 'Oryginalny wpis z logu', x: e => e.raw }] }) : nothing())
    const save = box.firstElementChild?.save; if (save) { slot.replaceChildren(save); box.querySelector('.tbl-x')?.remove() }
    const last = l[l.length - 1]
    more.replaceChildren(...l.length && l.length < d.total ? [h('span', { class: 'soft' }, `Widać ${nf.format(l.length)} z ${nf.format(d.total)}`), btn('Wczytaj starsze', guard(async () => { const x = await api('events?' + params({ before: `${last.ts}-${last.id}` })); l = [...l, ...x.events]; paint() }))] : [])
  }
  paint()
  main.replaceChildren(head('Zdarzenia', 'Pełny rejestr tego, co Portier zobaczył. Kliknij wiersz, żeby sprawdzić, skąd to wie.', evTabs('zdarzenia')),
    l.length ? panel('W czasie', h('span', { class: 'num soft' }, `Razem ${nf.format(d.total)}`), bars({ data: d.chart, from: d.from, step: d.step, series: SEVS, label: 'Zdarzenia w czasie według wagi' })) : '', panel('Lista', slot, box, more))
  return () => { if (l.length <= 100 && scrollY < 200) app.later() }
}

/* ---------- Alarmy ---------- */
let alSeg = 'open'
export async function alerts(ok) {
  const all = await api('alerts?' + params())
  if (!ok()) return
  all.sort((a, b) => b.urg - a.urg || b.ts - a.ts)
  const A = { open: ['Do sprawdzenia', a => !a.ack && !a.muted], done: ['Sprawdzone', a => a.ack || a.muted], all: ['Wszystkie', () => true] }, l = all.filter(A[alSeg][1])
  main.replaceChildren(head('Alarmy', 'Sprawy, na które warto zareagować, od najpilniejszych. W szczegółach zobaczysz, co się stało i dlaczego to alarm.', admin() && all.some(A.open[1]) ? btn('Oznacz wszystkie jako sprawdzone', guard(async () => { if (!confirm('Oznaczyć wszystkie alarmy jako sprawdzone, także te ukryte przez filtr?')) return; await api('ack?id=all', { method: 'POST' }); app.count(); app.reload() })) : null),
    hoist(h('section', { class: 'panel' }, h('div', { class: 'tools-row' }, seg(alSeg, Object.entries(A).map(([k, [n, f]]) => [k, `${n}: ${nf.format(all.filter(f).length)}`]), k => { alSeg = k; app.reload() })),
      l.length ? table('al', [{ t: 'Pilność', s: a => -a.urg, n: 1, f: a => urg(a.urg) }, { t: 'Alarm', s: a => a.title, f: a => h('b', { title: T(a.text) }, a.title) }, { t: 'Gdzie', x: a => a.where, s: a => a.where, f: a => a.title.includes(a.where) ? '' : raw(a.where) }, { t: 'Co zrobić', f: a => h('span', { class: 'soft' }, a.todo || a.text), c: 'grow' }, { t: 'Kiedy', s: a => a.ts, f: a => when(a.ts) },
        alSeg === 'open' ? null : { t: 'Stan', f: a => a.muted ? 'Wyciszony' : a.ack ? ['Sprawdzony', raw(a.ack_by ? ', ' + a.ack_by : '')] : 'Do sprawdzenia' },
        admin() && alSeg !== 'done' ? { t: '', f: a => !a.ack && !a.muted ? btn(DONE, () => ack(a.id), 'sm') : null } : null].filter(Boolean), l, a => openAlert(a.id), 100, { extra: [{ t: 'Rodzaj', f: a => a.kind }, { t: 'Adres', f: a => a.ip }, { t: 'Opis', f: a => a.text }] }) : active() ? nothing() : empty(alSeg === 'open' ? 'Nie ma nic do sprawdzenia.' : 'Brak alarmów w tym okresie.'))))
  return m => m.alerts?.length && app.reload()
}

/* ---------- Oś czasu ---------- */
let laneMax = 60
export async function timeline(ok) {
  const t = await api('timeline?' + params())
  if (!ok()) return
  main.replaceChildren(head('Zdarzenia', 'Jeden wiersz to jeden adres. Wyższa kreska oznacza więcej zdarzeń w tym momencie.', evTabs('os')), h('section', { class: 'panel' }, t.lanes.length ? lanes(t, laneMax, openIP) : nothing(),
    t.lanes.length > laneMax ? h('div', { class: 'more-row' }, btn(`Pokaż więcej (${nf.format(t.lanes.length - laneMax)})`, () => { laneMax += 150; app.reload() })) : t.total > t.lanes.length ? h('p', { class: 'more-row soft' }, `Widać ${t.lanes.length} z ${nf.format(t.total)} adresów. Zawęź filtr, żeby zobaczyć resztę.`) : ''))
  return app.later
}

/* ---------- Adresy ---------- */
let ipSide = 'in'
export async function addresses(ok, sub) {
  if (sub === 'blokady' && admin()) return blocksView(ok)
  const all = await api('ips?' + params())
  if (!ok()) return
  const l = all.filter(i => ipSide === 'out' ? i.out : i.in)
  l.sort((a, b) => ORDER[a.verdict] - ORDER[b.verdict] || b.last - a.last)
  const blk = blocksLink()
  main.replaceChildren(head('Adresy', ipSide === 'out' ? 'Z jakimi adresami łączyły się Twoje maszyny.' : 'Kto się łączył i jak się zachowywał. Liczby dotyczą okresu wybranego u góry.', seg(ipSide, [['in', 'Wchodzą'], ['out', 'Wychodzą']].map(([k, n]) => [k, `${n}: ${nf.format(all.filter(i => i[k]).length)}`]), k => { ipSide = k; app.reload() }, 'Kierunek')), hoist(h('section', { class: 'panel' }, h('div', { class: 'tools-row' }, ['attack', 'watch', 'normal', 'known'].map(v => h('button', { type: 'button', class: 'tog', 'aria-pressed': String(hasTerm('verdict', v)), onclick: () => toggleTerm('verdict', v) }, mark(v), VERDICT[v])), h('button', { type: 'button', class: 'tog', 'aria-pressed': String(hasTerm('scope', 'wan')), onclick: () => toggleTerm('scope', 'wan') }, 'Internet'), h('button', { type: 'button', class: 'tog', 'aria-pressed': String(hasTerm('scope', 'lan')), onclick: () => toggleTerm('scope', 'lan') }, 'Sieć lokalna'), blk, h('span', { class: 'soft num end' }, `Adresy: ${nf.format(l.length)}`)),
    l.length ? table('ips', [
      { t: 'Adres', s: i => i.name || i.ip, f: i => h('span', { class: 'v' }, addrCell(i), blockMark(i.ip)) }, { t: 'Ocena', s: i => i.score, f: i => h('span', { class: 'score' }, vlabel(i.verdict), h('small', { class: 'num soft' }, i.manual ? 'ręcznie' : `${i.score}/100`)) }, { t: 'Skąd', s: i => i.private ? '' : country(i.geo.cc), f: i => i.private ? 'Sieć lokalna' : place(i.geo) || 'Nieznane' }, { t: 'Operator', s: i => i.geo.org, f: i => raw(i.geo.org) },
      ...ipSide === 'out' ? [] : [{ t: 'Strony', r: 1, l: 'strony', s: i => i.web, f: i => nf.format(i.web) }, { t: 'Udane logowania', r: 1, l: 'udane', s: i => i.login_ok, f: i => nf.format(i.login_ok) }, { t: 'Nieudane', r: 1, l: 'nieudane', s: i => i.login_fail, f: i => nf.format(i.login_fail) }], { t: 'Ostatnio', s: i => i.last, f: i => when(i.last) }
    ], l, i => openIP(i.ip)) : nothing())))
  if (admin()) loadMarks(blk)
  return null
}

/* ---------- Strony ---------- */
const CLS = [{ i: 2, name: 'Udane 2xx', color: 'var(--c2)' }, { i: 3, name: 'Przekierowane 3xx', color: 'var(--c3)' }, { i: 4, name: 'Odrzucone 4xx', color: 'var(--c4)' }, { i: 5, name: 'Błąd serwera 5xx', color: 'var(--c5)' }]
export async function web(ok) {
  const [d, certs] = await Promise.all([api('web?' + params()), certPanel()])
  if (!ok()) return
  const sum = c => d.codes.filter(x => Math.floor(x.code / 100) === c).reduce((a, x) => a + x.n, 0)
  main.replaceChildren(...kids([head('Strony', 'Co serwery WWW odpowiedziały na każde żądanie.'),
    h('div', { class: 'kpis' }, CLS.map(c => h('button', { type: 'button', class: 'kpi', 'aria-pressed': String(hasTerm('code', c.i + 'xx')), onclick: () => toggleTerm('code', c.i + 'xx') }, h('span', {}, h('i', { class: 'sw', style: `background:${c.color}` }), c.name), h('strong', {}, nf.format(sum(c.i)))))),
    d.requests.length ? [panel('W czasie', null, bars({ data: d.chart, from: d.from, step: d.step, series: CLS, label: 'Kody odpowiedzi w czasie' })), certs, h('div', { class: 'two side' },
      panel('Ostatnie żądania', btn('W rejestrze zdarzeń', () => goTo('zdarzenia', [['kind', 'web']]), 'plain'), table('req', [{ t: 'Kod', s: e => e.status, f: e => codeChip(e.status, e.code) }, { t: 'Żądanie', s: e => e.target + e.path, f: e => two(raw(e.target + e.path), [raw(e.method + ' · '), e.code]), c: 'grow' }, { t: 'Adres', s: evName, f: e => h('span', { class: 'v' }, mark(e.verdict), named(evName(e))) }, { t: 'Czas', s: e => e.ts, f: e => h('time', {}, stamp(e.ts)) }], d.requests, e => openEvent(e.id), 60)),
      h('div', { class: 'stack' }, panel('Kody', null, h('ul', { class: 'pick' }, d.codes.map(c => h('li', {}, h('button', { type: 'button', 'aria-pressed': String(hasTerm('code', c.code)), onclick: () => toggleTerm('code', c.code, `${c.code} ${c.text}`) }, codeChip(c.code), h('span', {}, c.text), h('b', { class: 'num' }, nf.format(c.n))))))),
        panel('Według stron', null, table('sites', [{ t: 'Strona', s: x => x.name, f: x => h('b', {}, raw(x.name)) }, ...CLS.map(c => ({ t: c.i + 'xx', l: c.i + 'xx', r: 1, s: x => x['c' + c.i], f: x => nf.format(x['c' + c.i]) }))], d.sites, x => openEntity('site', x.name), 25))))] : [nothing(), certs]]))
  return m => m.events.some(e => e.code) && app.later()
}

/* ---------- Logowania ---------- */
export async function logins(ok) {
  const d = await api('logins?' + params())
  if (!ok()) return
  const list = (id, l, none) => l.length ? table(id, [{ t: 'Czas', s: e => e.ts, f: e => h('time', {}, stamp(e.ts)) }, { t: 'Adres', s: evName, f: e => h('span', { class: 'v' }, mark(e.verdict), two(named(evName(e)), e.name ? e.ip : country(e.cc))) }, { t: 'Co się stało', f: e => e.text, c: 'grow' }, { t: 'Maszyna', s: e => e.agent, f: e => raw(e.agent) }], l, e => openEvent(e.id), 40) : empty(none)
  main.replaceChildren(head('Logowania', 'Na jakie konta wchodzono i na jakie próbowano wejść.'), d.accounts.length || d.good.length || d.bad.length ? h('div', { class: 'stack' },
    panel('Konta', null, d.accounts.length ? table('acc', [{ t: 'Konto', s: a => a.user, f: a => h('b', {}, raw(a.user)) }, { t: 'Usługa', s: a => a.service, f: a => a.service }, { t: 'Wynik', s: a => a.ok ? 0 : 1, f: a => a.ok ? 'Ktoś wszedł' : a.fail ? 'Nikt nie wszedł' : 'Nieznany' }, { t: 'Udane', r: 1, l: 'udane', s: a => a.ok, f: a => nf.format(a.ok) }, { t: 'Nieudane', r: 1, l: 'nieudane', s: a => a.fail, f: a => nf.format(a.fail) }, { t: 'Z ilu adresów', r: 1, l: 'adresy', s: a => a.ips, f: a => nf.format(a.ips) }, { t: 'Ostatnio', s: a => a.last, f: a => when(a.last) }], d.accounts, a => openEntity('user', a.user), 25) : empty('Brak nazw kont.')),
    h('div', { class: 'stack' }, panel('Udane logowania i sesje', null, list('good', d.good, 'Brak.')), panel('Nieudane próby', null, list('bad', d.bad, 'Brak.')))) : nothing())
  return m => m.events.some(e => e.kind === 'login') && app.later()
}

/* ---------- Połączenia ---------- */
const SIDE = { '': 'Wszystkie', in: 'Z internetu do Ciebie', out: 'Od Ciebie na zewnątrz', lan: 'Sieć lokalna' }, CSTATE = { '': 'Wszystkie', live: 'Trwają', ended: 'Zakończone' }
let side = 'in', cstate = '', ctimer
export async function connections(ok) {
  const d = await api('conns?' + params({ side, state: cstate }))
  if (!ok()) return
  const n = (m, k) => nf.format(k ? m[k] || 0 : Object.values(m).reduce((a, x) => a + x, 0)), any = d.rows.length || d.groups.length
  main.replaceChildren(head('Połączenia', 'Kto się połączył, z czym, kiedy i na jak długo oraz czy się zalogował.'), h('div', { class: 'stack' },
    panel('Historia połączeń', h('span', { class: 'soft' }, d.total > d.rows.length ? `Widać ${d.rows.length} z ${nf.format(d.total)}` : HOURS[F.h]), h('div', { class: 'tools-row' }, seg(side, Object.entries(SIDE).map(([k, t]) => [k, `${t}: ${n(d.sides, k)}`]), k => { side = k; app.reload() }, 'Kierunek'), seg(cstate, Object.entries(CSTATE).map(([k, t]) => [k, `${t}: ${n(d.states, k)}`]), k => { cstate = k; app.reload() }, 'Stan')),
      d.rows.length ? table('conn', connCols(), d.rows, c => openConn(c.id), 50, { all: async () => (await api('conns?all=1&' + params({ side, state: cstate }))).rows }) : active() && !any ? nothing() : empty('Brak takich połączeń w tym okresie. Historia zbiera się od chwili aktualizacji Portiera.')),
    d.groups.length ? panel('Programy torrent', h('span', { class: 'soft' }, 'zebrane razem, żeby nie zasypały listy'), table('p2pg', [{ t: 'Program', s: g => g.who, f: g => two(raw(g.who), raw(g.agent)) }, { t: 'Trwa', r: 1, l: 'trwa', s: g => g.live, f: g => nf.format(g.live) }, { t: 'Zakończone', r: 1, l: 'zakończone', s: g => g.ended, f: g => nf.format(g.ended) }, { t: 'Adresy', r: 1, l: 'adresy', s: g => g.ips, f: g => nf.format(g.ips) }, { t: 'Dane', s: g => g.down + g.up, f: g => g.down < 0 ? h('span', { class: 'soft' }, 'Nie zmierzono') : `↓ ${size(g.down)}  ↑ ${size(g.up)}` }, { t: 'Ostatnio', s: g => g.last, f: g => when(g.last) }], d.groups, openP2P), h('p', { class: 'soft note-s tools-row' }, 'Liczba adresów to najwięcej w jednej godzinie. Osobno zapisujemy tylko połączenia, które przesłały ponad 20 MB, i adresy z list zagrożeń.')) : null))
  clearTimeout(ctimer)
  ctimer = setTimeout(() => st.view === 'polaczenia' && !document.hidden && !isOpen() && !document.querySelector('.pop') && !document.activeElement?.closest?.('.tbl') && !String(getSelection()) && scrollY < 200 && app.reload(), 5000)
  return null
}

/* ---------- Ruch ---------- */
const isNet = a => a.endsWith('(NetFlow)')
// Agent widzi tylko swoją maszynę. Całą sieć zna router, więc mówimy, na jakim etapie jest jego podłączenie.
function routerNote(net) {
  const r = net.router, steps = h('details', { class: 'help', style: 'margin-top:8px' }, h('summary', {}, 'Jak to włączyć albo sprawdzić'), h('ol', { class: 'steps' }, [
    'W UniFi otwórz Settings, CyberSecure, Traffic Logging i włącz NetFlow (IPFIX). Nazwy zależą od wersji.',
    'Jako adres wpisz IP serwera, na którym działa Portier, a nie domenę panelu. Port 2055, wersja 10.',
    'Wyłącz próbkowanie, a „Timeout” skróć do 1 minuty. O tyle spóźnia się obraz.',
    'Zapisz i odczekaj do 5 minut, aż router przyśle opis danych.',
    'Dalej nic? Sprawdź, czy zapora serwera przepuszcza port 2055 (UDP) z adresu routera.'].map(t => h('li', {}, t))))
  const box = (...k) => h('section', { class: 'panel pad' }, h('p', {}, k), admin() ? steps : null)
  if (r.state === 'live') return isNet(net.agent) ? h('p', { class: 'soft lead' }, 'To ruch całej sieci zmierzony przez router. Nie ma tu rozmów między urządzeniami w tej samej sieci, bo nie przechodzą przez router.') : h('div', { class: 'note', style: 'margin-bottom:16px;display:flex;flex-wrap:wrap;gap:8px 16px;align-items:center' }, h('span', {}, 'Oglądasz tylko maszynę ', h('b', {}, raw(net.agent)), '. Ruch całej sieci też jest dostępny.'), btn('Pokaż całą sieć', () => { agent = r.name; app.reload() }))
  if (r.state === 'waiting') return box(h('b', {}, 'Router już przysyła dane, zaraz pojawi się cała sieć. '), 'Portier czeka na opis danych od routera, zwykle do 5 minut.')
  if (r.state === 'silent') return box(h('b', {}, 'Router przestał przysyłać dane o ruchu. '), `Ostatnie przyszły ${when(r.last)}.`)
  return box(h('b', {}, 'Widzisz tylko ruch wybranej maszyny. '), 'Całą sieć pokaże router, gdy włączysz w nim NetFlow. Portier nie dostał od niego jeszcze ani jednego pakietu.')
}
// Łącze z internetem: czy działa, jak szybko odpowiada i kiedy były przerwy.
function linkPanel(d) {
  if (!d.on) return panel('Łącze z internetem', null, h('p', { class: 'soft pad' }, 'Sprawdzanie łącza jest wyłączone. ', admin() ? btn('Włącz w Ustawieniach', () => goTo('ustawienia/ocena'), 'plain sm') : ''))
  const long = d.gaps.filter(g => (g.end || Date.now()) - g.start >= 60000), dur = g => span((g.end || Date.now()) - g.start), has = d.data.some(v => v[2] >= 0)
  const state = !d.known ? h('span', { class: 'v' }, h('i', { class: 'led' }), 'Sprawdzam') : d.up ? h('span', { class: 'v' }, h('i', { class: 'led ok' }), 'Działa') : h('b', { class: 'v' }, h('i', { class: 'led bad' }), 'Nie działa')
  return panel('Łącze z internetem', state, !has ? empty('Zbieram pierwsze pomiary, to potrwa minutę.') : [h('div', { class: 'gauges link' }, [['Opóźnienie teraz', d.known && d.up ? `${d.ms} ms` : '–'], ['Średnio', d.avg < 0 ? '–' : `${d.avg} ms`], ['Bez odpowiedzi', `${d.loss.toLocaleString(LOC)}%`], ['Przerwy', long.length ? `${long.length}, razem ${span(d.down)}` : 'Brak']].map(([n, v]) => h('div', {}, h('span', {}, n), h('strong', {}, v)))), latency(d),
    d.gaps.length ? table('gaps', [{ t: 'Początek', s: g => g.start, f: g => h('span', { class: 'num' }, exact(g.start)) }, { t: 'Koniec', s: g => g.end || 9e15, f: g => g.end ? h('span', { class: 'num' }, exact(g.end)) : h('b', {}, 'Trwa') }, { t: 'Trwało', s: g => (g.end || Date.now()) - g.start, f: dur }], d.gaps, null, 5) : null,
    h('p', { class: 'soft note-s', style: 'padding:8px 16px 12px' }, `Co 10 sekund Portier otwiera i zamyka połączenie z adresami: ${d.hosts}. Przerwa to chwila, gdy milczą wszystkie. Mierzy to serwer Portiera, więc kłopot z jego kablem wygląda tak samo.`)])
}
let agent = '', live = true, by = 'ip', link = null, src = '', paths = null, dns = null, timer
export async function traffic(ok) {
  const net = await api('net?' + params({ agent }))
  agent ||= net.agent
  const pk = 'paths?' + params({ agent: net.agent, live: live ? 1 : 0, by, src }), dk = String(F.h)
  if (net.agents.length && (live || paths?.key !== pk || Date.now() - paths.at > 15000)) paths = { ...await api(pk), key: pk, at: Date.now() }
  if (admin() && (dns?.key !== dk || Date.now() - dns.at > 15000)) dns = { rows: await api('dns?h=' + F.h), key: dk, at: Date.now() }
  if (link?.h !== F.h || Date.now() - link.at > 10000) link = { d: await api('link?h=' + F.h), h: F.h, at: Date.now() }
  if (!ok()) return
  const amount = live ? rate : size, p = net.series, last = p[p.length - 1], q = F.q.toLowerCase()
  const dl = (dns?.rows || []).filter(x => !q || x.domain.includes(q)), us = net.usage.filter(u => !q || (u.ip + ' ' + u.name).toLowerCase().includes(q))
  main.replaceChildren(...kids([head('Ruch sieciowy', 'Ile danych płynie i kto z kim rozmawia.', btn('Historia połączeń', () => goTo('polaczenia')), net.agents.length ? h('label', { class: 'pickm' }, h('span', {}, 'Punkt pomiaru'), h('select', { onchange: e => { agent = e.target.value; e.target.blur(); app.reload() } }, [...net.agents.filter(isNet), ...net.agents.filter(a => !isNet(a))].map(a => h('option', { value: a, selected: a === net.agent }, isNet(a) ? ['Cała sieć: ', raw(a.replace(' (NetFlow)', ''))] : ['Tylko ', raw(a)])))) : null),
    routerNote(net),
    !net.agents.length ? h('section', { class: 'panel' }, empty('Pomiar ruchu pojawi się, gdy zgłosi się agent albo router wyśle NetFlow.', admin() ? btn('Otwórz Ustawienia', () => goTo('ustawienia/integracje')) : null)) : net.error ? h('section', { class: 'panel' }, empty(`${net.agent}: ${net.error}.`)) : [
      panel('Prędkość, ostatnie 10 minut', null, p.length < 2 ? empty('Zbieram pierwsze pomiary, to potrwa kilka sekund.') : [h('div', { class: 'gauges' }, [[2, 'Pobieranie', last[1]], [3, 'Wysyłanie', last[2]]].map(([c, n, v]) => h('div', {}, h('span', {}, h('i', { class: 'sw', style: `background:var(--c${c})` }), n), h('strong', {}, rate(v))))), speed(p)]),
      linkPanel(link.d),
      panel('Kto z kim rozmawia', h('strong', { class: 'num' }, `Razem ${amount(paths.total)}`), h('div', { class: 'tools-row' }, seg(live, [[true, 'Teraz'], [false, HOURS[F.h]]], k => { live = k; app.reload() }, 'Okres'), seg(by, [['ip', 'Adresy'], ['site', 'Strony'], ['country', 'Kraje']], k => { by = k; app.reload() }, 'Cele'), src ? btn('Wszystkie źródła', () => { src = ''; app.reload() }) : null),
        paths.links.length ? [sankey(paths, amount, id => { src = src === id ? '' : id; tip.hidden = true; app.reload() }, openIP, src, (a, b) => openFlow(a, b, net.agent)), h('p', { class: 'soft note-s', style: 'padding:6px 16px 0' }, 'Po lewej jest ten, kto zaczął rozmowę, a nie ten, kto wysyła dane. Grubość to dane w obie strony razem. Kliknij wstęgę, żeby zobaczyć, co to za ruch.'), h('div', { class: 'legend' }, [['c2', 'Zwykły ruch'], ['watch', 'Podejrzany adres'], ['attack', 'Adres, który atakował']].map(([c, n]) => h('span', {}, h('i', { class: 'sw', style: `background:var(--${c})` }), n)), paths.count > paths.rows.length ? h('span', { class: 'end' }, `W tabeli ${paths.rows.length} największych z ${nf.format(paths.count)}`) : null),
          table('flow', [{ t: 'Kto zaczął', s: r => r.src_name || r.src, f: r => two(named(r.src_name || r.src), r.src_name ? r.src : '') }, { t: 'Z kim', s: r => r.dst_name || r.dst, f: r => two(named(r.dst_name || r.dst), r.dst_name ? r.dst : '') }, { t: 'Ocena', s: r => ORDER[r.verdict], f: r => vlabel(r.verdict) }, { t: 'Usługa', s: r => r.port, f: r => [r.app, r.port ? `port ${r.port}` : ''].filter(Boolean).join(', ') }, { t: 'Kraj', s: r => country(r.geo.cc), f: r => country(r.geo.cc) }, { t: live ? 'Prędkość' : 'Dane', r: 1, s: r => r.v, f: r => amount(r.v) }], paths.rows, r => openFlow(r.src, r.dst, net.agent), 12)] : active() ? nothing() : empty(live ? 'Teraz cisza. Wybierz dłuższy okres, żeby zobaczyć historię.' : 'Brak zapisanego ruchu w tym okresie.'))],
    !net.agents.length || net.error ? linkPanel(link.d) : null,
    us.length || dl.length ? h('div', { class: 'two' }, us.length ? panel('Zużycie danych', h('span', { class: 'soft' }, HOURS[F.h]), table('use', [{ t: 'Urządzenie', s: u => u.name || u.ip, f: addrCell }, { t: 'Pobrane', r: 1, l: 'pobrane', s: u => u.down, f: u => size(u.down) }, { t: 'Wysłane', r: 1, l: 'wysłane', s: u => u.up, f: u => size(u.up) }, { t: 'Razem', r: 1, l: 'razem', s: u => u.down + u.up, f: u => size(u.down + u.up) }], us, u => openIP(u.ip), 15)) : null,
      dl.length ? panel('Zapytania DNS', h('span', { class: 'soft' }, HOURS[F.h]), table('dns', [{ t: 'Strona', s: x => x.domain, f: x => h('b', {}, raw(x.domain)) }, { t: 'Zapytania', r: 1, l: 'zapytania', s: x => x.n, f: x => nf.format(x.n) }, { t: 'Zablokowane', r: 1, l: 'zablokowane', s: x => x.blocked, f: x => nf.format(x.blocked) }, { t: 'Urządzenia', r: 1, l: 'urządzenia', s: x => x.clients, f: x => nf.format(x.clients) }], dl, null, 15)) : null) : null]))
  clearTimeout(timer)
  timer = setTimeout(() => st.view === 'ruch' && !document.hidden && !isOpen() && tip.hidden && !document.querySelector('.pop') && !main.querySelector('select:focus') && !document.querySelector('.pop') && !String(getSelection()) && app.reload(), 3000)
  return null
}

/* ---------- Urządzenia ---------- */
const devTabs = cur => seg(cur, [['', 'Lista'], ['mapa', 'Mapa']], k => { location.hash = hash('urzadzenia' + (k ? '/mapa' : '')) }, 'Widok')
export async function devices(ok, sub) {
  if (sub === 'mapa') return topology(ok, devTabs('mapa'))
  const { devices: all, learning } = await api('devices')
  if (!ok()) return
  const q = F.q.toLowerCase(), l = all.filter(d => !q || [devName(d), d.name, d.ip, d.mac, d.vendor, d.how].join(' ').toLowerCase().includes(q)), fresh = all.filter(d => !d.known).length
  main.replaceChildren(head('Urządzenia', learning ? `Trwa zapamiętywanie urządzeń, do ${new Date(learning).toLocaleString(LOC, { day: 'numeric', month: 'long', hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })}. Potem każde nowe wywoła alarm.` : fresh ? `Niepotwierdzone: ${fresh}. Otwórz urządzenie, żeby je nazwać i oznaczyć jako znane.` : 'Co jest podłączone do sieci lokalnej. O nowym urządzeniu przyjdzie powiadomienie.', devTabs('')),
    panel('Lista', null, l.length ? table('dev', [{ t: 'Urządzenie', s: devName, f: d => two(devT(d), d.mac) }, { t: 'Stan', s: d => d.known ? 1 : 0, f: d => d.known ? 'Znane' : h('b', { class: 'v' }, mark('watch'), 'Nowe') }, { t: 'Adres IP', s: d => d.ip, f: d => h('span', { class: 'num' }, d.ip) }, { t: 'Producent', s: d => d.vendor, f: d => raw(d.vendor) || (d.random ? 'Ukryty adres' : 'Nieznany') }, { t: 'Połączenie', s: d => d.how, f: d => [d.how, d.guest ? 'gość' : ''].filter(Boolean).join(', ') }, { t: 'Pierwszy raz', l: 'od', s: d => d.first, f: d => when(d.first) }, { t: 'Ostatnio', s: d => d.last, f: d => when(d.last) }], l, d => openDevice(d.mac)) : all.length ? nothing() : empty('Lista wypełni się po podłączeniu UniFi albo agenta na Linuksie.', admin() ? btn('Otwórz Ustawienia', () => goTo('ustawienia/integracje')) : null)))
  return null
}

/* ---------- Źródła ---------- */
const OS = { linux: 'Linux', windows: 'Windows', syslog: 'Syslog', api: 'API', netflow: 'NetFlow', adguard: 'AdGuard', pihole: 'Pi-hole' }
let srcSeg = 'all'
export async function sources(ok) {
  const d = await api('sources')
  if (!ok()) return
  const now = Date.now(), q = F.q.toLowerCase(), ag = F.terms.filter(t => t.f === 'agent'), pass = (a, ...x) => (!q || [a, ...x].join(' ').toLowerCase().includes(q)) && (!ag.length || ag.some(t => (t.v === a) !== t.not))
  const S = { all: ['Wszystkie', () => true], ok: ['Dają zdarzenia', x => x.events > 0], none: ['Nic o dostępie', x => x.state === 'none' || x.state === 'noip'], skipped: ['Pomijane', x => x.state === 'skipped'], ...d.sources.some(x => x.state === 'offer') ? { offer: ['Do włączenia', x => x.state === 'offer'] } : {} }
  const alive = a => a.os === 'syslog' ? (now - a.last < 864e5 ? h('span', { class: 'v' }, h('i', { class: 'led ok' }), 'Przysyła logi') : h('span', { class: 'v' }, mark('watch'), 'Brak logów od doby')) : now - a.last < (a.os === 'netflow' ? 600000 : 60000) ? h('span', { class: 'v' }, h('i', { class: 'led ok' }), 'Działa') : h('b', { class: 'v' }, h('i', { class: 'led bad' }), 'Milczy')
  const mine = d.sources.filter(x => pass(x.agent, x.name, x.format)), l = mine.filter(S[srcSeg][1]), ms = d.agents.filter(a => pass(a.name, OS[a.os])), idle = d.sources.filter(x => x.state === 'none' && x.can_skip).length
  main.replaceChildren(head('Źródła danych', 'Skąd Portier czerpie wiedzę i co z każdego źródła rozumie.', admin() ? btn('Dodaj maszynę', () => goTo('ustawienia/maszyny')) : null),
    h('div', { class: 'stack' }, panel('Maszyny', null, ms.length ? table('ag', [{ t: 'Maszyna', s: a => a.name, f: a => h('b', {}, raw(a.name)) }, { t: 'Rodzaj', s: a => a.os, f: a => OS[a.os] || a.os }, { t: 'Stan', n: 1, s: a => a.last, f: alive }, { t: 'Źródła', r: 1, l: 'źródła', s: a => d.sources.filter(x => x.agent === a.name).length, f: a => nf.format(d.sources.filter(x => x.agent === a.name).length) }, { t: 'Ostatnio', s: a => a.last, f: a => when(a.last) }], ms, a => openEntity('agent', a.name)) : d.agents.length ? nothing() : empty('Żadna maszyna jeszcze się nie zgłosiła.')),
      panel('Źródła', idle ? h('span', { class: 'soft' }, `Można bezpiecznie pominąć: ${idle}`) : null, h('div', { class: 'tools-row' }, seg(srcSeg, Object.entries(S).map(([k, [n, f]]) => [k, `${n}: ${nf.format(mine.filter(f).length)}`]), k => { srcSeg = k; app.reload() })),
        l.length ? table('src', [{ t: 'Źródło', s: x => x.name, f: x => two(x.name, raw(x.agent)) }, { t: 'Stan', s: x => x.state, f: x => stateChip(x.state) }, l.some(x => x.state !== 'ok') ? { t: 'Co to znaczy', f: x => x.state === 'ok' ? '' : h('span', { class: 'soft' }, x.state === 'offer' ? x.why : x.hint || x.why), c: 'grow' } : null, { t: 'Linie od początku', r: 1, l: 'linie', s: x => x.lines, f: x => nf.format(x.lines) }, { t: 'Zdarzenia', r: 1, l: 'zdarzenia', s: x => x.events, f: x => nf.format(x.events) }, { t: 'Ostatnio', s: x => x.last, f: x => when(x.last) }].filter(Boolean), l, x => openSource(x.agent, x.name)) : empty('Brak takich źródeł.'))))
  return null
}
