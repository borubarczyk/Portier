// Otwarte porty: na czym słuchają maszyny, jak groźne to jest i czy ktoś wszedł z internetu.
import { h, app, api, post, admin, main, kids, guard, toast, btn, empty, sec, panel, head, seg, two, table, when, exact, span, nf, raw } from './ui.js'
import { F, params, commit, active, addTerm } from './filter.js'
import { open, part, fact, facts, ans, chain, connCols, openConn, openIP, openEntity, redraw, goTo } from './details.js'

const RISK = { high: ['Wysokie', 3], mid: ['Średnie', 2], low: ['Niskie', 0] }, REACH = { net: 'Tak, potwierdzone', lan: 'Sieć lokalna, z internetu nie widziano', local: 'Tylko ta maszyna' }
const LIMITS = 'Portier nie skanuje Cię z zewnątrz. Brak połączeń z internetu nie dowodzi, że port jest zamknięty: mógł go po prostu nikt jeszcze nie sprawdzić.'
const BLIND = 'Lista nie obejmuje portów, które przekazują same reguły zapory dodane poza Dockerem (np. ręczne DNAT w iptables albo Kubernetes), ani kontenerów z własnym adresem w sieci (macvlan). Porty wystawione przez Dockera są na liście także bez docker-proxy. Połączenie przez tunel lub proxy wygląda jak połączenie od tego tunelu, a nie z internetu.'
const riskL = p => h('span', { class: 'v' }, h('i', { class: 'sev s' + RISK[p.risk][1], 'aria-hidden': 'true' }), p.risk === 'high' ? h('b', {}, RISK.high[0]) : RISK[p.risk][0])
// Maszyna z publicznym adresem nie stoi w sieci lokalnej, więc tej nazwy przy niej nie używamy.
const reachT = p => p.reach === 'lan' && p.public ? 'Z internetu nie widziano, ale maszyna ma publiczny adres' : REACH[p.reach]
const who = p => p.container || p.proc || 'Nieznany program'
const whoT = p => raw(p.container || p.proc) || who(p)
const proto = p => `${p.port} ${p.proto.toUpperCase()}`
let risk = '', reach = ''

export async function ports(ok) {
  const d = await api('ports?' + params())
  if (!ok()) return
  const live = d.ports.filter(p => !p.gone), gone = d.ports.filter(p => p.gone), l = live.filter(p => (!risk || p.risk === risk) && (!reach || p.reach === reach))
  const cur = F.terms.filter(t => t.f === 'agent' && !t.not), n = (k, v, o, ov) => nf.format(live.filter(p => (!v || p[k] === v) && (!ov || p[o] === ov)).length)
  const pick = h('select', { 'aria-label': 'Maszyna', onchange: e => { const v = e.target.value; F.terms = F.terms.filter(t => t.f !== 'agent'); if (v) addTerm('agent', v); e.target.blur(); commit() } }, h('option', { value: '' }, 'Wszystkie maszyny'), d.agents.map(a => h('option', { value: a.name, selected: cur.length === 1 && cur[0].v === a.name }, raw(a.name))))
  const bad = d.agents.filter(a => a.state !== 'ok'), learn = d.agents.filter(a => a.learning)
  const cols = [
    { t: 'Ryzyko', s: p => RISK[p.risk][1], f: p => p.ok_by ? h('span', { class: 'cellname' }, riskL(p), h('small', {}, 'Tak ma być')) : riskL(p) },
    { t: 'Port', s: p => p.port, f: p => two(proto(p), p.label.split(' (')[0]), c: 'wide' }, { t: 'Program', s: who, f: p => two(whoT(p), raw(p.agent)), c: 'wide' },
    { t: 'Dostęp z internetu', s: p => Object.keys(REACH).indexOf(p.reach), f: p => p.reach === 'net' ? two('Dostępny z internetu', `potwierdzone, ostatnio ${when(p.seen_at)}`) : p.public && p.reach === 'lan' ? two('Z internetu nie widziano', 'maszyna ma publiczny adres') : h('span', { class: 'soft' }, reachT(p)) },
    { t: 'Co zrobić', f: p => h('span', { class: p.risk === 'low' || p.ok_by ? 'soft' : null }, p.ok_by ? 'Nic, port jest oznaczony jako zamierzony.' : p.todo), c: 'grow' }, { t: 'Otwarty od', s: p => p.since, f: p => when(p.since) }]
  main.replaceChildren(...kids([head('Otwarte porty', 'Na czym Twoje maszyny czekają na połączenia. Najgroźniejsze są na górze.'), h('div', { class: 'stack' },
    bad.length ? panel('Maszyny bez świeżej listy', null, table('pbad', [{ t: 'Maszyna', s: a => a.name, f: a => h('b', {}, raw(a.name)) }, { t: 'Dlaczego', f: why, c: 'grow' }, { t: 'Ostatnia lista', f: a => a.last ? when(a.last) : 'Nigdy' }, { t: '', f: a => a.state === 'old' && admin() ? btn('Zaktualizuj agenta', () => goTo('ustawienia/aktualizacje')) : null }], bad)) : null,
    h('section', { class: 'panel' }, sec('Porty', h('span', { class: 'soft num' }, `Razem ${nf.format(l.length)}`)), h('div', { class: 'tools-row' }, pick, seg(risk, [['', 'Każde ryzyko'], ...Object.entries(RISK).map(([k, x]) => [k, x[0]])].map(([k, t]) => [k, `${t}: ${n('risk', k, 'reach', reach)}`]), k => { risk = k; app.reload() }, 'Ryzyko'),
      seg(reach, [['', 'Wszystkie'], ['net', 'Z internetu'], ['lan', 'Nie widziano z internetu'], ['local', 'Tylko ta maszyna']].map(([k, t]) => [k, `${t}: ${n('reach', k, 'risk', risk)}`]), k => { reach = k; app.reload() }, 'Dostępność')),
      l.length ? table('ports', cols, l, openPort, 60) : active() || risk || reach ? empty('Nic nie pasuje do ustawionych filtrów.', btn('Wyczyść filtry', () => { risk = reach = ''; F.q = ''; F.terms = []; commit() })) : empty('Lista pojawi się minutę po zgłoszeniu się agenta w nowej wersji.', admin() ? btn('Dodaj maszynę', () => goTo('ustawienia/maszyny')) : null),
      h('p', { class: 'soft note-s tools-row' }, LIMITS), learn.length ? h('p', { class: 'soft note-s tools-row' }, `Trwa zapamiętywanie portów bez alarmu: ${learn.map(a => `${a.name} do ${exact(a.learning)}`).join('; ')}.`) : null),
    gone.length ? panel('Zamknięte', h('span', { class: 'soft' }, 'ostatnio zniknęły z listy'), table('pgone', [cols[1], cols[2], { t: 'Pierwszy raz', l: 'od', s: p => p.first, f: p => when(p.first) }, { t: 'Zniknął', l: 'zniknął', s: p => p.gone, f: p => when(p.gone) }], gone.sort((a, b) => b.gone - a.gone), openPort, 15)) : null)]))
  return null
}
const why = a => a.state === 'old' ? 'Agent działa, ale nie przysyła listy portów. Trzeba go zaktualizować.' : a.state === 'error' ? `Agent nie mógł odczytać listy: ${a.err}. Uruchom go jako root.` : 'Agent milczy, więc lista może być nieaktualna.'

const addr = a => ({ '0.0.0.0': 'wszystkie adresy IPv4', '::': 'wszystkie adresy (IPv6 i zwykle IPv4)' })[a] || a
export const openPort = p => open('Otwarty port', `o${p.agent}|${p.proto}|${p.port}`, async () => {
  const { port: x, conns, days } = await api('port?' + new URLSearchParams({ agent: p.agent, proto: p.proto, port: p.port }))
  const mark = on => guard(async () => { await post('port', { agent: x.agent, proto: x.proto, port: x.port, expected: on }); toast(on ? 'Oznaczono: tak ma być' : 'Oznaczenie cofnięte'); redraw(); app.reload() })()
  return [h('div', { class: 'd-head' }, h('h1', {}, `${proto(x)} na `, raw(x.agent)), h('p', { class: 'soft' }, x.label, ', ', whoT(x)), h('div', { class: 'acts' }, admin() ? x.ok_by ? btn('Cofnij „Tak ma być”', () => mark(false)) : btn('Tak ma być', () => mark(true)) : null)),
    x.gone ? h('div', { class: 'story' }, h('p', {}, `Port jest już zamknięty. Zniknął ${exact(x.gone)}.`)) : x.silent ? h('div', { class: 'story' }, h('p', {}, 'Agent nie przysyła świeżej listy, więc to może być nieaktualne.')) : null,
    part('Najważniejsze', h('dl', { class: 'answers' },
      ans('Jak groźne?', riskL(x), x.why), ans('Co zrobić?', x.ok_by ? 'Nic, tak ma być' : x.todo, x.ok_by ? `Oznaczył ${x.ok_by}, ${exact(x.ok_ts)}. Nie będzie alarmu o tym porcie.` : ''),
      ans('Czy jest dostępny z internetu?', reachT(x), x.reach === 'net' ? `Ostatnio ${exact(x.seen_at)} z adresu ${x.seen_ip}. Różnych adresów z internetu: ${nf.format(x.seen_ips)}.` : x.reach === 'local' ? 'Program słucha tylko na adresie 127.0.0.1 lub ::1, do którego nie da się dojść z sieci.' : [...x.notes, LIMITS].join(' ')),
      ans('Od kiedy otwarty?', exact(x.since), x.gone ? '' : `Trwa to ${span(Date.now() - x.since).replace(/\.$/, '')}.${x.first < x.since ? ` Pierwszy raz widziany ${exact(x.first)}, potem był zamknięty.` : ' Dokładniej: od chwili, gdy Portier zobaczył go pierwszy raz.'}`))),
    part('Skąd to wiemy', chain([{ d: `Agent na ${x.agent} co minutę czyta z systemu listę portów, na których programy czekają na połączenia.` },
      x.inner ? { d: `Port ${x.port} maszyny prowadzi do portu ${x.inner} w kontenerze ${x.container}. Tak zapisał to Docker, który otwiera porty z pominięciem zapory ufw.` } : null,
      { d: x.label === 'Nierozpoznana usługa' ? 'Ani nazwa programu, ani numer portu nie wskazują znanej usługi.' : 'Rodzaj usługi podaje nazwa programu, a gdy nic nie mówi, numer portu.' },
      { d: x.proto === 'udp' ? 'Połączeń UDP agent nie zapisuje.' : `Dostępność z internetu wynika tylko z zapisanych połączeń, najwyżej z ${days} dni.` }])),
    x.proto === 'tcp' ? part('Kto się łączył', conns.length ? table('pconn', connCols().filter((_, i) => [0, 3, 4, 6, 8].includes(i)), conns, c => openConn(c.id), 12) : h('p', { class: 'soft' }, 'W historii nie ma żadnych połączeń z tym portem.')) : null,
    part('Dane', facts(fact('Słucha na', x.addrs.map(addr).join(', ')), fact('Program', raw(x.proc)), fact('Kontener', raw(x.container)), fact('Port w kontenerze', x.inner ? String(x.inner) : ''), fact('Ostatni z internetu', x.seen_ip, { open: () => openIP(x.seen_ip) }), fact('Maszyna', x.agent, { open: () => openEntity('agent', x.agent), f: 'agent' }))),
    part('Czego nie widać', h('p', { class: 'soft note-s' }, BLIND))]
})
