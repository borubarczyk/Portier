// Urządzenia → Mapa: co jest z czym połączone. Drzewo z UniFi, a bez niego sama lista pod routerem.
import { h, api, main, admin, btn, empty, head, panel, rate, raw, mark, T, app, st } from './ui.js'
import { F } from './filter.js'
import { openDevice, goTo } from './details.js'

const closed = new Set() // zwinięte gałęzie
let timer
export async function topology(ok, tabs) {
  const d = await api('topology')
  if (!ok()) return
  const q = F.q.toLowerCase(), hit = n => !q || [n.name, n.ip, n.mac, n.model, n.agent].join(' ').toLowerCase().includes(q)
  const kidsOf = id => d.nodes.filter(n => n.up === id), all = id => kidsOf(id).flatMap(n => [n, ...n.kind === 'unifi' ? all(n.id) : []])
  const sum = l => l.reduce((a, n) => a + n.bps, 0)
  const chip = n => h('button', { type: 'button', class: 'chip-n' + (n.off ? ' off' : '') + (n.alerts ? ' warn' : ''), onclick: () => openDevice(n.mac), title: [n.ip, n.mac, n.how].filter(Boolean).join(', ') },
    n.alerts ? h('i', { class: 'led bad' }) : n.new ? mark('watch') : h('i', { class: 'led ' + (n.off ? '' : 'ok') }), h('span', {}, raw(n.name)), n.agent ? h('small', {}, 'agent') : null, n.how === 'Wi-Fi' ? h('small', {}, 'Wi-Fi') : null, n.bps > 1000 ? h('small', { class: 'num' }, rate(n.bps)) : null)
  const branch = n => {
    const under = kidsOf(n.id), infra = under.filter(x => x.kind === 'unifi'), cl = under.filter(x => x.kind !== 'unifi' && hit(x)), total = all(n.id).filter(x => x.kind !== 'unifi'), shut = closed.has(n.id) && !q
    if (q && !hit(n) && !cl.length && !all(n.id).some(hit)) return null
    return h('li', {}, h('div', { class: 'hub-n' + (n.off ? ' off' : '') }, h('i', { class: 'led ' + (n.off ? 'bad' : 'ok') }), h('span', {}, h('button', { type: 'button', class: 'linkish', onclick: () => openDevice(n.mac) }, raw(n.name || n.model)), h('small', { class: 'soft' }, [raw(n.model), n.off ? 'Nie działa' : '', total.length ? `klienci: ${total.length}` : ''].filter(Boolean).flatMap((x, i) => i ? [' · ', x] : [x]))), total.length && sum(total) > 1000 ? h('span', { class: 'num soft end' }, rate(sum(total))) : null,
      under.length ? btn(shut ? 'Rozwiń' : 'Zwiń', () => { shut ? closed.delete(n.id) : closed.add(n.id); app.reload() }, 'plain sm') : null),
    shut ? null : [cl.length ? h('div', { class: 'chips-n' }, cl.map(chip)) : null, infra.length ? h('ul', { class: 'topo' }, infra.map(branch)) : null])
  }
  const roots = d.nodes.filter(n => !n.up && n.kind === 'unifi'), loose = d.nodes.filter(n => !n.up && n.kind !== 'unifi' && hit(n)), tree = roots.map(branch).filter(Boolean)
  main.replaceChildren(head('Urządzenia', 'Co jest z czym połączone. Kliknij urządzenie, żeby zobaczyć, co robi.', tabs),
    d.nodes.length ? panel('Mapa sieci', h('span', { class: 'soft num' }, `Urządzenia: ${d.nodes.length}`), h('ul', { class: 'topo root' }, tree, loose.length ? h('li', {}, h('div', { class: 'hub-n' }, h('i', { class: 'led' }), h('span', {}, d.unifi ? 'Nie wiadomo, gdzie są podłączone' : 'Sieć lokalna', h('small', { class: 'soft' }, d.unifi ? 'UniFi ich teraz nie pokazuje albo nie podało, przez co idą.' : 'Podłącz UniFi, a zobaczysz, do którego przełącznika lub punktu Wi-Fi należy każde urządzenie.')), !d.unifi && admin() ? btn('Podłącz UniFi', () => goTo('ustawienia/integracje'), 'sm') : null), h('div', { class: 'chips-n' }, loose.map(chip))) : null),
      !tree.length && !loose.length ? empty('Nic nie pasuje do wyszukiwania.') : null,
      h('div', { class: 'legend' }, [['led ok', 'Widoczne'], ['led bad', 'Ma alarm do sprawdzenia'], ['led', 'Dawno niewidziane']].map(([c, n]) => h('span', {}, h('i', { class: c }), n)), h('span', {}, mark('watch'), 'Nowe'))) : panel('Mapa sieci', null, empty('Mapa pojawi się po podłączeniu UniFi albo agenta na Linuksie.', admin() ? btn('Otwórz Ustawienia', () => goTo('ustawienia/integracje')) : null)))
  clearTimeout(timer)
  timer = setTimeout(() => st.view === 'urzadzenia' && app.sub === 'mapa' && !document.hidden && !document.querySelector('.pop,#drawer:not([hidden])') && !document.activeElement?.closest?.('.topo') && !String(getSelection()) && app.reload(), 10000)
  return null
}
