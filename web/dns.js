// Serwery DNS, które Portier pyta o nazwy komputerów, np. kontroler domeny.
import { h, api, post, app, guard, toast, btn, raw, nf, T, mark } from './ui.js'
import { chain, part } from './details.js'

let note = ''
export function dnsPanel(d) {
  const act = f => guard(async () => { await f(); app.reload() })
  const add = addr => guard(async () => { const { warning } = await post('resolvers', { addr }); note = warning; toast('Dodano'); app.reload() })()
  const inp = h('input', { type: 'text', name: 'addr', required: true, placeholder: 'np. 192.168.1.10', inputmode: 'decimal', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' }), bad = h('p', { class: 'err', role: 'alert', hidden: true, style: 'grid-column:1/-1' }), go = h('button', { class: 'btn main' }, 'Sprawdź i dodaj')
  const f = h('form', { class: 'form' }, h('label', { style: 'grid-column:1/-1' }, 'Adres IP serwera DNS', inp), bad, h('div', { class: 'acts' }, go))
  f.onsubmit = guard(async e => {
    e.preventDefault(); go.disabled = true; go.textContent = T('Sprawdzam'); bad.hidden = true
    try { const { warning } = await post('resolvers', { addr: inp.value }); note = warning; toast('Dodano'); app.reload() }
    catch (e) { if (e.message === 'auth') throw e; bad.textContent = T(e.message.replace(/^./, x => x.toUpperCase()) + '.'); bad.hidden = false }
    finally { go.disabled = false; go.textContent = T('Sprawdź i dodaj') }
  })
  const warn = note ? h('p', { class: 'note', role: 'status' }, note) : null; note = ''
  return [h('h3', {}, 'Nazwy komputerów z DNS'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Portier zapyta wskazany serwer, np. kontroler domeny, jak nazywa się komputer o danym adresie. Pyta po kolei i kończy na pierwszym, który zna nazwę. Sam pyta tylko o adresy z sieci lokalnej.'), warn,
    d.servers.length ? h('ul', { class: 'kv', style: 'margin-bottom:12px' }, d.servers.map((x, i) => h('li', { style: 'align-items:center' }, h('span', {}, `${i + 1}. `, raw(x.addr), x.blank ? [' ', mark('watch')] : null, h('small', { class: 'soft', style: 'display:block;font-weight:400' }, x.blank ? x.state : `${T(x.state)} · ${T('podał nazw')}: ${nf.format(x.names)}`)),
      h('span', { class: 'rowacts' }, i ? btn('Wyżej', act(() => post('resolvers', { addr: x.addr, up: true })), 'plain') : null, btn('Usuń', act(async () => { if (confirm(`Usunąć serwer ${x.addr}?`)) await api('resolvers?addr=' + encodeURIComponent(x.addr), { method: 'DELETE' }) }), 'plain'))))) : null,
    d.found.length ? h('div', { style: 'margin-bottom:12px' }, h('p', { class: 'soft' }, 'Wykryte w Twojej sieci:'), h('div', { class: 'acts', style: 'margin-top:6px' }, d.found.map(x => btn([raw(`${x.addr} (${x.agent}, ${x.who})`)], () => add(x.addr))))) : null, f,
    h('details', { class: 'help', style: 'margin-top:14px' }, h('summary', {}, 'Serwer nie zna nazw? Strefa wyszukiwania wstecznego'), h('ol', { class: 'steps' }, ['Na kontrolerze domeny otwórz Menedżera DNS (dnsmgmt.msc).', 'Kliknij prawym przyciskiem „Strefy wyszukiwania wstecznego” i wybierz „Nowa strefa”.', 'Wybierz strefę podstawową, IPv4 i podaj początek adresów swojej sieci, np. 192.168.1.', 'Zezwól tylko na bezpieczne aktualizacje dynamiczne.', 'Komputery dopiszą się same po odnowieniu adresu. Przyspieszysz to na komputerze poleceniem: ipconfig /registerdns'].map(t => h('li', {}, t))))]
}
// Odpowiednik nslookup w szczegółach adresu.
export function askDNS(ip, own) {
  const out = h('div', {}), b = btn('Zapytaj serwery DNS o nazwę', guard(async () => {
    if (!own && !confirm('To adres spoza Twojej sieci, więc pytanie może wyjść do internetu. Zapytać?')) return
    b.disabled = true
    try { out.replaceChildren(chain((await post('resolvers/ask', { ip })).map(x => ({ t: [raw(x.server)], d: x.name ? raw(x.name) : x.err })))) } finally { b.disabled = false }
  }))
  return part('Nazwa z DNS', h('div', { class: 'acts' }, b), out)
}
