// Formularze konfiguracji: książka adresowa, integracje, maszyny, konta.
import { h, st, app, api, post, guard, toast, admin, when, vlabel, btn, $, main, kids, raw, T, lang, NOFILL } from './ui.js'
import { hinted } from './hint.js'

export const RATINGS = [['', 'Automatyczna: Portier ocenia sam'], ['known', 'Znany: ufam, nie alarmuj'], ['normal', 'Zwykły: to nic groźnego'], ['watch', 'Podejrzany: miej na oku'], ['attack', 'Atakuje: traktuj jak napastnika']]
export const ratingOf = a => a.trusted ? 'known' : a.rating || ''
export function addrForm(a, askIP, done, lan) {
  const f = h('form', { class: 'form' },
    askIP ? h('label', { style: 'grid-column:1/-1' }, 'Adres lub sieć', hinted(h('input', { type: 'text', name: 'ip', required: true, value: a.ip || '', placeholder: 'np. 192.168.1.0/24', autocapitalize: 'off', autocomplete: 'off' }), lan)) : '',
    h('label', {}, 'Nazwa', h('input', { type: 'text', name: 'name', value: a.name || '', placeholder: 'Serwer biura' })),
    h('label', {}, 'Grupa', h('input', { type: 'text', name: 'group', value: a.group || '', placeholder: 'Firma' })),
    h('label', { style: 'grid-column:1/-1' }, 'Ocena', h('select', { name: 'rating' }, RATINGS.map(([v, n]) => h('option', { value: v, selected: v === ratingOf(a) }, n)))),
    h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zapisz'), a.saved && h('button', { class: 'btn plain', type: 'button', onclick: guard(async () => { await api('addresses?ip=' + encodeURIComponent(a.ip), { method: 'DELETE' }); toast('Usunięto oznaczenie'); (done || app.reload)() }) }, 'Usuń oznaczenie')))
  f.addEventListener('submit', guard(async e => {
    e.preventDefault()
    const d = new FormData(f)
    await api('addresses', { method: 'PUT', body: JSON.stringify({ ip: askIP ? d.get('ip') : a.ip, name: d.get('name'), group: d.get('group'), trusted: d.get('rating') === 'known', rating: d.get('rating') === 'known' ? '' : d.get('rating'), note: a.note || '' }) })
    if (a.orig && d.get('ip').trim() !== a.orig) await api('addresses?ip=' + encodeURIComponent(a.orig), { method: 'DELETE' })
    toast('Zapisano' + (d.get('name') ? ': ' + d.get('name') : '')); (done || app.reload)()
  }))
  return f
}
export function adguardPanel(list, hint, found = []) {
  const box = h('div', {}), warn = h('p', { class: 'note', role: 'status', hidden: true })
  const edit = (c, at) => {
    const f = h('form', { class: 'form' },
      h('label', { style: 'grid-column:1/-1' }, 'Adres', hinted(h('input', { type: 'text', name: 'url', required: true, value: c?.url || at || '', readonly: !!c, placeholder: 'np. http://192.168.1.5:3000', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' }), hint)),
      h('label', {}, 'Login (tylko AdGuard)', h('input', { type: 'text', name: 'user', ...NOFILL, value: c?.user || '', autocapitalize: 'off' })),
      h('label', {}, 'Hasło', h('input', { type: 'password', name: 'password', ...NOFILL, autocomplete: 'new-password', placeholder: c ? 'Bez zmian' : '' })),
      h('label', { style: 'grid-column:1/-1' }, 'Nazwa (nieobowiązkowa)', h('input', { type: 'text', name: 'name', maxlength: 40, value: c?.name || '', placeholder: 'serwer-dom' })),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'insecure', checked: !!c?.insecure }), 'Zaakceptuj własny certyfikat (HTTPS)'))
    const go1 = h('button', { class: 'btn main' }, 'Sprawdź i zapisz'), bad = h('p', { class: 'err', role: 'alert', hidden: true, style: 'grid-column:1/-1' })
    f.append(bad, h('div', { class: 'acts' }, go1, (c || list.length > 0) && h('button', { class: 'btn plain', type: 'button', onclick: () => box.replaceChildren(addBtn()) }, 'Anuluj')))
    f.onsubmit = guard(async e => {
      e.preventDefault(); const v = new FormData(f); go1.disabled = true; go1.textContent = T('Sprawdzam połączenie'); bad.hidden = true
      try {
        const { warning } = await post('adguard', { url: v.get('url'), user: v.get('user'), password: v.get('password'), name: v.get('name'), insecure: v.has('insecure') })
        agNote = warning; toast('Podłączono'); setTimeout(() => st.view === 'ustawienia' && app.reload(), 1500)
      } catch (e) { if (e.message === 'auth') throw e; bad.textContent = T((e.message === 'Failed to fetch' ? 'Brak połączenia z serwerem' : e.message.replace(/^./, x => x.toUpperCase())) + '.'); bad.hidden = false
      } finally { go1.disabled = false; go1.textContent = T('Sprawdź i zapisz') }
    })
    box.replaceChildren(f); f.querySelector(c || at ? '[name=user]' : '[name=url]').focus({ preventScroll: true })
  }
  const addBtn = () => h('button', { class: 'btn', onclick: () => edit() }, 'Dodaj AdGuard lub Pi-hole')
  if (agNote) { warn.textContent = T(agNote); warn.hidden = false; agNote = '' }
  box.append(addBtn())
  return [h('h3', {}, 'AdGuard Home i Pi-hole'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Nazwy stron zamiast adresów i kto o co pytał. Portier sam rozpozna, co jest pod adresem. Użyj hasła do tamtego panelu. Pi-hole nie ma loginu i musi być w wersji 6 lub nowszej.'), warn,
    list.length ? h('ul', { class: 'kv', style: 'margin-bottom:12px' }, list.map(c => h('li', { style: 'align-items:center' }, h('span', {}, raw(c.name || c.url.replace(/^https?:\/\//, '')), h('small', { class: 'soft', style: 'display:block;font-weight:400' }, raw(c.name ? c.url + ' · ' : ''), [c.kind === 'pihole' ? 'Pi-hole' : 'AdGuard', c.state, c.env && 'z pliku .env'].filter(Boolean).join(' · '))),
      c.env ? '' : h('span', { class: 'rowacts' }, h('button', { class: 'btn plain', onclick: () => edit(c) }, 'Zmień'), h('button', { class: 'btn plain', 'aria-label': 'Odłącz ' + (c.name || c.url), onclick: guard(async () => { if (!confirm(`Odłączyć ${c.name || c.url}?`)) return; await api('adguard?url=' + encodeURIComponent(c.url), { method: 'DELETE' }); toast('Odłączono'); app.reload() }) }, 'Odłącz'))))) : '',
    found.length ? h('div', { style: 'margin-bottom:12px' }, h('p', { class: 'soft' }, 'Wykryte w Twojej sieci, jeszcze niepodłączone:'), h('div', { class: 'acts', style: 'margin-top:6px' }, found.map(x => btn([raw(`${x.url.replace(/^https?:\/\//, '')} (${x.agent}, ${x.who})`)], () => edit(null, x.url))))) : '', box]
}
let agNote = ''
export function connectForm(fields, label, send, cancel) {
  const bad = h('p', { class: 'err', role: 'alert', hidden: true, style: 'grid-column:1/-1' }), b = h('button', { class: 'btn main' }, label)
  const f = h('form', { class: 'form' }, fields, bad, h('div', { class: 'acts' }, b, cancel && h('button', { class: 'btn plain', type: 'button', onclick: cancel }, 'Anuluj')))
  f.onsubmit = guard(async e => {
    e.preventDefault(); b.disabled = true; b.textContent = T('Sprawdzam'); bad.hidden = true
    try { await send(new FormData(f)); setTimeout(() => st.view === 'ustawienia' && app.reload(), 1200) }
    catch (e) { if (e.message === 'auth') throw e; bad.textContent = T((e.message === 'Failed to fetch' ? 'Brak połączenia z serwerem' : e.message.replace(/^./, x => x.toUpperCase())) + '.'); bad.hidden = false }
    finally { b.disabled = false; b.textContent = T(label) }
  })
  return f
}
export function settingBox(c, info, open, off) {
  const box = h('div', {}), idle = () => box.replaceChildren(h('div', { class: 'acts' }, h('button', { class: 'btn' + (c.from ? '' : ' main'), onclick: () => { box.replaceChildren(open(idle)); box.querySelector('input')?.focus({ preventScroll: true }) } }, c.from ? 'Zmień' : 'Podłącz'),
    c.from === 'panel' && h('button', { class: 'btn plain', onclick: guard(async () => { if (!confirm('Odłączyć?')) return; await off(); toast('Odłączono'); app.reload() }) }, 'Odłącz')))
  idle()
  return [c.from ? h('p', { style: 'margin-bottom:12px;overflow-wrap:anywhere' }, h('b', {}, raw(c.url.replace(/^https?:\/\//, ''))), h('small', { class: 'soft', style: 'display:block' }, [info, c.from === 'env' && 'z pliku .env'].filter(Boolean).join(' · '))) : '', box]
}
const wide = { style: 'grid-column:1/-1' }
const unifiHelp = () => h('details', { class: 'help' }, h('summary', {}, 'Skąd wziąć klucz API'), h('ol', { class: 'steps' },
  ['Otwórz UniFi Network w przeglądarce, na lokalnym adresie konsoli, i zaloguj się kontem administratora.', 'Wejdź w Settings, Control Plane, Integrations. Nazwy zależą od wersji: szukaj Integrations albo API Keys.', 'Utwórz klucz (Create API Key), nazwij go Portier i skopiuj od razu, bo UniFi pokaże go tylko raz.', 'Wklej go niżej. Portier tylko czyta listę urządzeń, niczego w UniFi nie zmienia.'].map(t => h('li', {}, t))),
h('p', { class: 'soft note-s' }, 'Nie ma takiej pozycji? Zaktualizuj aplikację UniFi Network i sprawdź, czy konto ma pełne uprawnienia administratora. Klucz z unifi.ui.com (Site Manager) tu nie zadziała. Starsza wersja bez kluczy API też się przyda: wyśle logi przez syslog, a nazwy urządzeń wpiszesz ręcznie.'))
export function unifiPanel(c, hint) {
  return [h('h3', {}, 'UniFi'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Nazwy urządzeń i powiadomienia o nowych. Potrzebny jest klucz API z UniFi Network.'),
    c.from ? null : unifiHelp(),
    settingBox(c, c.state, cancel => connectForm([
      h('label', wide, 'Adres konsoli', hinted(h('input', { type: 'text', name: 'url', required: true, value: c.url, inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' }), hint || 'https://192.168.1.1')),
      h('label', wide, 'Klucz API', h('input', { type: 'password', name: 'key', autocomplete: 'new-password', placeholder: c.from ? 'Bez zmian' : '' })),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'insecure', checked: c.from ? !!c.insecure : true }), 'Zaakceptuj własny certyfikat konsoli')
    ], 'Sprawdź i zapisz', async v => { await post('config/unifi', { url: v.get('url'), key: v.get('key'), insecure: v.has('insecure') }); toast('UniFi podłączone') }, cancel), () => api('config/unifi', { method: 'DELETE' })),
    h('details', { style: 'margin-top:14px' }, h('summary', { style: 'cursor:pointer;font-weight:600' }, 'Co jeszcze włączyć w UniFi'), h('ol', { class: 'steps' },
      h('li', {}, `Zapora, zagrożenia, VPN i logowania: Settings, CyberSecure, Traffic Logging, Activity Logging (Syslog). Wybierz SIEM Server zamiast Internally Stored, adres ${location.hostname}, port 5514.`),
      h('li', {}, `Ruch całej sieci: NetFlow (IPFIX) w Settings, CyberSecure, Traffic Logging, adres ${location.hostname}, port 2055, wersja 10, próbkowanie wyłączone.`)))]
}
export function ntfyPanel(c, hint) {
  const off = c.report === 'off'
  return [h('h3', {}, 'Powiadomienia ntfy'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Alarmy i raport dzienny na telefon. Przy zapisie wyślę próbne powiadomienie.'),
    settingBox(c, off ? 'bez raportu dziennego' : `raport o ${c.report}`, cancel => connectForm([
      h('label', wide, 'Adres z tematem', hinted(h('input', { type: 'text', name: 'url', required: true, value: c.url, placeholder: 'np. https://ntfy.example.com/portier', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' }), hint)),
      h('label', wide, 'Token (jeśli ntfy wymaga logowania)', h('input', { type: 'password', name: 'token', autocomplete: 'new-password', placeholder: c.token ? 'Bez zmian' : '' })),
      c.token ? h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'drop' }), 'Usuń zapisany token') : '',
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'daily', checked: !off }), 'Wysyłaj raport dzienny'),
      h('label', {}, 'Godzina raportu', h('input', { type: 'time', name: 'report', value: off ? '08:00' : c.report }))
    ], 'Wyślij próbne i zapisz', async v => { await post('config/ntfy', { url: v.get('url'), token: v.get('token'), report: v.has('daily') ? v.get('report') : 'off', drop_token: v.has('drop') }); toast('Zapisano. Sprawdź telefon') }, cancel), () => api('config/ntfy', { method: 'DELETE' }))]
}
export function addMachine(d) {
  const url = location.origin, out = h('div', {})
  const f = h('form', { class: 'form' }, h('label', {}, 'Nazwa maszyny', h('input', { type: 'text', name: 'name', required: true, maxlength: 60, pattern: '[A-Za-z0-9][A-Za-z0-9._\\-]*', title: 'Litery bez polskich znaków, cyfry oraz . _ -', placeholder: 'serwer-2', autocapitalize: 'off', autocomplete: 'off' })),
    h('label', {}, 'System', h('select', { name: 'os' }, h('option', { value: 'l' }, 'Linux'), h('option', { value: 'w' }, 'Windows Server'), h('option', { value: 'd' }, 'Docker (plik .env)'))), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Utwórz polecenie')))
  f.onsubmit = guard(async e => {
    e.preventDefault()
    const v = new FormData(f), n = v.get('name').trim()
    if (d.tokens.some(t => t.name.toLowerCase() === n.toLowerCase()) && !confirm(`${n} ma już token. Nowy unieważni poprzedni. Utworzyć?`)) return
    const { token, name } = await post('tokens', { name: n })
    out.replaceChildren(v.get('os') === 'l' ? cmd('Uruchom na ' + name, `curl -fsSL ${url}/dl/install.sh | sudo ${lang === 'en' ? 'PORTIER_JEZYK=en ' : ''}sh -s -- ${url} ${token} ${name}`, 'Polecenie widać tylko teraz. Agent sam znajdzie SSH, nginx, kontenery i połączenia.')
      : v.get('os') === 'w' ? cmd('Uruchom na ' + name, `& ([scriptblock]::Create((irm ${url}/dl/install.ps1))) -Url ${url} -Token ${token} -Name ${name}${lang === 'en' ? ' -Lang en' : ''}`, 'Polecenie widać tylko teraz. Uruchom w PowerShellu jako administrator.')
        : cmd('Wpisz do .env na ' + name, `PORTIER_AGENT_TOKEN=${token}\nPORTIER_NAME=${name}`, 'Token widać tylko teraz. Potem uruchom: docker compose up -d'))
  })
  return [f, out]
}
export function tokenPanel(d) {
  const old = d.agents.filter(a => a.shared).map(a => a.name)
  return [d.tokens.length ? h('ul', { class: 'kv', style: 'margin:12px 0' }, d.tokens.map(t => h('li', { style: 'align-items:center' }, h('span', {}, raw(t.name), h('small', { class: 'soft', style: 'display:block;font-weight:400' }, t.last ? 'używany ' + when(t.last) : 'jeszcze nieużyty')),
    h('button', { class: 'btn plain', onclick: guard(async () => { if (!confirm(`Odebrać token maszynie ${t.name}? Przestanie wysyłać dane.`)) return; await api('tokens?name=' + encodeURIComponent(t.name), { method: 'DELETE' }); app.reload() }) }, 'Odbierz')))) : h('p', { class: 'soft', style: 'margin:10px 0' }, 'Żadna maszyna nie ma jeszcze własnego tokenu.'),
  h('p', { class: 'soft', style: 'margin:10px 0' }, !d.shared ? 'Wspólny token jest wyłączony.' : old.length ? `Wspólnego tokenu używają jeszcze: ${old.join(', ')}. Daj im własne, potem go wyłącz.` : 'Wspólny token działa, ale nikt go nie używa. Możesz go wyłączyć.'),
  h('button', { class: 'btn', onclick: guard(async () => { if (d.shared && old.length && !confirm(`Te maszyny przestaną wysyłać dane: ${old.join(', ')}. Wyłączyć?`)) return; await post('shared', { on: !d.shared }); app.reload() }) }, d.shared ? 'Wyłącz wspólny token' : 'Włącz wspólny token')]
}
export function tilePanel() {
  const out = h('div', {}), url = location.origin
  const show = guard(async () => {
    const { key } = await api('tile')
    out.replaceChildren(cmd('Wklej do services.yaml', `- Portier:
    icon: ${url}/icon.svg
    href: ${url}
    description: ${T('Kto i po co się łączy')}
    widget:
      type: customapi
      url: ${url}/api/status
      refreshInterval: 30000
      headers:
        Authorization: Bearer ${key}
      mappings:
        - field: stan
          label: ${T('Stan')}
        - field: sprawy
          label: ${T('Do sprawdzenia')}
          format: number
        - field: atakuje
          label: ${T('Atakuje')}
          format: number
        - field: zalogowani
          label: ${T('Logowania')}
          format: number`, 'Klucz pokazuje tylko te liczby. Nie da się nim wejść do panelu.'),
      h('button', { class: 'btn plain', style: 'margin-top:8px', onclick: guard(async () => { await post('tile'); toast('Nowy klucz, stary już nie działa'); show() }) }, 'Zmień klucz'))
  })
  return [h('p', { class: 'soft', style: 'margin:10px 0 14px' }, 'Stan Portiera obok reszty usług, dla strony zbudowanej na Homepage.'), h('button', { class: 'btn', onclick: show }, 'Pokaż konfigurację'), out]
}
export const field = (t, a) => h('label', {}, t, h('input', { required: true, ...a }))
export async function mfaForm(done) {
  const d = await post('mfa/start')
  const f = h('form', { class: 'stackform' }, h('p', {}, 'Zeskanuj kod w aplikacji uwierzytelniającej, np. Aegis, Google Authenticator lub Bitwarden.'),
    h('img', { class: 'qr', src: d.qr, alt: 'Kod QR do konfiguracji MFA', width: 220, height: 220 }), h('details', {}, h('summary', {}, 'Nie mogę zeskanować'), h('pre', {}, d.secret)),
    field('Kod z aplikacji', { type: 'text', name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7 }), h('button', { class: 'btn main' }, 'Włącz MFA'))
  f.onsubmit = guard(async e => { e.preventDefault(); await post('mfa/enable', { code: new FormData(f).get('code') }); toast('MFA włączone'); done() })
  return f
}
// Polecenie do skopiowania.
export const cmd = (t, c, note) => h('div', { class: 'copy' }, h('h3', {}, t), h('p', { class: 'soft' }, note), h('pre', {}, c),
  h('div', {}, h('button', { type: 'button', class: 'btn', onclick: guard(async () => { if (!navigator.clipboard) throw new Error('Skopiuj ręcznie: kopiowanie wymaga HTTPS'); await navigator.clipboard.writeText(c); toast('Skopiowano') }) }, 'Kopiuj')))
