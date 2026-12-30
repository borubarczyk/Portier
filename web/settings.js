// Ustawienia: cała konfiguracja w jednym miejscu, podzielona na sekcje.
import { h, hoist, st, app, api, post, admin, main, kids, guard, toast, btn, empty, sec, head, table, two, vlabel, nf, when, exact, size, cap, VERDICT, raw, named, langPick, LOC, T, NOFILL } from './ui.js'
import { chain, open, part, close } from './details.js'
import { certSettings } from './certs.js'
import { threatSettings } from './threats.js'
import { addrForm, ratingOf, adguardPanel, unifiPanel, ntfyPanel, addMachine, tokenPanel, tilePanel, field, mfaForm } from './forms.js'
import { reports } from './raporty.js'
import { crowdsecPanel } from './blocks.js'
import { security } from './security.js'
import { popChecks } from './pop.js'
import { channelPanel } from './kanaly.js'
import { startPanel, startAgain } from './start.js'
import { hints } from './hint.js'
import { dnsPanel } from './dns.js'

const card = (t, desc, ...k) => hoist(h('section', { class: 'panel pad' }, sec(t), desc ? h('p', { class: 'soft lead' }, desc) : null, k))
const short = v => v.length > 12 ? v.slice(0, 7) : v
// W trakcie aktualizacji serwer znika, więc pytamy cierpliwie, aż wróci.
let following = false
async function follow(old) {
  if (following) return
  following = true
  for (let i = 0; i < 200; i++) {
    await new Promise(r => setTimeout(r, 3000))
    const u = await fetch('api/update').then(r => r.ok ? r.json() : null).catch(() => null)
    if (u && u.version !== old && u.state !== 'trwa') return location.reload()
    if (u && u.state && u.state !== 'trwa') break
  }
  following = false; if (st.view === 'ustawienia') app.reload()
}
const ROLE = { admin: 'Admin', podglad: 'Podgląd' }
const IDLE_AFTER = { 15: '15 minutach', 60: 'godzinie', 240: '4 godzinach', 720: '12 godzinach', 1440: 'dobie' }

const editAddr = a => open('Wpis w książce adresowej', 'ks' + a.ip, async () => [h('div', { class: 'd-head' }, h('h1', {}, raw(a.name || a.ip)), h('p', { class: 'soft num' }, a.name ? raw(a.ip) : '')), part('Zmień wpis', addrForm({ ...a, orig: a.ip }, true, () => { close(); app.reload() }))])

const libs = l => h('ul', { class: 'libs' }, l.map(x => h('li', {}, h('a', { href: x.url, target: '_blank', rel: 'noopener noreferrer' }, raw(x.name)), h('span', {}, x.what, raw(x.version ? ' ' + x.version : '')), h('small', { class: 'soft' }, x.license))))

const SECTIONS = {
  konto: ['Moje konto', false, async () => {
    const me = st.me = await api('me'), box = h('div', {})
    const pw = h('form', { class: 'form' }, field('Obecne hasło', { type: 'password', name: 'old', autocomplete: 'current-password' }), field('Nowe hasło (min. 10 znaków)', { type: 'password', name: 'new', minlength: 10, autocomplete: 'new-password' }), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zmień hasło')))
    pw.onsubmit = guard(async e => { e.preventDefault(); await post('password', Object.fromEntries(new FormData(pw))); pw.reset(); toast('Hasło zmienione') })
    if (!me.mfa) box.append(btn('Włącz MFA', guard(async () => box.replaceChildren(await mfaForm(app.reload))), 'main'))
    return [card('Twoje konto', 'Tak widzi Cię teraz Portier. Zmiany na tej stronie dotyczą tylko Twojego konta.', h('dl', { class: 'facts' }, [['Zalogowane konto', raw(me.name)], ['Rola', me.role === 'admin' ? 'Admin: widzi wszystko i może zmieniać ustawienia' : 'Podgląd: tylko patrzy, niczego nie zmieni'], ['Sposób logowania', me.sso ? 'Przez Keycloak' : 'Login i hasło zapisane w Portierze'], ['Automatyczne wylogowanie', me.idle ? `Po ${IDLE_AFTER[me.idle]} bez używania panelu` : 'Najpóźniej 7 dni od zalogowania']].map(([k, v]) => h('div', { class: 'fact' }, h('dt', {}, k), h('dd', {}, v))))),
      card('Wylogowanie', me.sso ? 'Kończy pracę w Portierze w tej przeglądarce. W Keycloak i innych aplikacjach zostajesz zalogowany(-a). Zbieranie danych i alarmy działają dalej.' : 'Kończy pracę w panelu w tej przeglądarce. Na innych urządzeniach zostajesz zalogowany(-a). Zbieranie danych i alarmy działają dalej.', h('div', { class: 'acts' }, btn('Wyloguj się z tej przeglądarki', app.logout), admin() ? h('a', { class: 'btn plain', href: '#ustawienia/bezpieczenstwo' }, 'Zobacz inne urządzenia') : null)),
      st.installer ? card('Aplikacja', 'Portier może działać jak zwykły program, z własną ikoną i w osobnym oknie.', h('div', { class: 'acts' }, btn('Zainstaluj aplikację', guard(async () => { await st.installer.prompt(); st.installer = null; app.reload() }), 'main'))) : null,
      card('Język', 'Zmiana dotyczy tej przeglądarki.', langPick()),
      me.sso ? card('Hasło i MFA', 'Tym kontem zarządza Keycloak. Tam zmienisz hasło i drugi składnik.') : [card('Weryfikacja dwuetapowa (MFA)', me.mfa ? 'Włączona. Przy logowaniu oprócz hasła podajesz kod z aplikacji w telefonie. Po zmianie telefonu poproś admina o wyzerowanie.' : 'Przy logowaniu oprócz hasła podasz kod z aplikacji w telefonie. Samo hasło, nawet wykradzione, wtedy nie wystarczy.', box), card('Zmiana hasła', 'Po zmianie Portier wyloguje to konto na wszystkich innych urządzeniach.', pw)]]
  }],
  uzytkownicy: ['Użytkownicy', true, async () => {
    const users = await api('users')
    const act = (name, action, value, ask) => guard(async () => { if (ask && !confirm(ask)) return app.reload(); await post('users', { name, action, value }, 'PATCH'); toast('Zapisano'); app.reload() })()
    const start = h('input', { type: 'password', name: 'start', required: true, minlength: 10, ...NOFILL, autocomplete: 'new-password' })
    const nu = h('form', { class: 'form', autocomplete: 'off' }, field('Login nowej osoby', { type: 'text', name: 'nowe', ...NOFILL, autocapitalize: 'off' }), h('label', {}, 'Hasło na start (min. 10 znaków)', start, h('small', {}, btn('Wylosuj i pokaż', () => { start.readOnly = false; start.type = 'text'; start.value = [...crypto.getRandomValues(new Uint8Array(16))].map(x => 'abcdefghjkmnpqrstuvwxyz23456789'[x % 31]).join(''); start.focus() }, 'plain'))), h('label', { class: 'wide' }, 'Rola', h('select', { name: 'role' }, h('option', { value: 'podglad' }, 'Podgląd: tylko patrzy'), h('option', { value: 'admin' }, 'Admin: może wszystko'))), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Dodaj konto')))
    nu.onsubmit = guard(async e => { e.preventDefault(); const v = new FormData(nu); await post('users', { name: v.get('nowe'), password: v.get('start'), role: v.get('role') }); toast('Konto dodane'); app.reload() })
    return [card('Konta lokalne', 'Kont z Keycloak tu nie widać, ich role nadaje się w Keycloak.', table('users', [{ t: 'Konto', s: u => u.name, f: u => h('b', {}, raw(u.name)) }, { t: 'MFA', s: u => u.mfa ? 1 : 0, f: u => u.mfa ? 'Włączone' : 'Jeszcze nie' }, { t: 'Rola', f: u => h('select', { 'aria-label': 'Rola konta ' + u.name, onchange: e => act(u.name, 'role', e.target.value, `Zmienić rolę konta ${u.name} na „${ROLE[e.target.value]}”?`) }, Object.entries(ROLE).map(([k, n]) => h('option', { value: k, selected: k === u.role }, n))) },
      { t: '', f: u => h('span', { class: 'rowacts' }, u.mfa ? btn('Wyzeruj MFA', () => act(u.name, 'mfa', '', `Wyzerować MFA konta ${u.name}? Ustawi je od nowa przy logowaniu.`), 'plain') : null, btn('Usuń', () => act(u.name, 'delete', '', `Usunąć konto ${u.name}?`), 'plain')) }], users)), card('Nowe konto', 'Podaj tej osobie login i hasło na start. Hasło zmieni sama w sekcji Moje konto.', nu)]
  }],
  bezpieczenstwo: ['Bezpieczeństwo', true, security],
  maszyny: ['Maszyny i tokeny', true, async () => {
    const d = await api('sources'), old = d.agents.filter(a => Date.now() - a.last > 60000)
    return [card('Dodaj maszynę', 'Agent sam znajdzie logi, kontenery i połączenia. Każda maszyna dostaje własny token.', addMachine(d)), card('Tokeny', 'Token to klucz, którym maszyna przedstawia się Portierowi. Gdy go odbierzesz, maszyna przestanie wysyłać dane, dopóki nie dostanie nowego.', tokenPanel(d)),
      card('Syslog i NetFlow', 'Dla routera, NAS-a, drukarki i innych urządzeń, na których nie da się uruchomić agenta.', h('dl', { class: 'facts' }, [['Syslog (UDP lub TCP)', `${location.hostname}, port 5514`], ['NetFlow lub IPFIX (UDP)', `${location.hostname}, port 2055`]].map(([a, b]) => h('div', { class: 'fact' }, h('dt', {}, a), h('dd', { class: 'num' }, b))))),
      old.length ? card('Milczące maszyny', 'Usuń te, których już nie używasz, żeby nie wywoływały alarmu.', table('dead', [{ t: 'Maszyna', s: a => a.name, f: a => h('b', {}, raw(a.name)) }, { t: 'Ostatnio', s: a => a.last, f: a => when(a.last) }, { t: '', f: a => btn('Usuń', guard(async () => { if (!confirm(`Usunąć ${a.name} z listy? Zebrane zdarzenia zostaną.`)) return; await api('agents?name=' + encodeURIComponent(a.name), { method: 'DELETE' }); app.reload() }), 'plain') }], old)) : null]
  }],
  integracje: ['Integracje', true, async () => {
    const [ags, c, hi, dn, ch, agf] = await Promise.all([api('adguard'), api('config'), hints(), api('resolvers'), api('channels'), api('adguard/found')])
    return [h('section', { class: 'panel pad', style: 'margin-bottom:16px' }, channelPanel(ch)), h('div', { class: 'cards' }, [adguardPanel(ags, hi.adguard, agf), dnsPanel(dn), unifiPanel(c.unifi, hi.unifi), ntfyPanel(c.ntfy, hi.ntfy), crowdsecPanel(c.crowdsec)].map(x => h('section', { class: 'panel pad' }, x)))]
  }],
  certyfikaty: ['Certyfikaty', true, async () => (await certSettings()).map(x => card(...x))],
  adresy: ['Książka adresowa', true, async () => {
    const [book, hi] = await Promise.all([api('addresses'), hints()])
    return [card('Opisane adresy i sieci', 'Nazwij swoje sieci i zaufane adresy. Dokładniejszy wpis wygrywa z ogólnym.', book.length ? table('book', [{ t: 'Nazwa', s: a => a.name || a.ip, f: a => two(raw(a.name || a.ip), a.name ? a.ip : '') }, { t: 'Grupa', s: a => a.group, f: a => raw(a.group) }, { t: 'Ocena', s: ratingOf, f: a => ratingOf(a) ? vlabel(ratingOf(a)) : 'Automatyczna' }, { t: '', f: a => h('span', { class: 'rowacts' }, btn('Zmień', () => editAddr(a), 'plain'), btn('Usuń', guard(async () => { if (!confirm(`Usunąć wpis ${a.name || a.ip}?`)) return; await api('addresses?ip=' + encodeURIComponent(a.ip), { method: 'DELETE' }); app.reload() }), 'plain')) }], book, editAddr) : empty('Zacznij od swojej sieci, np. 192.168.1.0/24, i oznacz ją jako znaną.')), card('Dodaj wpis', 'Istniejący wpis z tym samym adresem zostanie zastąpiony.', addrForm({ trusted: true }, true, null, hi.lan))]
  }],
  ocena: ['Ocena i alarmy', true, async () => {
    const g = await api('general')
    const num = (t, n, v, unit, hint, o = {}) => h('label', {}, t, h('span', { class: 'unit' }, h('input', { type: 'number', name: n, value: v, required: true, ...o }), unit), h('small', { class: 'soft' }, hint))
    const f = h('form', { class: 'form' }, num('Ocena słabnie o połowę po', 'fade', g.fade, 'dniach', 'Bez nowych podejrzanych zdarzeń.', { min: .1, max: 365, step: .1 }), num('Maszyna milczy po', 'silent', g.silent, 'minutach', 'Tyle ciszy wywołuje alarm.', { min: 1, max: 10080 }), num('Nietypowe wysyłanie od', 'upload_mb', g.upload_mb, 'MB na godzinę', 'I tylko, gdy to dużo więcej niż zwykle dla tego urządzenia.', { min: 1 }), num('Dane do nieznanego adresu od', 'out_mb', g.out_mb, 'MB na dobę', 'Tyle wysłane do jednego obcego adresu wywołuje alarm. 0 go wyłącza.', { min: 0 }),
      h('label', {}, 'Adresy do sprawdzania łącza', h('input', { type: 'text', name: 'link_hosts', value: g.link_hosts, required: true, spellcheck: 'false' }), h('small', { class: 'soft' }, 'Portier otwiera i zamyka z nimi połączenie na porcie 443, niczego nie wysyła. Możesz wpisać własne.')),
      h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'link', checked: g.link }), 'Sprawdzaj łącze z internetem'),
      h('label', {}, 'Położenie na mapie', h('input', { type: 'text', name: 'home', value: g.home, placeholder: '52.23,21.01' }), h('small', { class: 'soft' }, 'Szerokość i długość. Tam zbiegają się linie na mapie.')), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zapisz')))
    f.onsubmit = guard(async e => { e.preventDefault(); const v = new FormData(f); await post('general', { ...await api('general'), fade: +v.get('fade'), silent: +v.get('silent'), upload_mb: +v.get('upload_mb'), out_mb: +v.get('out_mb'), home: v.get('home'), link: v.has('link'), link_hosts: v.get('link_hosts') }); toast('Zapisano') })
    const quiet = await api('mutes')
    return [card('Progi', 'Zmiany działają od razu.', f), card('Wyciszone alarmy', 'O tych sprawach Portier nie dzwoni. Nowe wyciszenie dodasz w szczegółach alarmu.', quiet.length ? table('mutes', [{ t: 'Alarm', s: m => m.kind, f: m => h('b', {}, m.kind) }, { t: 'Gdzie', s: m => m.where, f: m => raw(m.where) }, { t: 'Do kiedy', s: m => m.until || 9e15, f: m => m.until ? exact(m.until) : 'Na stałe' }, { t: 'Kto', s: m => m.who, f: m => raw(m.who) }, { t: '', f: m => btn('Cofnij', guard(async () => { await api('mutes?scope=' + encodeURIComponent(m.scope), { method: 'DELETE' }); toast('Alarm znów działa'); app.reload() }), 'plain') }], quiet) : h('p', { class: 'soft' }, 'Nic nie jest wyciszone.')), card('Powiadomienia w panelu', 'Mała karta w rogu, gdy pojawi się alarm albo ktoś zacznie atakować. Ustawienie dotyczy tej przeglądarki.', ...popChecks()), card('Listy zagrożeń', 'Portier raz na dobę pobiera publiczne listy i porównuje z nimi adresy u siebie. Żaden adres nie wychodzi na zewnątrz. Sama lista daje najwyżej ocenę Podejrzany.', await threatSettings()), card('Jak powstaje ocena adresu', 'Każdy adres dostaje od 0 do 100 punktów. To od nich zależy ocena: Zwykły, Podejrzany albo Atakuje.', chain([{ t: 'Zdarzenie', d: 'Każde podejrzane zachowanie dodaje punkty: szukanie plików z hasłami 30, próba ataku na bazę 45, uruchamianie poleceń 55, skanowanie 22, blokada CrowdSec 40, zagrożenie z UniFi 45.' }, { t: 'Powtórki', d: 'Kolejne takie same zdarzenia dodają coraz mniej, najwyżej drugie tyle.' }, { t: 'Logowania', d: '5 świeżych nieudanych prób to 28 punktów, 20 prób to 62, 100 prób to 80.' }, { t: 'Lista zagrożeń', d: 'IPsum 20, Spamhaus DROP 25. Te punkty nie słabną, dopóki adres jest na liście.' }, { t: 'Czas', d: `Pozostałe punkty tracą połowę wartości co ${g.fade.toLocaleString(LOC)} dni.` }, { t: 'Ocena', d: 'Od 20 punktów Podejrzany, od 60 Atakuje. Ocena ręczna zawsze wygrywa.', cls: 'last attack' }]))]
  }],
  dane: ['Baza i kopie', true, async () => {
    const [d, g] = await Promise.all([api('system'), api('general')]), b = d.db, top = Math.max(1, ...b.tables.map(t => t.bytes))
    const f = h('form', { class: 'form' }, h('label', {}, 'Trzymaj historię przez', h('span', { class: 'unit' }, h('input', { type: 'number', name: 'days', value: g.days, min: 1, max: 3650, required: true }), 'dni')), h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zapisz')))
    f.onsubmit = guard(async e => { e.preventDefault(); const days = +new FormData(f).get('days'); if (days < g.days && !confirm(`Historia starsza niż ${days} dni zostanie trwale usunięta. Kontynuować?`)) return; await post('general', { ...await api('general'), days }); toast('Zapisano'); app.reload() })
    const vac = btn('Zwolnij miejsce', guard(async () => { if (!confirm('Porządkowanie może potrwać kilka minut. W tym czasie nowe dane poczekają na maszynach. Rozpocząć?')) return; vac.disabled = true; vac.textContent = T('Porządkuję'); try { await post('system/vacuum'); await api('system?fresh=1'); toast('Gotowe') } finally { app.reload() } }))
    const grow = b.per_day * g.days
    return [card('Baza danych', 'Tu Portier trzyma wszystko, co zebrał. Paski pokazują, co zajmuje najwięcej miejsca.', h('div', { class: 'nums' }, [[size(b.bytes), 'Rozmiar bazy'], [nf.format(b.events), 'Zdarzenia'], [b.per_day ? size(b.per_day) : 'Za wcześnie', 'Przyrost na dobę'], [d.disk_free ? size(d.disk_free) : 'Nieznane', 'Wolne na dysku']].map(([v, n]) => h('div', {}, h('strong', {}, v), h('span', {}, n)))),
      h('ul', { class: 'sizes' }, b.tables.filter(t => t.rows).map(t => h('li', {}, h('span', {}, t.name), h('i', {}, h('u', { style: `width:${Math.max(.5, t.bytes / top * 100)}%` })), h('b', { class: 'num' }, size(t.bytes)), h('small', { class: 'soft num' }, nf.format(t.rows))))),
      h('p', { class: 'soft note-s' }, `Najstarsze zdarzenie: ${exact(b.oldest) || 'brak'}. ${grow ? `Przy tym tempie i ${g.days} dniach historii baza urośnie do około ${size(grow)}. ` : ''}Plik: ${b.path}. Stan z ${exact(b.checked)}.`),
      h('div', { class: 'acts' }, btn('Przelicz teraz', guard(async () => { await api('system?fresh=1'); app.reload() })), b.free > 1e6 ? vac : null, b.free > 1e6 ? h('span', { class: 'soft' }, `Do odzyskania: ${size(b.free)}`) : null)),
    card('Historia', 'Starsze zdarzenia, alarmy i ruch usuwają się same. Zapytania DNS znikają po 7 dniach.', f),
    card('Kopie zapasowe', 'Ustawienia to konta, tokeny, urządzenia i oceny adresów. Trzymaj pliki w bezpiecznym miejscu, bo zawierają dane do logowania.', h('div', { class: 'acts' }, h('a', { class: 'btn main', href: 'api/backup' }, 'Pobierz ustawienia'), h('a', { class: 'btn', href: 'api/backup?full=1' }, 'Pobierz wszystko z historią')),
      d.backup_keep ? h('p', { class: 'soft note-s' }, `Codzienna kopia ustawień trafia do ${d.backup_dir}, zostaje ${d.backup_keep} ostatnich.`) : h('p', { class: 'soft note-s' }, 'Codzienna kopia jest wyłączona (PORTIER_BACKUP).'), d.backups.length ? table('bak', [{ t: 'Plik', s: x => x.name, f: x => x.name }, { t: 'Rozmiar', r: 1, s: x => x.bytes, f: x => size(x.bytes) }, { t: 'Utworzona', s: x => x.ts, f: x => exact(x.ts) }], d.backups, null, 5) : null)]
  }],
  raporty: ['Raporty', false, () => reports(card)],
  kafelek: ['Strona domowa', true, async () => [card('Kafelek dla Homepage', 'Homepage to strona startowa ze skrótami do usług. Kafelek pokaże na niej stan Portiera bez logowania.', tilePanel())]],
  aktualizacje: ['Aktualizacje', true, async () => {
    const [u, g] = await Promise.all([api('update'), api('general')]), run = u.state === 'trwa', own = u.version.length !== 40, cmd = 'git pull && docker compose pull && docker compose up -d'
    if (run) follow(u.version)
    const auto = h('input', { type: 'checkbox', checked: g.updates, onchange: guard(async e => { await post('general', { ...await api('general'), updates: e.target.checked }); toast('Zapisano') }) })
    const R = u.roll, setAg = h('input', { type: 'checkbox', checked: g.agent_updates, onchange: guard(async e => { await post('general', { ...await api('general'), agent_updates: e.target.checked }); toast('Zapisano'); app.reload() }) }), LED = { ok: 'ok', bad: 'bad', now: 'ok' }
    return [card(run ? 'Aktualizacja trwa' : u.newer ? 'Jest nowa wersja' : own ? 'Wersja zbudowana samodzielnie' : u.latest ? 'Masz najnowszą wersję' : 'Wersja', run ? 'Panel może na chwilę zniknąć. Wróci sam.' : u.newer ? 'Dane i ustawienia zostaną. Agenci na maszynach zaktualizują się później sami.' : 'To wersja samego serwera. Agentów znajdziesz niżej.',
      h('dl', { class: 'facts' }, [['Działa teraz', short(u.version)], u.latest && ['Najnowsza na GitHubie', `${short(u.latest.version)}, ${exact(u.latest.date)}`], ['Sprawdzono', u.checked ? when(u.checked) : 'Jeszcze nie'], u.state && ['Ostatnia aktualizacja', `${u.text} (${when(u.at)})`]].filter(Boolean).map(([k, v]) => h('div', { class: 'fact' }, h('dt', {}, k), h('dd', { class: 'num' }, v)))),
      u.error ? h('p', { class: 'err' }, cap(u.error) + '.') : null,
      u.newer && u.latest.notes.length ? h('div', { class: 'd-part' }, h('h3', {}, 'Co nowego'), chain(u.latest.notes.map(n => ({ d: raw(n) })))) : null,
      h('div', { class: 'acts' }, u.newer && u.ready && !run ? btn('Aktualizuj teraz', guard(async () => { if (!confirm('Panel zniknie na chwilę i wróci w nowej wersji. Dane i ustawienia zostają. Zaktualizować?')) return; await post('update/start'); follow(u.version); toast('Zaczynam aktualizację') }), 'main') : null, btn('Sprawdź teraz', guard(async () => { await post('update/check'); app.version(); app.reload() }))),
      h('label', { class: 'check' }, auto, 'Sprawdzaj nowe wersje dwa razy na dobę')),
    u.ready ? null : card('Aktualizacja z panelu', 'Przycisk jest wyłączony, bo wymaga dostępu do Dockera, a to pełna władza nad serwerem. Panel nie dostaje go nigdy: ma go osobny kontener bez sieci, który umie tylko pobrać oficjalną wersję i wrócić do poprzedniej, gdy nowa nie wstanie.', chain([{ d: 'W pliku .env na serwerze ustaw COMPOSE_PROFILES=aktualizacja' }, { d: 'W katalogu Portiera uruchom: docker compose up -d' }]), h('p', { class: 'soft lead' }, 'Albo aktualizuj ręcznie, w katalogu Portiera:'), h('pre', {}, cmd)),
    card('Agenci na maszynach', 'Agent pobiera nową wersję z Portiera, ale uruchamia ją tylko wtedy, gdy zgadza się z oryginałem na GitHubie. Maszyny aktualizują się po jednej, a gdy nowa wersja nie zadziała, wraca poprzednia.',
      R.stop ? h('div', { class: 'err' }, h('p', {}, 'Wstrzymano po problemie na maszynie ', h('b', {}, raw(R.stop.agent)), '. ', cap(R.stop.why) + '.'), h('div', { class: 'acts', style: 'margin-top:8px' }, btn('Wznów aktualizację', guard(async () => { if (!confirm('Pozostałe maszyny zaczną się aktualizować. Kontynuować?')) return; await post('update/agents'); toast('Wznowiono'); app.reload() })))) : null,
      R.agents.length ? table('agup', [{ t: 'Maszyna', s: a => a.name, f: a => h('b', {}, raw(a.name)) }, { t: 'Wersja agenta', f: a => a.version ? short(a.version) : 'Starsza' }, { t: 'Aktualizacja', s: a => a.state, f: a => h('span', { class: 'v' }, h('i', { class: 'led ' + (LED[a.state] || ''), 'aria-hidden': 'true' }), a.text), c: 'grow' }, { t: 'Ostatnio', s: a => a.last, f: a => when(a.last) }], R.agents) : empty('Żadna maszyna jeszcze się nie zgłosiła.'),
      h('label', { class: 'check' }, setAg, 'Aktualizuj agentów automatycznie'),
      R.agents.some(a => a.state === 'manual' && !a.update) ? h('div', { class: 'acts' }, h('a', { class: 'btn', href: '#ustawienia/maszyny' }, 'Utwórz polecenie dla maszyny')) : null)]
  }],
  system: ['O systemie', false, async () => {
    const [a, d, L] = await Promise.all([api('about'), admin() ? api('system') : null, api('libs')])
    return [card('Portier', 'Te informacje przydają się przy zgłaszaniu problemu.', h('dl', { class: 'facts' }, [['Wersja', short(a.version)], ['Działa od', exact(a.started)], d && ['Baza geolokalizacji', d.geo ? new Date(d.geo).toLocaleDateString(LOC, { month: 'long', year: 'numeric' }) : 'Brak'], d && ['Środowisko', d.go]].filter(Boolean).map(([k, v]) => h('div', { class: 'fact' }, h('dt', {}, k), h('dd', { class: 'num' }, v)))), admin() ? startAgain() : null),
      card('Prawa autorskie', '', h('p', {}, '© 2026 borubarczyk. Wszelkie prawa zastrzeżone. Z programu można korzystać tylko za wyraźną zgodą autora.'), h('p', {}, h('a', { href: 'https://github.com/borubarczyk/Portier', target: '_blank', rel: 'noopener noreferrer' }, 'github.com/borubarczyk/Portier'))),
      card('Cudze dane i krój pisma', 'Portier korzysta z nich za darmo na warunkach ich autorów. Nazwa prowadzi do strony źródła.', libs(L.data)),
      card('Cudze biblioteki', 'Gotowe części programu napisane przez innych, z wersją i licencją.', libs(L.code), h('div', { class: 'acts', style: 'margin-top:12px' }, h('a', { class: 'btn', href: 'licencje.txt', target: '_blank' }, 'Pełne treści licencji')))]
  }]
}
export async function settings(ok, sub) {
  const list = Object.entries(SECTIONS).filter(([, x]) => !x[1] || admin()), id = list.some(([k]) => k === sub) ? sub : admin() ? 'integracje' : 'konto'
  const [steps, made] = await Promise.all([startPanel(!sub), SECTIONS[id][2]()]), body = kids(made)
  if (!ok()) return
  main.replaceChildren(head('Ustawienia'), h('div', { class: 'set' }, h('nav', { class: 'subnav', 'aria-label': 'Sekcje ustawień' }, list.map(([k, [n]]) => h('a', { href: '#ustawienia/' + k, 'aria-current': k === id ? 'page' : null }, n))), h('div', { class: 'stack' }, steps, body)))
  main.querySelector('.subnav [aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'center' })
  return null
}
