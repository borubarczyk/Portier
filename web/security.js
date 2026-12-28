// Ustawienia, sekcja Bezpieczeństwo: ochrona samego panelu.
import { h, hoist, app, api, post, guard, toast, btn, sec, table, two, when, exact, cap, raw, named, T } from './ui.js'
import { chain, openFacts, openIP } from './details.js'
import { hinted } from './hint.js'

const card = (t, desc, ...k) => hoist(h('section', { class: 'panel pad' }, sec(t), desc ? h('p', { class: 'soft lead' }, desc) : null, k))
const fact = (k, v) => v ? h('div', { class: 'fact' }, h('dt', {}, k), h('dd', {}, h('span', {}, v))) : null
const IDLE = { 15: '15 minut', 60: '1 godzina', 240: '4 godziny', 720: '12 godzin', 1440: 'Doba', 0: 'Wyłączone (najwyżej 7 dni od zalogowania)' }
const KIND = { wejscie: 'Wejście', odmowa: 'Odmowa', zmiana: 'Zmiana' }
const ROLE = { admin: 'Admin', podglad: 'Podgląd' }

export async function security() {
  const [d, sessions, log] = await Promise.all([api('security'), api('sessions'), api('audit')])
  const { cfg, you } = d, host = location.hostname, port = location.port || '8099'
  const save = (change, done) => guard(async () => { await post('security', { ...cfg, ...change }); toast(done); app.reload() })()
  const trusting = you.trusted || !you.fwd ? cfg.proxies : [...cfg.proxies, you.trust]
  const range = you.trust === you.peer ? you.peer : `${you.trust} (sieć Dockera, w której jest ${you.peer})`

  const risky = you.gateway && you.fwd && !you.trusted ? 'Uwaga: to bramka Dockera, przez którą mogą wchodzić też inni i podać fałszywy adres. Bezpieczniej dodać Portiera i proxy do wspólnej sieci Dockera. ' : ''

  const conn = card('Twoje połączenie', 'Tak widzi Cię teraz Portier.', h('dl', { class: 'facts' },
    fact('Twój adres', you.ip), fact('Szyfrowanie', you.https ? 'HTTPS' : you.claimed ? 'HTTPS według proxy, któremu Portier jeszcze nie ufa' : 'Brak, zwykłe HTTP'),
    fact('Proxy', you.fwd ? `${you.peer}, ${you.trusted ? 'zaufane' : 'niezaufane'}` : 'Brak, łączysz się wprost')),
  you.fwd && !you.trusted ? [h('p', { class: 'note' }, 'Portier widzi adres proxy zamiast adresów gości, więc zgadujący hasło mógłby zablokować logowanie wszystkim. Jeśli to Twój Nginx Proxy Manager, zaufaj mu.'),
    h('div', { class: 'acts' }, btn('Zaufaj temu proxy', () => confirm(risky + `Portier uwierzy w adresy gości podawane przez ${range}. Zaufać?`) && save({ proxies: trusting }, 'Proxy jest zaufane'), 'main'))] : null,
  you.gateway ? h('p', { class: 'note' }, 'To adres bramki, a nie Twój. Docker ukrywa prawdziwy adres, gdy wchodzisz z tego samego serwera albo przez IPv6.') : null,
  null)

  const box = h('div', {}), idleBox = () => box.replaceChildren(cfg.proxies.length ? h('ul', { class: 'kv' }, cfg.proxies.map(p => h('li', {}, h('span', {}, raw(p), you.trusted && p === you.peer ? h('small', { class: 'soft', style: 'display:block;font-weight:400' }, 'Przez nie teraz wchodzisz') : null), btn('Usuń', () => confirm(`Przestać ufać ${p}?`) && save({ proxies: cfg.proxies.filter(x => x !== p) }, 'Usunięto'), 'plain')))) : h('p', { class: 'soft', style: 'margin-bottom:12px' }, 'Brak. Portier nie wierzy żadnym nagłówkom z adresem gościa.'),
    h('div', { class: 'acts', style: 'margin-top:12px' }, btn(cfg.proxies.length ? 'Zmień lub dodaj' : 'Dodaj adres', edit)))
  const edit = () => {
    const inp = h('input', { type: 'text', name: 'proxies', value: cfg.proxies.join(', '), placeholder: 'np. 172.19.0.5, 192.168.1.10', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' }), bad = h('p', { class: 'err', role: 'alert', hidden: true, style: 'grid-column:1/-1' })
    const f = h('form', { class: 'form' }, h('label', { class: 'wide' }, 'Adresy IP zaufanych proxy', inp, h('small', { class: 'soft' }, 'Kilka adresów oddziel przecinkami. Może to być też mała sieć, np. 172.19.0.0/16.')), bad,
      h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zapisz'), you.fwd && !cfg.proxies.includes(you.peer) ? btn([T('Wstaw obecne: '), raw(you.peer)], () => { inp.value = [inp.value.trim(), you.peer].filter(Boolean).join(', ') }) : null, btn('Anuluj', idleBox, 'plain')))
    f.onsubmit = guard(async e => {
      e.preventDefault(); bad.hidden = true
      const proxies = inp.value.split(/[\s,;]+/).filter(Boolean)
      if (!confirm(proxies.length ? `Portier uwierzy w adresy gości podawane przez: ${proxies.join(', ')}. Zapisać?` : 'Portier przestanie ufać wszystkim proxy. Zapisać?')) return
      try { await post('security', { ...cfg, proxies }); toast('Zapisano'); app.reload() } catch (x) { if (x.message === 'auth') throw x; bad.textContent = T(cap(x.message) + '.'); bad.hidden = false }
    })
    box.replaceChildren(f); inp.focus({ preventScroll: true })
  }
  idleBox()
  const prox = card('Zaufane proxy', 'Gdy przed Portierem stoi proxy, np. Nginx Proxy Manager, to ono mówi, kto naprawdę wchodzi. Portier wierzy tylko adresom z tej listy, bo każdy inny mógłby podać fałszywe dane. Zmień adres, gdy przeniesiesz proxy albo Docker nada mu nowy.', box,
    you.trusted && you.via_gateway ? h('details', { class: 'help', style: 'margin-top:14px' }, h('summary', {}, 'Wchodzisz przez bramkę Dockera. Jak zrobić to bezpieczniej?'), h('p', { class: 'soft', style: 'margin-top:8px' }, 'Adres ', raw(you.peer), ' to bramka Dockera, przez którą mogą wejść też inne programy z tego serwera i podać fałszywy adres gościa. Działa to poprawnie, ale pewniej jest połączyć oba kontenery wspólną siecią:'), h('ol', { class: 'steps' }, ['Na serwerze dodaj Portiera do sieci proxy: docker network connect NAZWA_SIECI_PROXY portier', 'W Nginx Proxy Manager zmień Forward Hostname na portier, a port zostaw 8099.', 'Wróć tutaj. Portier pokaże nowy adres proxy: dopisz go, sprawdź, że panel działa, i dopiero wtedy usuń stary.', 'Żeby połączenie przetrwało aktualizacje, dopisz tę sieć także w docker-compose.yml.'].map(t => h('li', {}, t)))) : null)

  const agents = h('p', { class: 'soft note-s' }, d.plain.length ? `Bez szyfrowania wysyłają teraz dane: ${d.plain.join(', ')}. W zaufanej sieci lokalnej to zwykle wystarcza. ` : 'Agenci mogą dalej łączyć się po HTTP, ale wtedy ich dane i token idą przez sieć otwartym tekstem. ',
    'Żeby je zaszyfrować, wpisz w pliku agenta (Linux: /etc/portier-agent.env, Docker: .env) PORTIER_URL=', cfg.url || (you.claimed ? location.origin : 'https://adres-panelu'), ' i uruchom go ponownie. Certyfikat musi być prawdziwy, np. z Let’s Encrypt. Syslog i NetFlow nie mają szyfrowania.')
  const https = card(cfg.https ? 'HTTPS jest wymagane' : 'Wymagaj HTTPS', cfg.https ? `Panel działa tylko pod ${cfg.url}. Wejścia po HTTP są tam przekierowywane.` : 'Hasło i sesja przestaną chodzić po sieci otwartym tekstem.',
    cfg.https ? h('div', { class: 'acts' }, btn('Wyłącz', () => confirm('Panel znów będzie działał po zwykłym HTTP. Wyłączyć?') && save({ https: false }, 'Wyłączono')))
      : you.claimed ? h('div', { class: 'acts' }, btn('Wymagaj HTTPS', () => confirm(risky + `${you.trusted ? '' : `Portier zaufa proxy ${range}. `}Panel będzie działał tylko pod ${location.origin}, a sesje zaczęte po HTTP zostaną wylogowane. Przeglądarka zapamięta HTTPS dla nazwy ${host} na 30 dni, także dla innych usług pod tą nazwą. Włączyć?`) && save({ https: true, proxies: trusting }, 'HTTPS jest wymagane'), 'main'))
        : [h('p', { class: 'lead' }, 'Teraz jesteś tu przez HTTP. Najpierw ustaw HTTPS w Nginx Proxy Manager:'), chain([
          { t: 'Dodaj Proxy Host', d: `Hosts, Proxy Hosts, Add Proxy Host. Domena, np. portier.example.com, Scheme: http, Forward Hostname: ${host}, Forward Port: ${port}.` },
          { t: 'Włącz certyfikat', d: 'Zakładka SSL: wybierz certyfikat albo „Request a new SSL Certificate” i zaznacz Force SSL.' },
          { t: 'Skieruj domenę na proxy', d: 'W domowym DNS, np. w AdGuardzie w „Przepisywaniu DNS”, ustaw adres serwera z Nginx Proxy Manager. Nie musisz wystawiać panelu do internetu.' },
          { t: 'Wróć tu przez https://', d: 'Zaloguj się pod nowym adresem i otwórz tę sekcję. Zamiast tej instrukcji będzie przycisk.' }])], agents)

  const idle = card('Wylogowanie po bezczynności', 'Liczy się kliknięcie, przewijanie i pisanie. Otwarta karta, która tylko się odświeża, nie przedłuża sesji.',
    h('form', { class: 'form' }, h('label', { class: 'wide' }, 'Wyloguj po', h('select', { onchange: e => save({ idle: +e.target.value }, 'Zapisano') }, d.idles.map(m => h('option', { value: m, selected: m === cfg.idle }, IDLE[m]))))))

  const inp = h('input', { type: 'text', name: 'nets', required: true, value: cfg.nets.join(', '), placeholder: 'np. 192.168.1.0/24', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' })
  const nets = h('form', { class: 'form', onsubmit: e => { e.preventDefault(); save({ nets: inp.value.split(/[\s,;]+/).filter(Boolean) }, 'Panel działa tylko z tych sieci') } },
    h('label', { class: 'wide' }, 'Dozwolone sieci i adresy, po przecinku', hinted(inp, d.suggest.join(', '))),
    h('div', { class: 'acts' }, h('button', { class: 'btn' + (cfg.nets.length ? '' : ' main') }, cfg.nets.length ? 'Zapisz' : 'Włącz'), cfg.nets.length ? btn('Wyłącz ograniczenie', () => save({ nets: [] }, 'Panel dostępny zewsząd'), 'plain') : null))
  const only = card('Panel tylko z tych sieci', cfg.nets.length ? 'Włączone. Z innych adresów nie widać nawet strony logowania.' : 'Wyłączone: stronę logowania widzi każdy, kto dotrze do serwera.', nets,
    h('p', { class: 'soft note-s' }, 'Dopisz też sieć VPN, jeśli przez nią wchodzisz. Nie da się zapisać listy bez adresu, z którego teraz korzystasz. Agentów, instalatora i kafelka to nie dotyczy.'))

  const kick = (id, ask) => guard(async () => { if (!confirm(ask)) return; await api('sessions?id=' + id, { method: 'DELETE' }); toast('Wylogowano'); app.reload() })()
  const kickOne = x => kick(x.id, `Wylogować konto ${x.name} (${x.device})?`)
  const openSession = x => openFacts('Sesja', 'se' + x.id, raw(x.name), x.current ? 'To Twoja bieżąca sesja' : x.device, [['Rola', ROLE[x.role]], ['Logowanie', x.sso ? 'Przez Keycloak' : 'Konto lokalne'], ['Przeglądarka', x.device], ['Adres', x.ip, x.ip && (() => openIP(x.ip))], ['Skąd', x.where], ['Zaczęta', exact(x.created) || 'Przed aktualizacją Portiera'], ['Ostatnio używana', exact(x.seen)], ['Najpóźniej skończy się', exact(x.exp)], ['Szyfrowanie', x.tls ? 'HTTPS' : 'HTTP lub nieznane'], ['MFA', x.setup ? 'W trakcie ustawiania' : null]],
    ['Adres i przeglądarkę podaje samo połączenie, a za zaufanym proxy adres podaje proxy. Opis przeglądarki można podrobić.', 'Czas użycia to ostatnie działanie człowieka, z dokładnością do minuty.'], x.current ? null : btn('Wyloguj', () => kickOne(x)))
  const ses = card('Aktywne sesje', 'Kto jest teraz zalogowany do panelu i na jakim urządzeniu. Nie znasz którejś pozycji? Wyloguj ją i zmień hasło tego konta.', table('sesje', [{ t: 'Konto', s: x => x.name, f: x => two([raw(x.name), x.current ? ' (Ty)' : ''], x.device) }, { t: 'Skąd', s: x => x.ip, f: x => two(x.where || x.ip || 'Nieznane', x.where ? x.ip : '') }, { t: 'Ostatnio', s: x => x.seen, f: x => when(x.seen) },
    { t: '', f: x => x.current ? null : btn('Wyloguj', () => kickOne(x), 'plain') }], sessions, openSession, 20),
  sessions.length > 1 ? h('div', { class: 'acts' }, btn('Wyloguj wszystkie inne', () => kick('inne', 'Wylogować wszystkich poza Tobą, także inne Twoje urządzenia?'))) : null)

  const openLog = x => openFacts('Wpis w dzienniku', 'au' + x.id, x.text, exact(x.ts), [['Rodzaj', KIND[x.kind]], ['Konto', raw(x.who) || 'Nieznane'], ['Adres', x.ip && (x.name ? [named(x.name), ` (${x.ip})`] : x.ip), x.ip && (() => openIP(x.ip))]],
    [x.kind === 'odmowa' ? 'Portier odrzucił próbę wejścia. Nazwę konta wpisał gość, więc takie konto może nie istnieć.' : 'Portier zapisał to w chwili wykonania, razem z kontem, na którym trwała sesja.', 'Dziennik trzyma 3000 ostatnich wejść i zmian oraz 500 odmów.'])
  const audit = card('Dziennik działań', 'Kto wchodził do panelu i co w nim zmieniał.', table('dziennik', [{ t: 'Kiedy', s: x => x.ts, f: x => when(x.ts) }, { t: 'Co', s: x => x.text, f: x => x.text, c: 'grow' }, { t: 'Rodzaj', s: x => x.kind, f: x => KIND[x.kind] || x.kind }, { t: 'Konto', s: x => x.who, f: x => raw(x.who) }, { t: 'Adres', s: x => x.ip, f: x => named(x.name || x.ip) }], log, openLog, 15))

  return [conn, prox, https, idle, only, ses, audit, card('Gdy stracisz dostęp', 'To polecenie na serwerze wyłącza wymaganie HTTPS i ograniczenie sieci. Konta, hasła i MFA zostają. Działa od razu.', h('pre', {}, d.reset))]
}
