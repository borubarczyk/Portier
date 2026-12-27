// Blokady przez CrowdSec: część szczegółów adresu, lista i podłączenie.
import { h, app, api, post, main, guard, toast, btn, empty, sec, panel, head, two, table, nf, when, exact, cap, raw, T } from './ui.js'
import { openIP, redraw, goTo } from './details.js'
import { connectForm, settingBox, cmd } from './forms.js'

const REASON = 'Portier: blokada z panelu', CHECK = 'docker exec crowdsec cscli bouncers list'
// Kto podjął decyzję, zwykłymi słowami.
function origin(b) {
  if (b.why === REASON) return b.who ? `${b.who}, w panelu` : 'W panelu Portiera'
  return { crowdsec: 'CrowdSec sam', cscli: 'Ręcznie w CrowdSec', 'cscli-import': 'Zaimportowana lista', CAPI: 'Wspólna lista CrowdSec', lists: 'Lista z konsoli CrowdSec', console: 'Konsola CrowdSec' }[b.origin] || b.origin
}
const shared = b => b.origin === 'CAPI' || b.origin === 'lists'
const why = b => b.why === REASON ? '' : b.why
const until = b => `do ${exact(b.until)}`
const kind = b => b.type === 'ban' ? 'Zablokowany' : b.type === 'captcha' ? 'Musi rozwiązać zagadkę (captcha)' : `Ograniczony (${b.type})`
const LOG = { block: 'Zablokowano', unblock: 'Odblokowano' }

function bouncerNote(b) {
  if (b.last && Date.now() - b.last < 36e5) return h('p', { class: 'soft note-s' }, `Blokady odbiera ${b.name}, ostatnio ${when(b.last)}.`)
  return h('div', { class: 'note' }, h('p', {}, b.last ? `${b.name} ostatnio odebrał blokady ${when(b.last)}. ` : b.logs ? 'W logach CrowdSec nie widać żadnego bouncera. ' : 'Nie wiadomo, czy działa bouncer: CrowdSec tego nie podaje, a jego logów Portier nie dostaje. ', 'Bez bouncera (programu, który zatrzymuje ruch) blokada niczego nie zatrzyma. Listę bouncerów pokaże na serwerze:'), h('pre', { style: 'margin-top:8px' }, CHECK))
}

const unblock = (list, target, done) => guard(async () => {
  const nets = list.filter(b => b.range).map(b => b.target), pub = list.some(shared)
  if (!confirm([`Odblokować ${target}?`, nets.length ? `Blokada obejmuje całą sieć ${nets.join(', ')}, więc dostęp odzyskają wszystkie jej adresy.` : 'Ten adres odzyska dostęp do Twoich usług.', pub ? 'Adres jest na wspólnej liście, więc CrowdSec może go po kilku godzinach zablokować znowu. Na stałe pomoże lista wyjątków w CrowdSec (cscli allowlists).' : 'Jeśli znowu zaatakuje, CrowdSec może go zablokować ponownie.'].join('\n\n'))) return
  await post('block', { target, ids: list.flatMap(b => b.ids) }, 'DELETE')
  toast('Odblokowano'); done()
})

// Część szczegółów adresu. Wczytuje się osobno, żeby wolny CrowdSec nie wstrzymywał reszty.
export function blockPart(ip) {
  const box = h('section', { class: 'd-part' }, sec('Blokada'), h('p', { class: 'soft' }, 'Sprawdzam w CrowdSec'))
  const show = (...k) => box.replaceChildren(sec('Blokada'), ...k.flat(3).filter(Boolean))
  api('block?ip=' + encodeURIComponent(ip)).then(d => {
    const again = () => { redraw(); app.reload() }
    const hist = d.log.length ? h('ul', { class: 'kv', style: 'margin-top:12px' }, d.log.map(x => h('li', {}, h('span', {}, LOG[x.action], raw(`${x.target === ip ? '' : ' ' + x.target}, ${x.who}`), x.action === 'block' ? h('small', { class: 'soft', style: 'display:block' }, `do ${exact(x.until)}`) : '', x.note && x.note !== REASON ? h('small', { class: 'soft', style: 'display:block' }, raw(x.note)) : ''), h('span', { class: 'num' }, exact(x.ts))))) : null
    if (!d.on) return show(h('p', { class: 'soft' }, 'Podłącz CrowdSec, żeby blokować adresy z tego miejsca.'), h('div', { class: 'acts' }, btn('Otwórz Ustawienia', () => goTo('ustawienia/integracje'))), hist)
    const list = d.blocks || []
    const go = days => guard(async () => {
      const t = d.target, name = days === 1 ? '1 dzień' : `${days} dni`
      if (!confirm([`Zablokować ${t} na ${name}?`, t === ip ? 'Każdy, kto używa tego adresu, straci dostęp do wszystkich usług chronionych przez bouncer CrowdSec.' : `To cała sieć jednego abonenta IPv6. Wszystkie jej adresy stracą dostęp do usług chronionych przez bouncer CrowdSec.`, 'Blokada zniknie sama. Możesz ją też zdjąć w każdej chwili.', d.login ? `Uwaga: z tego adresu ktoś zalogował się na konto ${d.login}. Jeśli to ktoś znajomy, odetniesz go.` : '', `Portier widzi Ciebie pod adresem: ${d.me.join(', ')}. ${d.me.some(x => !/^(10|127|192\.168|172\.(1[6-9]|2\d|3[01]))\.|^::1$|^f[cde]/.test(x)) ? 'Jeśli mimo to blokowany adres jest Twój, przerwij.' : 'To adres lokalny, więc jeśli łączysz się spoza domu, upewnij się, że nie blokujesz siebie.'}`].filter(Boolean).join('\n\n'))) return
      await post('block', { ip, days }); toast(`Zablokowano na ${name}`); again()
    })
    show(d.error ? h('p', { class: 'err' }, d.error + '.') : null,
      list.map(b => h('div', { class: 'blocked' }, h('p', {}, h('b', {}, kind(b), ' ', until(b))), h('p', { class: 'soft' }, [origin(b), why(b), b.range ? `cała sieć ${b.target}` : ''].filter(Boolean).join(' · ')))),
      !list.length && !d.error ? h('p', {}, 'Nie jest zablokowany.') : null,
      d.deny ? h('p', { class: 'soft' }, d.deny + '.') : null,
      d.error ? null : h('div', { class: 'acts', style: 'margin-top:10px' }, list.length ? btn('Odblokuj', unblock(list, ip, again), 'main') : null, d.deny ? null : [h('span', { class: 'soft' }, list.length ? 'Zablokuj od teraz na' : 'Zablokuj na'), btn('1 dzień', go(1)), btn('7 dni', go(7)), btn('30 dni', go(30))]),
      bouncerNote(d.bouncer), hist)
  }).catch(e => { if (e.message !== 'auth') show(h('p', { class: 'err' }, cap(e.message) + '.')) })
  return box
}

// Znaczniki na liście adresów dochodzą po chwili, a lista na nie nie czeka.
let marks = {}
const paint = el => { const u = marks[el.dataset.block]; el.hidden = !u; el.textContent = u ? T('Zablokowany') : ''; el.title = u ? T('Do ' + exact(u)) : ''; return el }
export const blockMark = ip => paint(h('span', { class: 'blk', 'data-block': ip }))
export function loadMarks(link) {
  api('blocks').then(d => {
    marks = d.marks || {}
    for (const el of document.querySelectorAll('[data-block]')) paint(el)
    if (d.on) { link.hidden = false; link.textContent = T(d.error ? 'Blokady' : `Blokady: ${nf.format(d.blocks.length)}${d.more ? '+' : ''}`) }
  }).catch(() => {})
}
export const blocksLink = () => h('a', { class: 'tog', href: '#adresy/blokady', hidden: true, style: 'text-decoration:none' }, 'Blokady')

export async function blocksView(ok) {
  const d = await api('blocks')
  if (!ok()) return
  const back = h('a', { class: 'btn', href: '#adresy' }, 'Wszystkie adresy')
  const open = b => b.range ? null : openIP(b.target)
  main.replaceChildren(head('Blokady', 'Adresy zablokowane w CrowdSec, przez Ciebie i przez niego samego.', back),
    h('section', { class: 'panel' }, d.error ? h('p', { class: 'err', style: 'margin:14px' }, d.error + '.') : null,
      d.blocks.length ? table('blk', [
        { t: 'Adres', s: b => b.target, f: b => b.range ? two(b.target, 'cała sieć') : h('button', { type: 'button', class: 'linkish', onclick: () => open(b) }, b.target) }, { t: 'Do kiedy', s: b => b.until, l: 'do', f: b => h('span', { class: 'num' }, exact(b.until)) }, { t: 'Od kiedy', s: b => b.since, l: 'od', f: b => when(b.since) },
        { t: 'Kto', s: origin, f: origin }, { t: 'Dlaczego', s: why, f: b => [b.type === 'ban' ? '' : kind(b), why(b)].filter(Boolean).join(', ') || (b.why === REASON ? 'Decyzja z panelu' : 'Bez podanego powodu') }, { t: '', f: b => h('span', { class: 'rowacts' }, btn('Odblokuj', unblock([b], b.target, app.reload), 'plain')) }
      ], d.blocks) : d.error ? null : d.on ? empty('Nikt nie jest teraz zablokowany. Zablokujesz adres w jego szczegółach.') : empty('CrowdSec nie jest podłączony.', btn('Otwórz Ustawienia', () => goTo('ustawienia/integracje'))),
      d.on ? h('div', { class: 'pad' }, h('p', { class: 'soft note-s' }, `${d.more ? `Widać najwyżej ${nf.format(d.blocks.length)} najnowszych. ` : ''}Nie ma tu wspólnych list CrowdSec, bo mają dziesiątki tysięcy adresów. Czy adres na nich jest, zobaczysz w jego szczegółach.`), bouncerNote(d.bouncer)) : null),
    d.log.length ? panel('Ostatnie zmiany w Portierze', null, table('blklog', [{ t: 'Kiedy', s: x => x.ts, f: x => exact(x.ts) }, { t: 'Co', s: x => x.action, f: x => LOG[x.action] }, { t: 'Adres', s: x => x.target, f: x => x.target }, { t: 'Kto', s: x => x.who, f: x => raw(x.who) }, { t: 'Do kiedy', l: 'do', f: x => x.until ? exact(x.until) : '' }, { t: 'Uwagi', f: x => x.note === REASON ? '' : raw(x.note) }], d.log, null, 20)) : '')
  return null
}

/* podłączenie */
const FMT = '{{range $k, $v := .NetworkSettings.Networks}}{{println $k}}{{end}}'
const OTHER_NET = `SIEC=$(docker inspect -f '${FMT}' crowdsec | head -n 1)
cat > docker-compose.override.yml <<KONIEC
services:
  portier:
    networks: [default, crowdsec]
networks:
  crowdsec:
    external: true
    name: $SIEC
KONIEC
docker compose up -d`
export function crowdsecPanel(c) {
  const wide = { style: 'grid-column:1/-1' }
  const form = cancel => {
    // Hasło losuje przeglądarka i wpisuje je w oba miejsca, więc nie trzeba niczego przepisywać.
    const pass = [...crypto.getRandomValues(new Uint8Array(20))].map(x => x.toString(16).padStart(2, '0')).join('')
    const pw = h('input', { type: 'password', name: 'password', autocomplete: 'new-password', placeholder: c.from ? 'Bez zmian' : '', value: c.from ? null : pass })
    const make = () => cmd('1. Uruchom na serwerze z CrowdSec', `docker exec crowdsec cscli machines add portier -f - --password ${pass} --force`, 'Zakłada konto dla Portiera. Hasło jest losowe i już wpisane niżej. Jeśli kontener nazywa się inaczej niż crowdsec, zmień tę nazwę. Nie usuwaj z niego „-f -”: bez tego polecenie nadpisałoby hasło samego CrowdSec.')
    const again = h('details', { style: 'margin-bottom:14px' }, h('summary', { style: 'cursor:pointer;font-weight:600' }, 'Załóż konto od nowa'))
    again.ontoggle = () => { if (again.open && !again.querySelector('pre')) { again.append(make()); pw.value = pass } }
    return h('div', {}, c.from ? again : make(), c.from ? null : h('h3', { style: 'margin:16px 0 10px' }, '2. Sprawdź i zapisz'),
      connectForm([
        h('label', wide, 'Adres API CrowdSec', h('input', { type: 'text', name: 'url', value: c.url, placeholder: 'Puste: Portier poszuka sam', inputmode: 'url', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false' })),
        h('label', {}, 'Nazwa maszyny', h('input', { type: 'text', name: 'login', required: true, value: c.login || 'portier', autocapitalize: 'off', autocomplete: 'off' })), h('label', {}, 'Hasło', pw)
      ], 'Sprawdź i zapisz', async v => { await post('config/crowdsec', { url: v.get('url'), login: v.get('login'), password: v.get('password') }); toast('CrowdSec podłączony') }, cancel),
      h('details', { style: 'margin-top:14px' }, h('summary', { style: 'cursor:pointer;font-weight:600' }, 'Portier nie widzi CrowdSec'),
        h('p', { class: 'soft', style: 'margin:10px 0' }, h('b', {}, 'Ten sam serwer, inna sieć Dockera. '), 'Uruchom to w katalogu Portiera, potem wpisz adres http://crowdsec:8080. Jeśli masz już własny plik docker-compose.override.yml, dopisz te sieci do niego ręcznie.'), h('pre', {}, OTHER_NET),
        h('p', { class: 'soft', style: 'margin:14px 0 0' }, h('b', {}, 'Inny serwer. '), 'W docker-compose.yml CrowdSec dodaj w „ports” wpis "ADRES_SERWERA:8080:8080" z jego adresem w sieci lokalnej lub VPN, a tu wpisz http://ADRES_SERWERA:8080. Nie otwieraj tego portu na internet.')))
  }
  return [h('h3', {}, 'CrowdSec'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Blokowanie adresów jednym przyciskiem w ich szczegółach. Portier sam nikogo nie blokuje.'),
    settingBox(c, c.state, form, () => api('config/crowdsec', { method: 'DELETE' })), c.from ? h('div', { style: 'margin-top:12px' }, bouncerNote(c.bouncer)) : '']
}
