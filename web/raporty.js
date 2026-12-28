// Ustawienia → Raporty: tygodniowy raport PDF do pobrania.
import { h, app, api, post, admin, guard, toast, btn, empty, table, when, exact, size, two, T, raw } from './ui.js'

const DAYS = [[1, 'Poniedziałek'], [2, 'Wtorek'], [3, 'Środa'], [4, 'Czwartek'], [5, 'Piątek'], [6, 'Sobota'], [0, 'Niedziela']]
const pick = (label, name, cur, opts) => h('label', {}, label, h('select', { name }, opts.map(([v, t]) => h('option', { value: v, selected: v === cur }, t))))
const link = (f, cls) => h('a', { class: cls, href: 'api/reports/' + f.name, download: f.name, 'aria-label': 'Pobierz raport ' + f.period }, 'Pobierz')

function schedule(d) {
  const c = d.cfg
  const f = h('form', { class: 'form' }, h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'on', checked: c.on }), 'Twórz raport co tydzień'),
    pick('Dzień', 'day', c.day, DAYS), pick('Godzina', 'hour', c.hour, Array.from({ length: 24 }, (_, i) => [i, `${i}:00`])),
    d.ntfy ? h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'attach', checked: c.attach }), 'Wysyłaj PDF na telefon przez ntfy') : null,
    h('p', { class: 'soft wide', style: 'grid-column:1/-1' }, d.ntfy ? 'O gotowym raporcie i tak przyjdzie krótkie powiadomienie. Plik zawiera adresy i nazwy kont, więc wysyłaj go tylko przez własny serwer ntfy.' : 'Po podłączeniu ntfy w Integracjach dostaniesz powiadomienie, gdy raport będzie gotowy.'),
    h('div', { class: 'acts' }, h('button', { class: 'btn main' }, 'Zapisz')))
  f.onsubmit = guard(async e => {
    e.preventDefault()
    const v = new FormData(f)
    await post('config/reports', { on: v.has('on'), day: +v.get('day'), hour: +v.get('hour'), attach: d.ntfy ? v.has('attach') : c.attach })
    toast('Zapisano'); app.reload()
  })
  return f
}

export async function reports(card) {
  const d = await api('reports'), last = d.files[0], g = admin() ? await api('general') : null
  const make = btn('Utwórz teraz', guard(async () => {
    make.disabled = true; make.textContent = T('Tworzę')
    try { await post('reports'); toast('Raport jest gotowy') } finally { app.reload() }
  }))
  return [card('Raport tygodniowy', `PDF dla kogoś, kto nie zagląda do panelu: co się działo, co jest niesprawdzone i co warto zrobić. Obejmuje siedem pełnych dni. ${d.next ? `Następny powstanie ${exact(d.next).replace(/:\d\d$/, '')}.` : 'Tworzenie co tydzień jest wyłączone.'}`,
    h('div', { class: 'acts' }, last ? h('a', { class: 'btn main', href: 'api/reports/' + last.name, download: last.name }, 'Pobierz najnowszy') : null, admin() ? make : null),
    admin() ? h('p', { class: 'soft note-s' }, '„Utwórz teraz” obejmuje ostatnie 7 dni do tej chwili.') : null),
  card('Ostatnie raporty', `Zostaje ${d.keep} ostatnich raportów tygodniowych i ${d.keep} utworzonych na życzenie. Starsze usuwają się same.`, d.files.length ? table('reports', [{ t: 'Okres', s: f => f.ts, f: f => two(f.period, f.auto ? 'co tydzień' : 'na życzenie') }, { t: 'Utworzony', s: f => f.ts, f: f => when(f.ts) }, { t: 'Rozmiar', r: 1, s: f => f.bytes, f: f => size(f.bytes) }, { t: '', f: f => link(f, 'btn plain') }], d.files, null, 12) : empty(admin() ? 'Nie ma jeszcze raportów. Pierwszy powstanie sam albo utwórz go teraz.' : 'Nie ma jeszcze raportów.')),
  admin() ? card('Kiedy tworzyć', 'Raport powstanie sam o wybranej porze. Gdy serwer jest wtedy wyłączony, zrobi go po uruchomieniu.', schedule(d)) : null,
  g ? card('Język powiadomień i raportów', 'Dotyczy ntfy, raportu dziennego, raportu PDF i kafelka. Język panelu każdy wybiera sam w sekcji Moje konto.', h('select', { 'aria-label': 'Język powiadomień i raportów', onchange: guard(async e => { await post('general', { ...await api('general'), lang: e.target.value }); toast('Zapisano') }) }, h('option', { value: 'pl', selected: g.lang !== 'en' }, raw('Polski')), h('option', { value: 'en', selected: g.lang === 'en' }, raw('English')))) : null]
}
