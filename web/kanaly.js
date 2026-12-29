// Ustawienia → Integracje: powiadomienia inne niż ntfy.
import { h, app, api, post, guard, toast, btn, table, two, when, raw, NOFILL, T, kids } from './ui.js'
import { connectForm } from './forms.js'

const wide = { style: 'grid-column:1/-1' }
const text = (label, name, value, o = {}) => h('label', o.wide ? wide : {}, label, h('input', { type: 'text', name, value: value || '', autocapitalize: 'off', autocomplete: 'off', spellcheck: 'false', ...o, wide: null }))
const secret = (label, c, o = {}) => h('label', o.wide ? wide : {}, label, h('input', { type: 'password', name: 'secret', ...NOFILL, autocomplete: 'new-password', placeholder: c ? 'Bez zmian' : '' }))
const hook = c => text('Adres webhooka', 'url', '', { wide: 1, inputmode: 'url', required: !c, placeholder: c ? 'Bez zmian' : 'https://' })
// rodzaj: nazwa, skąd wziąć dane, pola
const KINDS = {
  email: ['E-mail (SMTP)', ['W ustawieniach swojej poczty znajdź serwer wychodzący (SMTP), np. smtp.example.com.', 'Port 465 to zwykle TLS, a 587 STARTTLS.', 'Gmail i wiele innych poczt wymaga osobnego „hasła do aplikacji”, a nie zwykłego hasła.'], c => [
    text('Serwer SMTP', 'host', c?.host, { required: true, placeholder: 'smtp.example.com' }), h('label', {}, 'Port', h('input', { type: 'number', name: 'port', value: c?.port || 465, min: 1, max: 65535, required: true })),
    h('label', {}, 'Szyfrowanie', h('select', { name: 'mode' }, [['tls', 'TLS (zwykle port 465)'], ['starttls', 'STARTTLS (zwykle port 587)'], ['none', 'Brak (tylko w sieci lokalnej, bez hasła)']].map(([v, n]) => h('option', { value: v, selected: v === (c?.mode || 'tls') }, n)))),
    text('Login', 'user', c?.user, { ...NOFILL }), secret('Hasło', c), text('Nadawca', 'from', c?.from, { required: true, placeholder: 'portier@example.com' }), text('Odbiorcy, po przecinku', 'to', c?.to, { wide: 1, required: true, placeholder: 'admin@example.com' }),
    h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'attach', checked: !!c?.attach }), 'Dołączaj tygodniowy raport PDF')]],
  gotify: ['Gotify', ['W Gotify otwórz Apps i utwórz aplikację, np. Portier.', 'Skopiuj jej token. To token aplikacji, a nie klienta.'], c => [text('Adres Gotify', 'url', c?.url, { wide: 1, required: true, inputmode: 'url', placeholder: 'https://gotify.example.com' }), secret('Token aplikacji', c, { wide: 1 })]],
  teams: ['Microsoft Teams', ['W Teams kliknij trzy kropki przy kanale i wybierz Workflows (Przepływy pracy).', 'Wybierz szablon, który wysyła wiadomość na kanał po otrzymaniu żądania webhooka.', 'Skopiuj adres, który pokaże się na końcu. Stary „Incoming Webhook” Microsoft wycofał.'], c => [hook(c)]],
  slack: ['Slack', ['Na api.slack.com/apps utwórz aplikację i włącz Incoming Webhooks.', 'Dodaj webhook do kanału i skopiuj jego adres.'], c => [hook(c)]],
  discord: ['Discord', ['W ustawieniach kanału otwórz Integracje, Webhooki i utwórz nowy.', 'Skopiuj adres webhooka.'], c => [hook(c)]],
  telegram: ['Telegram', ['Napisz do @BotFather, wyślij /newbot i skopiuj token.', 'Napisz cokolwiek do swojego bota, inaczej nie będzie mógł do Ciebie pisać.', 'Numer rozmowy poda Ci np. bot @userinfobot.'], c => [secret('Token bota', c, { wide: 1 }), text('Numer rozmowy', 'chat', c?.chat, { wide: 1, required: true, placeholder: '123456789' })]],
  webhook: ['Własny webhook (JSON)', ['Portier wyśle POST z polami title, text, todo, urgency, link i time.', 'Pasuje np. do Home Assistant, n8n albo własnego skryptu.'], c => [hook(c), secret('Token (nieobowiązkowy, pójdzie jako Bearer)', c, { wide: 1 })]]
}

function form(kind, c, cancel) {
  const [, how, fields] = KINDS[kind], daily = c?.report && c.report !== 'off'
  return [h('ol', { class: 'steps' }, how.map(t => h('li', {}, t))), connectForm(kids([
    text('Nazwa (nieobowiązkowa)', 'name', c?.name, { wide: 1, maxlength: 60 }), fields(c),
    h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'urgent', checked: !!c?.urgent }), 'Tylko pilne alarmy'),
    h('label', { class: 'chk' }, h('input', { type: 'checkbox', name: 'daily', checked: !!daily }), 'Wysyłaj raport dzienny'),
    h('label', {}, 'Godzina raportu', h('input', { type: 'time', name: 'report', value: daily ? c.report : '08:00' }))]),
  'Wyślij próbne i zapisz', async v => {
    const o = { id: c?.id || '', kind }
    for (const k of ['name', 'url', 'secret', 'chat', 'host', 'mode', 'user', 'from', 'to']) if (v.has(k)) o[k] = v.get(k)
    if (v.has('port')) o.port = +v.get('port')
    await api('channels', { method: 'PUT', body: JSON.stringify({ ...o, urgent: v.has('urgent'), attach: v.has('attach'), report: v.has('daily') ? v.get('report') : 'off' }) }); toast('Zapisano. Sprawdź, czy próbna wiadomość przyszła')
  }, cancel)]
}

export function channelPanel(list) {
  const box = h('div', { style: 'margin-top:12px' })
  const idle = () => {
    const pick = h('select', { 'aria-label': T('Rodzaj powiadomień') }, Object.entries(KINDS).map(([k, [n]]) => h('option', { value: k }, n)))
    box.replaceChildren(h('div', { class: 'acts' }, pick, btn('Dodaj', () => show(pick.value), list.length ? '' : 'main')))
  }
  const show = (kind, c) => { box.replaceChildren(h('h4', {}, KINDS[kind][0]), ...kids(form(kind, c, idle))); box.querySelector('input')?.scrollIntoView({ block: 'center' }) }
  idle()
  const state = c => c.state.err ? h('span', { class: 'v', title: T(c.state.err) }, h('i', { class: 'led bad' }), h('b', {}, 'Nie działa')) : h('span', { class: 'v' }, h('i', { class: 'led ' + (c.state.ok ? 'ok' : '') }), c.state.ok ? ['Wysłano ', when(c.state.ok)] : 'Gotowy')
  return [h('h3', {}, 'E-mail, Teams, Slack i inne'), h('p', { class: 'soft', style: 'margin:10px 0 12px' }, 'Możesz dodać kilka naraz, np. pilne alarmy na telefon, a wszystkie na e-mail. Hasła i adresy webhooków zostają na serwerze i panel ich nie pokazuje.'),
    list.length ? table('kanaly', [{ t: 'Dokąd', f: c => two(c.name ? raw(c.name) : c.kind_name, raw(c.target)) }, { t: 'Co wysyła', f: c => [c.urgent ? 'Pilne alarmy' : 'Wszystkie alarmy', c.report !== 'off' ? `, raport o ${c.report}` : ''] }, { t: 'Stan', f: state },
      { t: '', f: c => h('span', { class: 'rowacts' }, btn('Próba', guard(async () => { try { await post('channels?id=' + c.id); toast('Wysłano próbną wiadomość') } finally { app.reload() } }), 'plain'), btn('Zmień', () => show(c.kind, c), 'plain'), btn('Usuń', guard(async () => { if (!confirm(`Usunąć powiadomienia: ${c.name || c.kind_name}?`)) return; await api('channels?id=' + c.id, { method: 'DELETE' }); app.reload() }), 'plain')) }], list) : null, box]
}
