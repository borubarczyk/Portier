// Start panelu: logowanie, nawigacja i dane na żywo.
import { $, h, st, app, api, post, main, admin, guard, toast, kids, icon, tip, narrow, T, lang, langPick } from './ui.js'
import { F, HOURS, readHash, hash, commit, paintBar, closePop, active } from './filter.js'
import * as D from './details.js'
import * as V from './views.js'
import { ports, openPort } from './ports.js'
import { settings } from './settings.js'
import { mfaForm, field } from './forms.js'
import { backdrop } from './net.js'
import { popAlerts, popAttacks, clearPops } from './pop.js'
import { styleLists } from './lista.js'

const EV = ['kind', 'outcome', 'user', 'service', 'site', 'code', 'tag', 'source', 'method'], ALL = ['ip', 'verdict', 'country', 'org', 'scope', 'agent', ...EV]
// widok: nazwa, funkcja, grupa, filtry bez zastosowania
const VIEWS = {
  przeglad: ['Przegląd', V.overview, 'Co się dzieje', []], alarmy: ['Alarmy', V.alerts, 'Co się dzieje', ['agent', ...EV]], zdarzenia: ['Zdarzenia', V.events, 'Co się dzieje', []], os: ['Oś czasu', V.timeline, '', []],
  adresy: ['Adresy', V.addresses, 'Kto wchodzi', []], logowania: ['Logowania', V.logins, 'Kto wchodzi', []], polaczenia: ['Połączenia', V.connections, 'Kto wchodzi', EV.filter(x => x !== 'service')],
  strony: ['Strony', V.web, 'Co jest otwarte', []], porty: ['Otwarte porty', ports, 'Co jest otwarte', ALL.filter(x => x !== 'agent' && x !== 'service')], 
  ruch: ['Ruch sieciowy', V.traffic, 'Moja sieć', EV.filter(x => x !== 'service')], urzadzenia: ['Urządzenia', V.devices, 'Moja sieć', ALL],
  zrodla: ['Źródła', V.sources, 'System', ALL.filter(x => x !== 'agent')], ustawienia: ['Ustawienia', settings, 'System', null]
}
app.openPort = openPort
const OLD = { teraz: 'przeglad' } // adresy z poprzedniej wersji
const IN = { os: 'zdarzenia' } // widok bez własnej pozycji w menu
const TAB = ['przeglad', 'zdarzenia', 'alarmy', 'ruch']
let seq = 0, live = null, timer = 0

app.route = guard(async () => {
  const [path] = [readHash()], [a, sub] = path.split('/'), id = VIEWS[OLD[a] || a] ? OLD[a] || a : 'przeglad', v = VIEWS[id], my = ++seq, changed = st.view !== id || app.sub !== sub
  st.view = id; app.sub = sub; tip.hidden = true; closePop()
  for (const x of document.querySelectorAll('#nav a,#tabs a')) { x.dataset.v === (IN[id] || id) ? x.setAttribute('aria-current', 'page') : x.removeAttribute('aria-current'); x.href = x.dataset.v === 'ustawienia' ? '#ustawienia' : hash(x.dataset.v) }
  $('#menu').setAttribute('aria-current', String(!TAB.includes(IN[id] || id)))
  $('#top').hidden = v[3] === null
  if (v[3]) paintBar(v[3])
  document.title = `${T(v[0])} · Portier`; sheet(false)
  if (changed) { live = null; scrollTo(0, 0) }
  document.body.classList.add('busy')
  try { const l = await v[1](() => my === seq, sub); if (my === seq && l !== undefined) live = l } finally { if (my === seq) document.body.classList.remove('busy') }
})
app.reload = () => { clearTimeout(timer); timer = 0; return app.route() }
app.later = () => { timer ||= setTimeout(() => { timer = 0; if (!document.hidden && !D.isOpen() && !document.querySelector('.pop') && !document.activeElement?.closest?.('main select,main input') && !String(getSelection())) app.route() }, 6000) }
app.logout = guard(async () => { await post('logout'); app.showLogin() })

/* ---------- Wejście ---------- */
let es
const WHY = { rola: 'To konto nie ma dostępu do Portiera. Poproś admina o rolę w Keycloak.', niedostepny: 'Keycloak teraz nie odpowiada. Zaloguj się kontem lokalnym.', sso: 'Logowanie przez Keycloak się nie udało. Spróbuj jeszcze raz.' }
function gate(...k) {
  es?.close(); es = null; seq++; clearTimeout(timer); timer = 0; D.hide(); closePop(); clearPops(); document.body.classList.remove('in', 'busy')
  main.replaceChildren(backdrop(), h('div', { class: 'login' }, h('img', { src: 'icon.svg', alt: '', width: 56, height: 56 }), h('h1', {}, 'Portier'), k, langPick()))
  main.querySelector('input')?.focus()
}
app.showLogin = async () => {
  if (main.querySelector('form[data-in]')) return
  const why = location.hash.startsWith('#blad=') ? WHY[location.hash.slice(6)] : ''
  if (why) history.replaceState(null, '', '#przeglad')
  const err = h('p', { class: 'err', hidden: !why, role: 'alert' }, why || ''), code = h('input', { name: 'code', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, type: 'text' }), codeL = h('label', { hidden: true }, 'Kod z aplikacji', code)
  const f = h('form', { class: 'stackform', 'data-in': true }, field('Login', { type: 'text', name: 'user', autocomplete: 'username', autocapitalize: 'off' }), field('Hasło', { type: 'password', name: 'password', autocomplete: 'current-password' }), codeL, err, h('button', { class: 'btn main' }, 'Zaloguj'))
  f.onsubmit = async e => {
    e.preventDefault()
    const r = await fetch('api/login', { method: 'POST', body: JSON.stringify(Object.fromEntries(new FormData(f))) }).catch(() => null)
    if (r?.ok) { const { need } = await r.json(); if (need !== 'code') return start(); codeL.hidden = false; err.hidden = true; code.required = true; code.focus(); return }
    err.textContent = T(!r ? 'Brak połączenia z serwerem.' : r.status === 429 ? 'Za dużo prób. Odczekaj minutę, a po wielu złych kodach godzinę.' : codeL.hidden ? 'Zły login lub hasło.' : 'Zły login, hasło lub kod. Każdy kod działa tylko raz.')
    err.hidden = false; code.value = ''
  }
  gate(f)
  const o = await fetch('api/options').then(r => r.json()).catch(() => ({}))
  if (o.sso && f.isConnected) f.before(h('a', { class: 'btn', href: 'auth/start' }, 'Zaloguj przez Keycloak'), h('p', { class: 'soft' }, 'albo kontem lokalnym'))
}
function connect() {
  es?.close(); es = new EventSource('api/stream')
  const l = $('#live')
  es.onopen = () => { l.className = 'live on'; l.textContent = T('Na żywo') }
  es.onerror = () => { l.className = 'live off'; l.textContent = T('Brak łączności'); if (es?.readyState === 2) setTimeout(() => api('about').then(connect).catch(() => { if (es) setTimeout(connect, 5000) }), 3000) }
  es.onmessage = e => { const m = JSON.parse(e.data); m.events ||= []; live?.(m); if (m.alerts?.length) { popAlerts(m.alerts); app.count() } popAttacks(m.events) }
}
async function start() {
  try { st.me = await api('me') } catch (e) { if (e.message !== 'auth') gate(h('p', { class: 'soft' }, 'Nie mogę połączyć się z serwerem. Sprawdź sieć lub VPN.'), h('button', { class: 'btn main', onclick: start }, 'Spróbuj ponownie')); return }
  if (st.me.setup) return guard(async () => gate(h('p', { class: 'soft' }, 'Jeszcze jedno zabezpieczenie: kod z telefonu przy logowaniu.'), await mfaForm(start)))()
  main.replaceChildren(); $('#me').textContent = st.me.name; st.view = ''; document.body.classList.add('in')
  app.version(); app.count()
  await app.route(); if (document.body.classList.contains('in')) connect()
}

// liczba alarmów do sprawdzenia przy pozycji w menu
app.count = async () => {
  try {
    const { open, urgent } = await api('open'), n = open > 49 ? '50+' : String(open)
    for (const a of document.querySelectorAll('[data-v=alarmy]')) { a.querySelector('.cnt')?.remove(); if (open) a.append(h('span', { class: 'cnt' + (urgent ? ' hot' : ''), title: T(urgent ? `Do sprawdzenia: ${n}, w tym pilne: ${urgent}` : `Do sprawdzenia: ${n}`) }, n)) }
  } catch { /* odświeży się przy następnym alarmie */ }
}
app.version = async () => { if (admin()) try { $('#upd').hidden = !(await api('update')).newer } catch { /* sprawdzi się następnym razem */ } else $('#upd').hidden = true }
setInterval(() => { if (document.body.classList.contains('in') && !document.hidden) app.version() }, 3600000)
setInterval(() => { if (document.body.classList.contains('in') && !document.hidden) app.count() }, 60000)

/* ---------- Nawigacja ---------- */
const link = id => h('a', { 'data-v': id, href: '#' + id }, h('i', { 'aria-hidden': 'true' }), VIEWS[id][0])
const groups = [...new Set(Object.values(VIEWS).map(v => v[2]).filter(Boolean))]
$('#nav').append(...groups.map(g => h('div', { class: 'grp' }, h('span', {}, g), Object.keys(VIEWS).filter(k => VIEWS[k][2] === g).map(link))))
$('#tabs').prepend(...TAB.map(id => h('a', { 'data-v': id, href: '#' + id }, icon(id), T(VIEWS[id][0].split(' ')[0]))))
const sheet = on => { document.body.classList.toggle('menu', on); $('#menu').setAttribute('aria-expanded', String(on)) }
$('#menu').onclick = () => sheet(!document.body.classList.contains('menu'))
$('#scrim').onclick = () => sheet(false)
if (narrow()) $('#q').placeholder = T('Szukaj')
$('#me').onclick = () => D.goTo('ustawienia/konto')
$('#range').append(...Object.entries(HOURS).map(([k, n]) => h('option', { value: k }, n)))
$('#range').onchange = e => { F.h = +e.target.value; e.target.blur(); commit(st.view) }
let typing
$('#q').oninput = e => { clearTimeout(typing); typing = setTimeout(() => { F.q = e.target.value.trim(); const x = hash(); if (x !== location.hash) history.replaceState(null, '', x); app.route() }, 300) }
addEventListener('keydown', e => { if (e.key === '/' && !e.target.closest('input,select,textarea') && !$('#top').hidden && !D.isOpen()) { e.preventDefault(); $('#q').focus() } })
addEventListener('popstate', () => { if (D.isOpen()) D.hide(); else if (document.body.classList.contains('in')) app.route() })
document.addEventListener('visibilitychange', () => { if (!document.hidden && document.body.classList.contains('in') && !D.isOpen() && st.view !== 'ustawienia') app.route() })
addEventListener('beforeinstallprompt', e => { e.preventDefault(); st.installer = e })
if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {})
styleLists()
start()
