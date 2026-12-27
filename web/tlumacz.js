// Język panelu. Kod i serwer mówią po polsku, a tu gotowy tekst zamienia się na
// angielski według en.json. Ten sam algorytm jest w internal/server/tlumacz.go;
// test pilnuje, żeby oba dawały to samo.
const EDGE = /^([ \u00a0\n,.;:•·(]*)([^]*?)([ \u00a0\n,.;:•·)]*)$/, LETTER = /\p{L}/gu
const SEPS = ['\n', '. ', '; ', ' · ', ': ', ', ', ' (']
// Nazwy z logów piszą obcy ludzie: spreparowany tekst nie może zatrzymać przeglądarki.
const LIMIT = 3000
const letters = s => s.match(LETTER)?.length || 0
const words = s => s.toLowerCase().match(/\p{L}+/gu) || []
const count = (s, c) => s.split(c).length - 1
const flip = s => { const c = String.fromCodePoint(s.codePointAt(0)), u = c.toUpperCase(); return (c === u ? c.toLowerCase() : u) + s.slice(c.length) }
function core(s) {
  let [, pre, mid, post] = s.match(EDGE)
  const i = post.indexOf(')')
  if (i >= 0 && count(mid, '(') > count(mid, ')')) { mid += post.slice(0, i + 1); post = post.slice(i + 1) }
  return [pre, mid, post]
}
// „1 234,5 MB” to po angielsku „1,234.5 MB”.
const number = s => {
  const m = s.match(/^([\d\u00a0]+(?:,\d{1,2})?)([ \u00a0]?(?:B|kB|MB|GB|TB|%)?)$/)
  return m ? m[1].replace(',', '.').replace(/\u00a0(?=\d)/g, ',') + m[2] : s
}

// „27.12 o 14:05” albo „27.12.2026 o 14:05” w środku zdania.
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const date = s => {
  const m = s.match(/^(\d\d)\.(0[1-9]|1[0-2])(?:\.(\d{4}))? o (\d\d:\d\d)$/)
  return m && { text: `${MONTHS[m[2] - 1]} ${+m[1]}${m[3] ? ', ' + m[3] : ''} at ${m[4]}`, left: 0 }
}

// countries: funkcja zwracająca słownik krajów, liczony dopiero przy pierwszym użyciu.
export function translator(dict, countries = () => new Map()) {
  const exact = new Map(), byWord = new Map(), loose = [], cache = new Map()
  let land, work = 0
  for (let [k, v] of Object.entries(dict)) {
    k = core(k)[1]; v = core(v)[1]
    const lits = k.split(/\{\d\}/)
    if (lits.length === 1) { exact.set(k, v); continue }
    const p = { lits, n: lits.reduce((a, l) => a + letters(l), 0), out: v.split(/\{([!#]?\d)\}/) }
    let best = ''
    lits.forEach((l, i) => {
      let w = words(l)
      if (i > 0 && /^\p{L}/u.test(l)) w = w.slice(1) // urwane słowo
      if (i < lits.length - 1 && /\p{L}$/u.test(l)) w = w.slice(0, -1)
      for (const x of w) if (x.length > best.length) best = x
    })
    best ? byWord.set(best, [...byWord.get(best) || [], p]) : loose.push(p)
  }
  function match(p, s) {
    const l = p.lits, z = l[l.length - 1], got = []
    if (s.length < l[0].length + z.length || !s.startsWith(l[0]) || !s.endsWith(z)) return null
    s = s.slice(l[0].length, s.length - z.length)
    for (const x of l.slice(1, -1)) { const i = s.indexOf(x); if (i < 0) return null; got.push(s.slice(0, i)); s = s.slice(i + x.length) }
    got.push(s); return got
  }
  function whole(s, depth) { // cały tekst: najpierw dosłownie, potem jako szablon
    if (++work > LIMIT) return null
    const alt = flip(s)
    if (exact.has(s)) return { text: exact.get(s), left: 0 }
    if (exact.has(alt)) return { text: flip(exact.get(alt)), left: 0 }
    land ||= countries()
    if (land.has(s)) return { text: land.get(s), left: 0 }
    let best = null, score = 0
    const seen = new Set()
    const test = p => {
      if (seen.has(p)) return
      seen.add(p)
      let got = match(p, s), flipped = false
      if (!got && p.lits[0]) { got = match(p, alt); flipped = true }
      if (!got) return
      let text = '', left = 0
      for (let i = 0; i < p.out.length; i++) {
        const x = p.out[i]
        if (i % 2 === 0) { text += x; continue }
        const v = got[+x.slice(-1)]
        if (x[0] === '#' && !/^\d+$/.test(v)) return
        const r = x[0] === '!' ? { text: v, left: letters(v) } : run(v, depth + 1)
        text += r.text; left += r.left
      }
      if (flipped) text = flip(text)
      const n = 2 * p.n + !flipped // zgodna wielkość litery wygrywa: „do 3 maja” i „Do 3 maja” to dwa wpisy
      if (!best || left < best.left || left === best.left && (n > score || n === score && text < best.text)) { best = { text, left }; score = n }
    }
    for (const w of words(s)) byWord.get(w)?.forEach(test)
    loose.forEach(test)
    return best
  }
  function parts(s, depth) { // tekst sklejony z kilku znanych: zdań, elementów listy
    let best = { text: s, left: 2 * letters(s) }
    if (/^\d{3} ./.test(s)) { const r = run(s.slice(4), depth + 1); best = { text: s.slice(0, 4) + r.text, left: r.left } } // kod HTTP z opisem
    for (const sep of s.length > 600 ? SEPS.slice(0, 2) : SEPS) {
      const l = s.split(sep), sum = [{ text: '', left: 0 }]
      if (l.length === 1 || l.length > 40) continue
      // Najtańszy podział: sąsiednie kawałki wolno złączyć, gdy razem są znanym tekstem.
      for (let j = 1; j <= l.length; j++) for (let i = Math.max(0, j - 8); i < j; i++) {
        if (!i && j === l.length) continue // to cały tekst, już sprawdzony
        const piece = l.slice(i, j).join(sep)
        let x
        if (j - i === 1) x = run(piece, depth + 1)
        else { const [pre, mid, post] = core(piece); x = whole(mid, depth + 1); if (!x) continue; x = { text: pre + x.text + post, left: x.left } }
        if (i) x = { text: sum[i].text + sep + x.text, left: sum[i].left + x.left }
        if (!sum[j] || x.left < sum[j].left) sum[j] = x
      }
      if (sum[l.length].left < best.left) best = sum[l.length]
    }
    return best
  }
  function run(s, depth) {
    if (s.length > 4000 || depth > 8) return { text: s, left: 2 * letters(s) }
    const [pre, mid, post] = core(s), n = 2 * letters(mid)
    if (!n) return { text: pre + number(mid) + post, left: 0 }
    let r = cache.get(mid)
    if (!r) {
      r = date(mid) || whole(mid, depth)
      if (!r || r.left) {
        const x = parts(mid, depth)
        r = r ? x.left < r.left ? x : r : x.left < n ? x : { text: number(mid), left: n }
      }
      if (cache.size > 5000) cache.clear()
      if (work <= LIMIT || !depth) cache.set(mid, r)
    }
    return { text: pre + r.text + post, left: r.left }
  }
  return s => { work = 0; return run(s, 0).text }
}

/* ---------- wybrany język ---------- */
const KEY = 'portier-jezyk', saved = () => { try { return localStorage.getItem(KEY) } catch { return null } }
const inBrowser = typeof document !== 'undefined'
export const lang = !inBrowser ? 'pl' : ['pl', 'en'].includes(saved()) ? saved() : /^pl\b/i.test(navigator.language) ? 'pl' : 'en'
export const setLang = l => { localStorage.setItem(KEY, l); location.reload() }
export const LOC = lang === 'pl' ? 'pl-PL' : 'en-US'

const regions = l => new Intl.DisplayNames([l], { type: 'region', fallback: 'none' })
function countries() { // serwer wstawia w zdania polskie nazwy krajów
  const m = new Map(), pl = regions('pl'), en = regions('en'), AZ = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ'
  for (const a of AZ) for (const b of AZ) { const n = pl.of(a + b); if (n) m.set(n, en.of(a + b)) }
  return m
}
const english = lang === 'en' ? translator(await (await fetch('en.json')).json(), countries) : null
export const T = s => english && typeof s === 'string' ? english(s) : s
// Dane użytkownika i logów (nazwy, konta, adresy): h() tłumaczy tylko napisy, więc gotowy węzeł tekstu zostaje, jaki jest.
export const raw = t => t === '' || t === null || t === undefined ? '' : document.createTextNode(String(t))
// Nazwa adresu: własna zostaje, a tylko zastępcza „Sieć lokalna” się tłumaczy.
export const named = n => typeof n === 'string' && n.startsWith('Sieć lokalna') ? n : raw(n)

export const ATTRS = ['title', 'placeholder', 'aria-label', 'aria-description', 'alt', 'data-l']
if (inBrowser) document.documentElement.lang = lang
if (english) { // napisy z index.html i okna z pytaniem
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT)
  while (walk.nextNode()) if (!walk.currentNode.parentElement.closest('script')) walk.currentNode.data = T(walk.currentNode.data)
  for (const a of ATTRS) for (const e of document.querySelectorAll(`[${a}]`)) e.setAttribute(a, T(e.getAttribute(a)))
  const ask = window.confirm.bind(window)
  window.confirm = m => ask(T(m))
}
