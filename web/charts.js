// Wykresy: pasy aktywności adresów, prędkość łącza i przepływ „skąd dokąd”.
import { h, s, main, narrow, ORDER, VERDICT, color, mark, place, p2, nf, when, clock, size, rate, tip, tipAt, tipOn, empty, kids, day, raw, named, T } from './ui.js'

export function lanes(t, max, openIP) {
  const ls = t.lanes.sort((a, b) => ORDER[a.info.verdict] - ORDER[b.info.verdict] || b.info.last - a.info.last)
  if (!ls.length) return empty('W tym okresie nikt się nie pojawił.')
  let pickd = ls.slice(0, max)
  if (max < 20) { // na skrócie pokaż i groźnych, i swoich
    const bad = ls.filter(l => ORDER[l.info.verdict] < 2).slice(0, max / 2)
    pickd = [...bad, ...ls.filter(l => !bad.includes(l)).sort((a, b) => b.info.last - a.info.last)].slice(0, max)
  }
  const n = t.buckets, span = t.step * n, short = narrow()
  const ticks = short ? 3 : 7
  const fmt = x => { const d = new Date(x); return span > 2 * 864e5 ? day(d) : `${p2(d.getHours())}:${p2(d.getMinutes())}` }
  return h('div', { class: 'lanes' }, pickd.map(l => {
    const top = Math.max(...l.cells.map(c => c[1]))
    const svg = s('svg', { viewBox: `0 0 ${n} 30`, preserveAspectRatio: 'none', 'aria-hidden': 'true' }, l.cells.map(([b, c]) => {
      const hh = 6 + 22 * Math.sqrt(c / top)
      return s('rect', { x: b + .1, y: 15 - hh / 2, width: .8, height: hh, fill: color(l.info.verdict) })
    }))
    const by = new Map(l.cells.map(c => [c[0], c]))
    const row = h('button', { class: 'lane', onclick: () => openIP(l.ip) },
      h('span', { class: 'who' }, mark(l.info.verdict), h('b', {}, named(l.info.name || l.ip)), h('small', {}, VERDICT[l.info.verdict], raw([null, l.info.name ? l.ip : place(l.info.geo)].filter(x => x !== '').join(' · ')))), svg)
    svg.addEventListener('pointermove', e => {
      const r = svg.getBoundingClientRect(), i = Math.floor((e.clientX - r.left) / r.width * n)
      const c = by.get(i) || by.get(i - 1) || by.get(i + 1)
      if (!c) { tip.hidden = true; return }
      const a = t.from + c[0] * t.step
      tip.replaceChildren(h('b', {}, `Zdarzenia: ${nf.format(c[1])}`), h('span', {}, `${when(a)}${c[3] ? ` · logowania: ${c[3]}` : ''}`))
      tip.hidden = false
      const w = tip.offsetWidth
      tip.style.left = Math.max(8, Math.min(innerWidth - w - 8, e.clientX + 12)) + 'px'; tip.style.top = e.clientY + 16 + 'px'
    })
    svg.addEventListener('pointerleave', () => tip.hidden = true)
    return row
  }), h('div', { class: 'axis lane-axis' }, h('i', {}), h('div', {}, Array.from({ length: ticks }, (_, i) => h('span', { style: `left:${i / (ticks - 1) * 100}%` }, i === ticks - 1 ? 'teraz' : fmt(t.from + span * i / (ticks - 1)))))))
}
export const flowColor = v => v === 'attack' ? 'var(--attack)' : v === 'watch' ? 'var(--watch)' : 'var(--c2)'
export function sankey(d, amount, pick, openIP, only, openLink) {
  for (const n of [...d.sources, ...d.dests]) if (n.id === '*' || !n.ip) n.label = T(n.label) // reszta, kraj; nazwy adresów zostają
  const W = Math.max(300, main.clientWidth || innerWidth - (narrow() ? 44 : 60)), small = W < 700
  const lw = small ? W * .3 : 210, x0 = lw, rw = small ? W * .36 : 270, x1 = W - rw, bar = small ? 6 : 10, gap = 8, slot = small ? 34 : 24
  const H0 = Math.max(240, Math.max(d.sources.length, d.dests.length) * (slot + gap) + 60)
  // najmniejsze węzły dostają miejsce na podpis, reszta dzieli się proporcjonalnie
  const lay = ns => {
    const free = H0 - ns.length * gap, m = new Map(); let k = free / d.total
    for (let i = 0; i < 6; i++) { const fix = ns.filter(n => n.v * k < slot); k = (free - fix.length * slot) / Math.max(1e-9, ns.filter(n => n.v * k >= slot).reduce((a, n) => a + n.v, 0)); if (!isFinite(k) || k < 0) { k = 0; break } }
    return { ns, m, k }
  }
  const L = lay(d.sources), R = lay(d.dests), k = Math.max(1e-12, Math.min(...[L.k, R.k].filter(x => x > 0), H0 / d.total))
  let H = 0
  for (const c of [L, R]) { let y = 0; for (const n of c.ns) { const t = Math.max(2, n.v * k), s = Math.max(slot, t); c.m.set(n.id, { n, y: y + (s - t) / 2, t, mid: y + s / 2, off: 0 }); y += s + gap } c.h = y - gap; H = Math.max(H, c.h) }
  for (const c of [L, R]) for (const p of c.m.values()) { p.y += (H - c.h) / 2; p.mid += (H - c.h) / 2 }
  const cut = (t, n) => { // końcówka adresu (" .31") musi zostać widoczna
    if (t.length <= n) return t
    const e = t.match(/ [.:]\w+$/)?.[0] || ''
    return t.slice(0, Math.max(3, n - 1 - e.length)).trimEnd() + '…' + e
  }
  const chars = Math.floor((lw - 8) / 7.8)
  const order = (m, id) => [...m.keys()].indexOf(id)
  const links = [...d.links].sort((a, b) => order(L.m, a.src) - order(L.m, b.src) || order(R.m, a.dst) - order(R.m, b.dst))
  const label = (id, m) => m.get(id).n.label
  const pos = new Map()
  for (const l of links) { const a = L.m.get(l.src), t = a.t * l.v / a.n.v; pos.set(l, { y0: a.y + a.off, t0: t }); a.off += t }
  for (const l of [...links].sort((a, b) => order(R.m, a.dst) - order(R.m, b.dst) || order(L.m, a.src) - order(L.m, b.src))) { const b = R.m.get(l.dst), t = b.t * l.v / b.n.v; Object.assign(pos.get(l), { y1: b.y + b.off, t1: t }); b.off += t }
  const xm = (x0 + x1) / 2, a0 = x0 + bar, svg = s('svg', { class: 'sankey', viewBox: `0 0 ${W} ${H}`, width: W, height: H, role: 'group', 'aria-label': 'Ruch od źródeł po lewej do celów po prawej. Te same dane są na liście poniżej.' })
  const paths = links.map(l => {
    const p = pos.get(l)
    const el = s('path', { class: 'rib', fill: flowColor(l.verdict), d: `M${a0} ${p.y0}C${xm} ${p.y0} ${xm} ${p.y1} ${x1} ${p.y1}V${p.y1 + Math.max(1, p.t1)}C${xm} ${p.y1 + Math.max(1, p.t1)} ${xm} ${p.y0 + Math.max(1, p.t0)} ${a0} ${p.y0 + Math.max(1, p.t0)}Z` })
    el.link = l
    const a = L.m.get(l.src).n, b = R.m.get(l.dst).n
    if (openLink && a.ip && b.ip) { el.classList.add('act'); el.addEventListener('click', () => openLink(a.ip, b.ip)) }
    return tipOn(el, () => [h('b', {}, amount(l.v)), h('span', {}, raw(a.label), ' → ', raw(b.label), ': ', amount(l.out)), h('span', {}, raw(b.label), ' → ', raw(a.label), ': ', amount(Math.max(0, l.v - l.out))), a.ip && b.ip ? h('span', {}, 'Kliknij, żeby zobaczyć, co to jest') : null])
  })
  const focus = f => paths.forEach(p => p.classList.toggle('dim', !!f && !f(p.link)))
  const node = (p, left) => {
    const n = p.n, other = n.id === '*', act = left ? !other && (() => pick(n.id)) : n.ip && (() => openIP(n.ip))
    const tx = left ? x0 - 8 : x1 + bar + 8
    const g = s('g', { class: act ? 'node act' : 'node', tabindex: act ? 0 : null, role: act ? 'button' : null, 'aria-label': `${n.label}, ${amount(n.v)}`, onclick: act || null, onkeydown: e => act && e.key === 'Enter' && act() },
      s('rect', { x: left ? 0 : x1, y: p.mid - Math.max(slot, p.t) / 2, width: left ? a0 : W - x1, height: Math.max(slot, p.t), fill: 'transparent' }),
      s('rect', { x: left ? x0 : x1, y: p.y, width: bar, height: p.t, rx: 2, fill: flowColor(n.verdict) }),
      small ? [s('text', { x: tx, y: p.mid - 3, 'text-anchor': left ? 'end' : 'start' }, raw(cut(n.label, left ? chars : Math.floor((rw - 16) / 7.4)))), s('text', { class: 'sub', x: tx, y: p.mid + 12, 'text-anchor': left ? 'end' : 'start' }, amount(n.v))]
        : s('text', { x: tx, y: p.mid + 5, 'text-anchor': left ? 'end' : 'start' }, raw(cut(n.label, left ? chars - 9 : Math.floor((rw - 100) / 7.8))), s('tspan', { class: 'sub', dx: 8 }, amount(n.v))))
    g.addEventListener('pointerenter', () => focus(l => (left ? l.src : l.dst) === n.id)); g.addEventListener('pointerleave', () => focus(null))
    return tipOn(g, () => [h('b', {}, raw(n.label)), h('span', {}, [amount(n.v), n.ip && n.ip !== n.label ? n.ip : '', left ? (other ? '' : only ? 'Kliknij, żeby pokazać wszystkich' : 'Kliknij, żeby zostawić tylko to źródło') : n.ip ? 'Kliknij po szczegóły' : ''].filter(Boolean).join(' · '))])
  }
  svg.append(...paths, ...[...L.m.values()].map(p => node(p, true)), ...[...R.m.values()].map(p => node(p, false)))
  return h('div', { class: 'sankeybox' }, h('div', { class: 'ends' }, h('span', {}, 'Kto zaczął'), h('span', {}, 'Z kim')), svg)
}
export function speed(p) {
  const last = p[p.length - 1]
  const W = 1000, H = 190, t0 = p[0][0], t1 = last[0], top = Math.max(1e5, ...p.map(x => Math.max(x[1], x[2]))) * 1.08
  const x = t => (t - t0) / (t1 - t0) * W, y = v => H - v / top * H
  const line = k => p.map((q, i) => `${i ? 'L' : 'M'}${x(q[0]).toFixed(1)} ${y(q[k]).toFixed(1)}`).join('')
  const cross = s('line', { class: 'cross', y1: 0, y2: H, hidden: true })
  const svg = s('svg', { class: 'net', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': `Pobieranie ${rate(last[1])}, wysyłanie ${rate(last[2])}` },
    [.25, .5, .75].map(g => s('line', { class: 'grid', x1: 0, x2: W, y1: H * g, y2: H * g })),
    s('path', { d: line(1) + `L${W} ${H}L0 ${H}Z`, fill: 'var(--c2)', opacity: .12 }), s('path', { class: 'ln', d: line(1), stroke: 'var(--c2)' }), s('path', { class: 'ln', d: line(2), stroke: 'var(--c3)' }), cross)
  svg.addEventListener('pointermove', e => {
    const b = svg.getBoundingClientRect(), t = t0 + (e.clientX - b.left) / b.width * (t1 - t0)
    const q = p.reduce((a, c) => Math.abs(c[0] - t) < Math.abs(a[0] - t) ? c : a)
    cross.setAttribute('x1', x(q[0])); cross.setAttribute('x2', x(q[0])); cross.removeAttribute('hidden')
    tip.replaceChildren(h('b', {}, `${rate(q[1])} pobieranie`), h('b', {}, `${rate(q[2])} wysyłanie`), h('span', {}, clock(q[0]))); tip.hidden = false
    tip.style.left = Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, e.clientX + 12)) + 'px'; tip.style.top = e.clientY + 16 + 'px'
  })
  svg.addEventListener('pointerleave', () => { tip.hidden = true; cross.setAttribute('hidden', '') })
  return [svg, h('div', { class: 'axis' }, h('span', { style: 'left:0' }, clock(t0)), h('span', { style: 'left:100%' }, 'teraz')), h('div', { class: 'legend' }, h('span', { class: 'end' }, `Góra wykresu: ${rate(top)}`))]
}

// Opóźnienie łącza w czasie. Czerwone pasy to przerwy, puste miejsca to brak pomiaru.
export function latency(d) {
  const W = 1000, H = 120, n = d.data.length, end = d.from + n * d.step, vals = d.data.map(v => v[0]).filter(v => v >= 0).sort((a, b) => a - b)
  const top = Math.max(20, (vals[Math.floor(vals.length * .99)] || 0) * 1.25), x = t => (t - d.from) / (end - d.from) * W, y = v => H - Math.min(1, v / top) * H
  let line = '', pen = false
  d.data.forEach((v, i) => { if (v[0] < 0) { pen = false; return } line += `${pen ? 'L' : 'M'}${x(d.from + (i + .5) * d.step).toFixed(1)} ${y(v[0]).toFixed(1)}`; pen = true })
  const long = end - d.from > 2 * 864e5, f = t => { const a = new Date(t); return long ? day(a) : `${p2(a.getHours())}:${p2(a.getMinutes())}` }, ticks = narrow() ? 3 : 7
  const svg = s('svg', { class: 'net', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Opóźnienie łącza w czasie' }, [.25, .5, .75].map(g => s('line', { class: 'grid', x1: 0, x2: W, y1: H * g, y2: H * g })),
    d.gaps.map(g => { const a = Math.max(0, x(g.start)), b = x(g.end || Date.now()); return s('rect', { x: a, y: 0, width: Math.max(3, b - a), height: H, fill: 'var(--attack)', opacity: .55 }) }), s('path', { class: 'ln', d: line, stroke: 'var(--known)' }))
  svg.addEventListener('pointermove', e => {
    const b = svg.getBoundingClientRect(), t = d.from + (e.clientX - b.left) / b.width * (end - d.from), v = d.data[Math.max(0, Math.min(n - 1, Math.floor((t - d.from) / d.step)))], g = d.gaps.find(q => t >= q.start - d.step && t <= (q.end || Date.now()) + d.step)
    tip.replaceChildren(h('b', {}, g ? 'Przerwa' : v[0] < 0 ? 'Brak pomiaru' : `${v[0]} ms`), v[0] >= 0 ? h('span', {}, `Najgorzej ${v[1]} ms, bez odpowiedzi ${v[2]}%`) : '', h('span', {}, when(t))); tip.hidden = false
    tip.style.left = Math.max(8, Math.min(innerWidth - tip.offsetWidth - 8, e.clientX + 12)) + 'px'; tip.style.top = e.clientY + 16 + 'px'
  })
  svg.addEventListener('pointerleave', () => { tip.hidden = true })
  return [svg, h('div', { class: 'axis' }, Array.from({ length: ticks }, (_, i) => h('span', { style: `left:${i / (ticks - 1) * 100}%` }, i === ticks - 1 ? 'teraz' : f(d.from + (end - d.from) * i / (ticks - 1))))), h('div', { class: 'legend' }, h('span', {}, h('i', { class: 'sw', style: 'background:var(--known)' }), 'Opóźnienie'), h('span', {}, h('i', { class: 'sw', style: 'background:var(--attack)' }), 'Przerwa'), h('span', { class: 'end' }, `Góra wykresu: ${Math.round(top)} ms`))]
}
