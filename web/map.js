// Mapa świata z przybliżaniem. Punkty łączą się w grupy zależnie od
// powiększenia, więc po zbliżeniu rozdzielają się na pojedyncze adresy.
import { s, h, ORDER, VERDICT, color, markPath, place, tipOn, icon, narrow, kids, named } from './ui.js'

// odwzorowanie Millera, takie samo jak w world.json
const X = lon => lon, Y = lat => -1.25 * Math.log(Math.tan(Math.PI / 4 + .4 * lat * Math.PI / 180)) * 180 / Math.PI
const BOX = { x: -170, y: -116, w: 352, h: 180 }, MAX = 14
let world

export async function makeMap(open, group) {
  world ||= await (await fetch('world.json')).json()
  let v = { ...BOX }, pts = new Map(), home = null
  const dots = s('g', {}), fx = s('g', {}), hub = s('g', { class: 'hub' })
  const cell = s('circle', { class: 'px' }), pat = s('pattern', { id: 'px', patternUnits: 'userSpaceOnUse' }, cell)
  const borders = s('path', { class: 'borders', d: world.borders })
  const svg = s('svg', { class: 'world', role: 'group', 'aria-label': 'Mapa adresów. Przybliżanie: kółko myszy, dwa palce lub przyciski.', tabindex: 0 },
    s('defs', {}, pat), s('path', { class: 'land', d: world.land }), s('path', { d: world.land, fill: 'url(#px)' }), borders, hub, fx, dots)
  const zoom = () => BOX.w / v.w
  const px = () => v.w / Math.max(200, svg.clientWidth || 800) // ile jednostek mapy ma piksel
  let frame = 0
  const paint = () => {
    svg.setAttribute('viewBox', `${v.x} ${v.y} ${v.w} ${v.h}`)
    const z = zoom(), q = 2.3 / 2 ** Math.round(Math.log2(z)) // gęstość kropek lądu skacze co dwa razy
    for (const a of ['width', 'height']) pat.setAttribute(a, q)
    cell.setAttribute('cx', q / 2); cell.setAttribute('cy', q / 2); cell.setAttribute('r', q * .3)
    borders.style.opacity = z > 1.8 ? .45 : 0
    draw(); zoomBtns()
  }
  const later = () => { frame ||= requestAnimationFrame(() => { frame = 0; paint() }) }
  function draw() {
    const u = px(), near = (narrow() ? 16 : 13) * u, gs = []
    for (const p of [...pts.values()].sort((a, b) => ORDER[a.v] - ORDER[b.v])) {
      const x = X(p.lon), y = Y(p.lat), g = gs.find(g => Math.abs(g.x - x) < near && Math.abs(g.y - y) < near)
      if (g) g.all.push(p); else gs.push({ x, y, all: [p] })
    }
    for (const g of gs) { g.all.sort((a, b) => ORDER[a.v] - ORDER[b.v] || b.last - a.last); g.v = g.all[0].v }
    hub.replaceChildren(...home ? [s('circle', { class: 'beat', cx: X(home[1]), cy: Y(home[0]), r: 12 * u }), s('circle', { class: 'core', cx: X(home[1]), cy: Y(home[0]), r: 15 * u })] : [])
    dots.replaceChildren(...gs.reverse().map(g => {
      const n = g.all.length, r = Math.min(11, 4.2 + Math.log2(n) * 1.3) * u, a = g.all[0], act = () => n > 1 ? group(g.all) : open(a.ip)
      return tipOn(s('g', { class: 'dot', transform: `translate(${g.x} ${g.y})`, tabindex: 0, role: 'button', 'aria-label': n > 1 ? `Adresy w tym miejscu: ${n}` : `${a.name || a.ip}, ${VERDICT[g.v]}`, onclick: () => { if (!moved) act() }, onkeydown: e => e.key === 'Enter' && act() },
        s('circle', { r: r + 7 * u, fill: 'transparent' }), g.v === 'attack' || g.v === 'watch' ? s('circle', { r: r * 2, fill: color(g.v), opacity: .16 }) : null, s('path', { d: markPath(g.v, r), fill: color(g.v), 'stroke-width': 1.2 * u }),
        n > 1 && r > 6.4 * u ? s('text', { 'text-anchor': 'middle', y: 3.4 * u, 'font-size': 9.5 * u }, n > 99 ? '99+' : String(n)) : null),
      () => [h('b', {}, n > 1 ? `Adresy: ${n}` : named(a.name || a.ip)), h('span', {}, [place(a), VERDICT[g.v]].filter(Boolean).join(' · '))])
    }))
  }
  function at(cx, cy, k) { // przybliżenie wokół wskazanego miejsca
    const w = Math.min(BOX.w, Math.max(BOX.w / MAX, v.w / k)), f = w / v.w
    v = { x: cx - (cx - v.x) * f, y: cy - (cy - v.y) * f, w, h: BOX.h * w / BOX.w }; clampV(); later()
  }
  function clampV() { v.x = Math.max(BOX.x, Math.min(BOX.x + BOX.w - v.w, v.x)); v.y = Math.max(BOX.y, Math.min(BOX.y + BOX.h - v.h, v.y)) }
  const pos = e => { const m = svg.getScreenCTM(); return m ? new DOMPoint(e.clientX, e.clientY).matrixTransform(m.inverse()) : { x: 0, y: 0 } }
  const mid = () => [v.x + v.w / 2, v.y + v.h / 2]
  svg.addEventListener('wheel', e => { // strona ma się dalej przewijać, gdy nie ma już czego oddalać
    if (e.deltaY > 0 && zoom() <= 1.001) return
    e.preventDefault(); const p = pos(e); at(p.x, p.y, Math.exp(-e.deltaY * .0018))
  }, { passive: false })
  svg.addEventListener('dblclick', e => { const p = pos(e); at(p.x, p.y, 2) })
  svg.addEventListener('keydown', e => {
    if (e.target !== svg) return
    const d = v.w * .12, k = { '+': 1.5, '=': 1.5, '-': 1 / 1.5 }[e.key], m = { ArrowLeft: [-d, 0], ArrowRight: [d, 0], ArrowUp: [0, -d], ArrowDown: [0, d] }[e.key]
    if (k) at(...mid(), k); else if (m && zoom() > 1) { v.x += m[0]; v.y += m[1]; clampV(); later() } else return
    e.preventDefault()
  })
  const ptr = new Map(); let moved = false, start
  svg.addEventListener('pointerdown', e => { ptr.set(e.pointerId, e); moved = false; start = { x: e.clientX, y: e.clientY } })
  svg.addEventListener('pointermove', e => {
    const old = ptr.get(e.pointerId); if (!old) return
    if (Math.hypot(e.clientX - start.x, e.clientY - start.y) > 5) { if (!moved && zoom() > 1.001) svg.setPointerCapture(e.pointerId); moved = true }
    if (ptr.size === 2) {
      const [a, b] = [...ptr.values()], o = [...ptr.keys()].find(k => k !== e.pointerId), z = ptr.get(o), d0 = Math.hypot(a.clientX - b.clientX, a.clientY - b.clientY), d1 = Math.hypot(e.clientX - z.clientX, e.clientY - z.clientY)
      const c = pos({ clientX: (e.clientX + z.clientX) / 2, clientY: (e.clientY + z.clientY) / 2 }); if (d0 > 5) at(c.x, c.y, d1 / d0)
    } else if (moved && zoom() > 1.001) { const u = px(); v.x -= (e.clientX - old.clientX) * u; v.y -= (e.clientY - old.clientY) * u; clampV(); later() }
    ptr.set(e.pointerId, e); svg.style.touchAction = zoom() > 1.001 || ptr.size > 1 ? 'none' : 'pan-y'
  })
  for (const n of ['pointerup', 'pointercancel', 'pointerleave']) svg.addEventListener(n, e => ptr.delete(e.pointerId))
  const b = (n, t, f) => h('button', { type: 'button', class: 'icon-btn sm', 'aria-label': t, title: t, onclick: f }, icon(n))
  const plus = b('plus', 'Przybliż', () => at(...mid(), 1.8)), minus = b('minus', 'Oddal', () => at(...mid(), 1 / 1.8)), fit = b('fit', 'Cały świat', () => { v = { ...BOX }; paint() })
  const zoomBtns = () => { minus.disabled = fit.disabled = zoom() <= 1.001; plus.disabled = zoom() >= MAX - .01; svg.classList.toggle('zoomed', zoom() > 1.001) }
  const el = h('div', { class: 'stage' }, svg, h('div', { class: 'zoom' }, plus, minus, fit))
  new ResizeObserver(later).observe(svg)
  paint()
  return {
    el,
    set(list, hm) { pts = new Map(list.map(p => [p.ip, p])); home = hm; draw() },
    fly(e) {
      const p = pts.get(e.ip)
      if (!p || fx.childElementCount > 40 || document.hidden || !svg.isConnected) return
      const c = color(e.verdict), x = X(p.lon), y = Y(p.lat), u = px(), add = el => { fx.append(el); setTimeout(() => el.remove(), 1700) }
      add(s('circle', { class: 'ring', cx: x, cy: y, r: 5 * u, stroke: c }))
      if (!home) return
      const hx = X(home[1]), hy = Y(home[0]), d = Math.hypot(hx - x, hy - y)
      if (d > 2) add(s('path', { class: 'arc', pathLength: 1, 'stroke-dasharray': 1, stroke: c, d: `M${x} ${y}Q${(x + hx) / 2} ${(y + hy) / 2 - d * .28} ${hx} ${hy}` }))
    }
  }
}
