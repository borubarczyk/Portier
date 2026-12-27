// Sieć połączeń: maszyny jako duże węzły, adresy jako małe, linia oznacza kontakt.
import { h, VERDICT, country, tip, tipAt, nf, when, icon, named, T } from './ui.js'

const css = n => getComputedStyle(document.documentElement).getPropertyValue(n).trim()
export function makeGraph(openIP, openAgent) {
  const cv = h('canvas', { class: 'graph', tabindex: 0, role: 'img', 'aria-label': 'Sieć połączeń między adresami a maszynami. Te same dane są w widoku Adresy.' }), c = cv.getContext('2d')
  let nodes = [], links = [], by = new Map(), v = { x: 0, y: 0, k: 1 }, W = 0, H = 0, heat = 0, raf = 0, hot = null, sparks = [], C = {}
  const still = matchMedia('(prefers-reduced-motion:reduce)').matches
  const r = n => n.hub ? 15 : Math.min(9, 3.4 + Math.log2(1 + n.n) * .5)
  function set(d) {
    C = Object.fromEntries(['attack', 'watch', 'normal', 'known', 'accent', 'ink', 'soft', 'border', 'surface'].map(k => [k, css('--' + k)]))
    const old = by, agents = [...new Set(d.links.map(l => l.agent))].sort()
    by = new Map()
    agents.forEach((a, i) => { const t = i / agents.length * Math.PI * 2, o = old.get('@' + a), R = agents.length > 1 ? 150 : 0; by.set('@' + a, { id: '@' + a, name: a, hub: true, n: 0, x: o?.x ?? Math.cos(t) * R, y: o?.y ?? Math.sin(t) * R, vx: 0, vy: 0 }) })
    for (const n of d.nodes) { const o = old.get(n.id), l = d.links.find(l => l.ip === n.id), p = by.get('@' + l?.agent), t = Math.random() * 6.3; by.set(n.id, { ...n, x: o?.x ?? (p?.x || 0) + Math.cos(t) * 90, y: o?.y ?? (p?.y || 0) + Math.sin(t) * 90, vx: 0, vy: 0 }) }
    links = d.links.map(l => ({ a: by.get('@' + l.agent), b: by.get(l.ip), n: l.n, last: l.last })).filter(l => l.a && l.b)
    nodes = [...by.values()]
    heat = old.size ? .25 : 1
    if (!old.size) { while (heat > .02) step(); fit() }
    run()
  }
  function step() { // odpychanie węzłów, sprężyny na liniach, lekkie ściąganie do środka
    for (let i = 0; i < nodes.length; i++) {
      const a = nodes[i]
      for (let j = i + 1; j < nodes.length; j++) {
        const b = nodes[j]; let dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy || 1
        if (d2 > 90000) continue
        const f = (a.hub && b.hub ? 9000 : a.hub || b.hub ? 1500 : 420) / d2, d = Math.sqrt(d2); dx *= f / d; dy *= f / d
        a.vx += dx; a.vy += dy; b.vx -= dx; b.vy -= dy
      }
      a.vx -= a.x * .004; a.vy -= a.y * .006
    }
    for (const l of links) { const dx = l.b.x - l.a.x, dy = l.b.y - l.a.y, d = Math.hypot(dx, dy) || 1, f = (d - 95) * .02; l.b.vx -= dx / d * f; l.b.vy -= dy / d * f; l.a.vx += dx / d * f * .1; l.a.vy += dy / d * f * .1 }
    for (const n of nodes) { if (n.fix) { n.vx = n.vy = 0; continue } n.x += Math.max(-14, Math.min(14, n.vx)) * heat; n.y += Math.max(-14, Math.min(14, n.vy)) * heat; n.vx *= .82; n.vy *= .82 }
    heat *= .985
  }
  function fit() {
    if (!nodes.length || !W) return
    const x = nodes.map(n => n.x), y = nodes.map(n => n.y), a = Math.min(...x), b = Math.max(...x), e = Math.min(...y), f = Math.max(...y)
    v.k = Math.min(1.45, (W - 70) / (b - a + 60), (H - 60) / (f - e + 60)); v.x = -(a + b) / 2; v.y = -(e + f) / 2; run()
  }
  const sx = n => (n.x + v.x) * v.k + W / 2, sy = n => (n.y + v.y) * v.k + H / 2
  function shape(n, x, y, q) {
    c.beginPath()
    if (n.v === 'attack') { c.moveTo(x, y - q); c.lineTo(x + q, y); c.lineTo(x, y + q); c.lineTo(x - q, y) } else if (n.v === 'watch') { c.moveTo(x, y - q); c.lineTo(x + q, y + q * .8); c.lineTo(x - q, y + q * .8) } else if (n.v === 'known') c.rect(x - q * .85, y - q * .85, q * 1.7, q * 1.7); else c.arc(x, y, q, 0, 7)
    c.closePath(); c.fill()
  }
  function draw(now) {
    c.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0); c.clearRect(0, 0, W, H)
    const near = hot && new Set([hot, ...links.filter(l => l.a === hot || l.b === hot).flatMap(l => [l.a, l.b])])
    for (const l of links) {
      const bad = l.b.v === 'attack' || l.b.v === 'watch', on = !hot || l.a === hot || l.b === hot
      c.globalAlpha = on ? (bad ? .6 : .85) : .07; c.strokeStyle = bad ? C[l.b.v] : hot && on ? C.accent : C.border; c.lineWidth = Math.min(3, .7 + Math.log10(l.n) * .7)
      c.beginPath(); c.moveTo(sx(l.a), sy(l.a)); c.lineTo(sx(l.b), sy(l.b)); c.stroke()
    }
    sparks = sparks.filter(p => now - p.t < 900)
    for (const p of sparks) { const t = (now - p.t) / 900, x = sx(p.l.b) + (sx(p.l.a) - sx(p.l.b)) * t, y = sy(p.l.b) + (sy(p.l.a) - sy(p.l.b)) * t; c.globalAlpha = 1 - t * .5; c.fillStyle = C[p.l.b.v] || C.accent; c.beginPath(); c.arc(x, y, 3, 0, 7); c.fill() }
    c.font = '600 12px Archivo,sans-serif'; c.textAlign = 'center'
    const used = [] // podpis pomijamy, gdy zasłoniłby inny; nazwę i tak pokaże dymek
    const label = (t, x, y, col, must) => { const w = c.measureText(t).width / 2 + 4; if (!must && used.some(u => Math.abs(u.x - x) < u.w + w && Math.abs(u.y - y) < 14)) return; used.push({ x, y, w }); c.fillStyle = col; c.fillText(t, x, y) }
    for (const n of [...nodes].sort((a, b) => (b.hub || b === hot) - (a.hub || a === hot))) {
      const x = sx(n), y = sy(n), q = r(n) * Math.max(.8, Math.min(1.5, v.k)); c.globalAlpha = near && !near.has(n) ? .15 : 1
      if (n.hub) { c.fillStyle = C.surface; c.strokeStyle = C.accent; c.lineWidth = 2; c.beginPath(); c.arc(x, y, q, 0, 7); c.fill(); c.stroke(); c.fillStyle = C.accent; c.beginPath(); c.arc(x, y, q * .32, 0, 7); c.fill(); label(n.name, x, y + q + 15, C.ink, true) } else {
        c.fillStyle = C[n.v] || C.normal; shape(n, x, y, q)
        if (n === hot || v.k > 1.2 && (n.name || n.v === 'attack') || v.k > 2.4) label(named(n.name || n.id).data || T(n.name), x, y + q + 13, C.soft, n === hot)
      }
    }
    c.globalAlpha = 1
  }
  function run() { raf ||= requestAnimationFrame(t => { raf = 0; if (!cv.isConnected) return; if (heat > .02 && !still) step(); draw(t); if ((heat > .02 && !still) || sparks.length) run() }) }
  const hit = e => { const b = cv.getBoundingClientRect(), x = e.clientX - b.left, y = e.clientY - b.top; let best = null, bd = 16; for (const n of nodes) { const d = Math.hypot(sx(n) - x, sy(n) - y) - r(n) * .6; if (d < bd) { bd = d; best = n } } return best }
  let drag = null, moved = false
  const ptr = new Map()
  const zoomAt = (px, py, f) => { const k = Math.max(.25, Math.min(6, v.k * f)); v.x += (px - W / 2) * (1 / k - 1 / v.k); v.y += (py - H / 2) * (1 / k - 1 / v.k); v.k = k; run() }
  cv.addEventListener('wheel', e => { e.preventDefault(); const b = cv.getBoundingClientRect(); zoomAt(e.clientX - b.left, e.clientY - b.top, Math.exp(-e.deltaY * .0016)) }, { passive: false })
  cv.addEventListener('pointerdown', e => { ptr.set(e.pointerId, e); moved = false; drag = { n: hit(e), x: e.clientX, y: e.clientY }; if (e.pointerType === 'mouse') cv.setPointerCapture(e.pointerId) })
  cv.addEventListener('pointermove', e => {
    const o = ptr.get(e.pointerId)
    if (o && ptr.size === 2) { const z = [...ptr.values()].find(p => p.pointerId !== e.pointerId), b = cv.getBoundingClientRect(), d0 = Math.hypot(o.clientX - z.clientX, o.clientY - z.clientY), d1 = Math.hypot(e.clientX - z.clientX, e.clientY - z.clientY); moved = true; if (d0 > 5) zoomAt((e.clientX + z.clientX) / 2 - b.left, (e.clientY + z.clientY) / 2 - b.top, d1 / d0) } else if (o && drag) {
      if (Math.hypot(e.clientX - drag.x, e.clientY - drag.y) > 5) moved = true
      const dx = (e.clientX - o.clientX) / v.k, dy = (e.clientY - o.clientY) / v.k
      if (moved) { if (drag.n) { drag.n.fix = true; drag.n.x += dx; drag.n.y += dy; heat = Math.max(heat, .2) } else { v.x += dx; v.y += dy } run() }
    }
    if (o) { ptr.set(e.pointerId, e); return }
    const n = hit(e); if (n !== hot) { hot = n; run() }
    cv.style.cursor = n ? 'pointer' : 'grab'
    if (n) tipAt(e.clientX, e.clientY, h('b', {}, named(n.name || n.id)), h('span', { class: 'ln' }, n.hub ? `Maszyna, adresy: ${links.filter(l => l.a === n).length}` : [n.name && n.id, VERDICT[n.v], country(n.cc)].filter(Boolean).join(' · ')), n.hub ? null : h('span', { class: 'ln' }, `Zdarzenia: ${nf.format(n.n)}, ostatnie ${when(n.last)}`)); else tip.hidden = true
  })
  const up = e => { if (ptr.delete(e.pointerId) && drag && !moved && e.type === 'pointerup' && drag.n) { tip.hidden = true; drag.n.hub ? openAgent(drag.n.name) : openIP(drag.n.id) } if (drag?.n) drag.n.fix = false; if (!ptr.size) drag = null }
  cv.addEventListener('pointerup', up); cv.addEventListener('pointercancel', up)
  cv.addEventListener('pointerleave', () => { if (!ptr.size) { hot = null; tip.hidden = true; run() } })
  new ResizeObserver(() => { const w = cv.clientWidth, x = cv.clientHeight; if (!w || (w === W && x === H)) return; const first = !W; W = w; H = x; cv.width = W * devicePixelRatio; cv.height = H * devicePixelRatio; first ? fit() : run() }).observe(cv)
  const b = (n, t, f) => h('button', { type: 'button', class: 'icon-btn sm', 'aria-label': t, title: t, onclick: f }, icon(n))
  return {
    el: h('div', { class: 'stage' }, cv, h('div', { class: 'zoom' }, b('plus', 'Przybliż', () => zoomAt(W / 2, H / 2, 1.5)), b('minus', 'Oddal', () => zoomAt(W / 2, H / 2, 1 / 1.5)), b('fit', 'Pokaż wszystko', fit))),
    set, fly(e) { if (still || sparks.length > 60) return; const l = links.find(l => l.b.id === e.ip && l.a.name === e.agent); if (l) { sparks.push({ l, t: performance.now() }); run() } }
  }
}
