// Tło ekranu logowania: wolno płynąca sieć punktów połączonych liniami.
import { h } from './ui.js'
export function backdrop() {
  const cv = h('canvas', { class: 'backdrop', 'aria-hidden': 'true' }), c = cv.getContext('2d'), still = matchMedia('(prefers-reduced-motion:reduce)').matches
  let P = [], W = 0, H = 0
  const col = getComputedStyle(document.documentElement).getPropertyValue('--accent').trim()
  const size = () => { W = innerWidth; H = innerHeight; cv.width = W * devicePixelRatio; cv.height = H * devicePixelRatio; P = Array.from({ length: Math.min(90, W * H / 15000 | 0) }, () => ({ x: Math.random() * W, y: Math.random() * H, a: (Math.random() - .5) * .22, b: (Math.random() - .5) * .22, r: Math.random() < .15 ? 2.6 : 1.4 })) }
  const draw = () => {
    if (!cv.isConnected) { removeEventListener('resize', size); return }
    c.setTransform(devicePixelRatio, 0, 0, devicePixelRatio, 0, 0); c.clearRect(0, 0, W, H); c.strokeStyle = c.fillStyle = col
    for (let i = 0; i < P.length; i++) { const p = P[i]; p.x = (p.x + p.a + W) % W; p.y = (p.y + p.b + H) % H; for (let j = i + 1; j < P.length; j++) { const q = P[j], d = Math.hypot(p.x - q.x, p.y - q.y); if (d < 150) { c.globalAlpha = (1 - d / 150) * .32; c.beginPath(); c.moveTo(p.x, p.y); c.lineTo(q.x, q.y); c.stroke() } } c.globalAlpha = .7; c.beginPath(); c.arc(p.x, p.y, p.r, 0, 7); c.fill() }
    if (!still) requestAnimationFrame(draw)
  }
  addEventListener('resize', size); size(); requestAnimationFrame(draw)
  return cv
}
