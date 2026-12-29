// Listy rozwijane w stylu panelu. Zostaje zwykły <select>, a my rysujemy tylko
// rozwinięcie, więc formularze i czytniki ekranu działają bez zmian.
// Na dotyk zostaje lista systemowa, bo łatwiej w nią trafić palcem.
import { h } from './ui.js'

let open = null
export const closeList = back => { if (!open) return; const { box, sel } = open; open = null; box.remove(); sel.removeAttribute('data-open'); if (back && sel.isConnected) sel.focus({ preventScroll: true }) }

function show(sel) {
  closeList()
  const opts = [...sel.options], pick = i => { closeList(true); if (i !== sel.selectedIndex) { sel.selectedIndex = i; sel.dispatchEvent(new Event('input', { bubbles: true })); sel.dispatchEvent(new Event('change', { bubbles: true })) } }
  const items = opts.map((o, i) => { const el = h('div', { class: 'opt', role: 'option', id: 'opt' + i, 'aria-selected': String(i === sel.selectedIndex), 'aria-disabled': o.disabled ? 'true' : null }); el.textContent = o.textContent; el.addEventListener('pointermove', () => at(i, false)); el.addEventListener('click', () => o.disabled || pick(i)); return el })
  const box = h('div', { class: 'pop drop', role: 'listbox', tabindex: -1 }); box.append(...items)
  const label = sel.getAttribute('aria-label') || sel.closest('label')?.firstChild?.textContent; if (label) box.setAttribute('aria-label', label.trim())
  let cur = -1, typed = '', timer
  const at = (i, scroll = true) => { if (i < 0 || i >= items.length) return; items[cur]?.classList.remove('on'); cur = i; items[i].classList.add('on'); box.setAttribute('aria-activedescendant', 'opt' + i); if (scroll) items[i].scrollIntoView({ block: 'nearest' }) }
  const step = d => { let i = cur + d; while (opts[i]?.disabled) i += d; at(i) }
  box.addEventListener('keydown', e => {
    const k = !(e.key === ' ' && typed) && { ArrowDown: () => step(1), ArrowUp: () => step(-1), Home: () => at(0), End: () => at(items.length - 1), PageDown: () => at(Math.min(items.length - 1, cur + 8)), PageUp: () => at(Math.max(0, cur - 8)), Enter: () => pick(cur), ' ': () => pick(cur), Escape: () => closeList(true), Tab: () => closeList(true) }[e.key]
    if (k) { if (e.key !== 'Tab') e.preventDefault(); e.stopPropagation(); k(); return }
    if (e.key.length !== 1 || e.ctrlKey || e.metaKey) return
    clearTimeout(timer); typed += e.key.toLowerCase(); timer = setTimeout(() => { typed = '' }, 700)
    const i = opts.findIndex(o => o.textContent.trim().toLowerCase().startsWith(typed)); if (i >= 0) at(i)
    e.stopPropagation(); e.preventDefault()
  })
  box.addEventListener('focusout', e => { if (!box.contains(e.relatedTarget)) closeList() })
  document.body.append(box)
  const r = sel.getBoundingClientRect(), below = innerHeight - r.bottom - 12, need = Math.min(box.scrollHeight + 2, 340), up = below < need && r.top > below
  box.style.minWidth = r.width + 'px'; box.style.maxHeight = Math.max(120, Math.min(340, up ? r.top - 12 : below)) + 'px'
  box.style.left = Math.max(8, r.left + box.offsetWidth > innerWidth - 8 ? r.right - box.offsetWidth : r.left) + 'px'
  box.style.top = (up ? r.top - box.offsetHeight - 4 : r.bottom + 4) + 'px'
  open = { box, sel }; sel.setAttribute('data-open', '')
  at(Math.max(0, sel.selectedIndex)); box.focus({ preventScroll: true })
}

export function styleLists() {
  const mine = e => e.target.closest?.('select:not([multiple]):not([size])')
  let touch = false
  addEventListener('pointerdown', e => { touch = e.pointerType === 'touch'; if (open && !open.box.contains(e.target) && !mine(e)) closeList() }, true)
  addEventListener('mousedown', e => {
    const sel = mine(e)
    if (!sel || touch || e.button || sel.disabled) return
    e.preventDefault()
    if (open?.sel === sel) closeList(true); else show(sel)
  }, true)
  addEventListener('keydown', e => {
    const sel = mine(e)
    if (!sel || sel.disabled || !['Enter', ' ', 'ArrowDown', 'ArrowUp'].includes(e.key)) return
    e.preventDefault(); show(sel)
  }, true)
  addEventListener('scroll', e => { if (open && !open.box.contains(e.target)) closeList() }, true)
  addEventListener('resize', () => closeList())
  addEventListener('hashchange', () => closeList())
}
