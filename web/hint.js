// Podpowiedź do pustego pola: Tab wpisuje szary tekst, drugi Tab idzie dalej.
// Tylko dla wartości, które pewnie są prawdziwe. Zwykły przykład zostaje placeholderem.
import { h, api, T } from './ui.js'

export const hints = () => api('hints').catch(() => ({}))
export function hinted(input, value) {
  if (!value || input.readOnly) return input
  const put = () => { input.value = value; input.dispatchEvent(new Event('input', { bubbles: true })); input.setSelectionRange?.(value.length, value.length) }
  input.placeholder = value
  input.setAttribute('aria-description', T('Tab wpisuje podpowiedź'))
  input.addEventListener('keydown', e => {
    if (e.key !== 'Tab' || e.shiftKey || e.ctrlKey || e.altKey || e.metaKey || e.isComposing || input.value) return
    e.preventDefault(); put()
  })
  return h('span', { class: 'hintbox' }, input, h('button', { type: 'button', tabindex: -1, 'aria-hidden': 'true', onclick: e => { e.preventDefault(); put(); input.focus({ preventScroll: true }) } }, matchMedia('(pointer:coarse)').matches ? 'Wstaw' : 'Tab: wstaw'))
}
