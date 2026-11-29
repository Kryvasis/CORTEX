import { useEffect } from 'react'

/** Scroll to a section on a long page. Content above it can still be loading, so
 *  follow it briefly and stop as soon as the reader takes over. A null ref is
 *  idle; `request` changes to ask again. */
export function useScrollToSection(ref, request) {
  useEffect(() => {
    const target = ref?.current
    if (!target) return undefined
    const follow = () => target.scrollIntoView({ block: 'start' })
    const observer = new ResizeObserver(follow)
    observer.observe(target.parentElement)
    const inputs = ['wheel', 'touchstart', 'pointerdown', 'keydown']
    const stop = () => {
      observer.disconnect()
      inputs.forEach(name => window.removeEventListener(name, stop))
    }
    inputs.forEach(name => window.addEventListener(name, stop, { passive: true }))
    const timer = setTimeout(stop, 4000)
    return () => { clearTimeout(timer); stop() }
  }, [ref, request])
}
