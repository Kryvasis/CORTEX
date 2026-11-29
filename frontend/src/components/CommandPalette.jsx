import { useEffect, useRef, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { rememberSession } from '../utils/activeSession'
import { filterCommands } from '../utils/lab'
import { VIEWS } from '../utils/views'

const PAGES = [['/dashboard', 'Overview'], ['/upload', 'Upload & collect'], ['/results', 'Results'], ['/training', 'Training'], ['/topology', 'Topology'], ['/assurance', 'Assurance'], ['/systems', 'Systems']]

export default function CommandPalette({ api, session }) {
  const [open, setOpen] = useState(false)
  const [query, setQuery] = useState('')
  const [cursor, setCursor] = useState(0)
  const [sessions, setSessions] = useState([])
  const [timeline, setTimeline] = useState(null)
  const inputRef = useRef(null)
  const returnRef = useRef(null)
  const navigate = useNavigate()

  useEffect(() => {
    function key(event) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        setOpen(value => !value)
      }
    }
    const show = () => setOpen(true)
    window.addEventListener('keydown', key)
    window.addEventListener('cortex:palette', show)
    return () => { window.removeEventListener('keydown', key); window.removeEventListener('cortex:palette', show) }
  }, [])

  useEffect(() => {
    if (!open) return undefined
    returnRef.current = document.activeElement
    setQuery(''); setCursor(0); setTimeline(null)
    inputRef.current?.focus()
    const controller = new AbortController()
    const read = url => fetch(url, { signal: controller.signal, cache: 'no-store' }).then(r => r.ok ? r.json() : null).catch(() => null)
    read(`${api}/sessions`).then(data => data && setSessions(data.sessions || []))
    if (session) read(`${api}/session/${encodeURIComponent(session)}/lab/timeline`).then(setTimeline)
    return () => { controller.abort(); returnRef.current?.focus?.() }
  }, [open, api, session])

  if (!open) return null
  const withSession = (path, extra = {}) => {
    const params = new URLSearchParams(extra)
    if (session) params.set('session', session)
    return params.size ? `${path}?${params}` : path
  }
  const go = to => () => navigate(to)
  const commands = [
    ...PAGES.map(([path, label]) => ({ group: 'Page', label, run: go(withSession(path)) })),
    ...VIEWS.map(view => ({ group: 'View', label: view.label, run: go(withSession(view.page, { tab: view.id })) })),
    { group: 'Action', label: 'Start judge autopilot', run: () => window.dispatchEvent(new CustomEvent('cortex:autopilot')) },
    ...(timeline?.devices || []).map(device => ({ group: 'Device', label: `X-ray ${device.device_id}`, run: go(withSession('/training', { tab: 'xray', device: device.device_id })) })),
    ...(timeline?.controls || []).map(control => ({ group: 'Control', label: `${control.id} ${control.description}`, run: go(withSession('/training', { tab: 'xray', control: control.id })) })),
    ...sessions.map(name => ({ group: 'Session', label: `Open ${name}`, run: () => rememberSession(name) })),
  ]
  const results = filterCommands(commands, query)
  const index = Math.min(cursor, Math.max(0, results.length - 1))
  const run = command => { setOpen(false); command.run() }

  function onKeyDown(event) {
    if (event.key === 'Escape') { event.preventDefault(); setOpen(false) }
    else if (event.key === 'ArrowDown') { event.preventDefault(); setCursor(results.length ? (index + 1) % results.length : 0) }
    else if (event.key === 'ArrowUp') { event.preventDefault(); setCursor(results.length ? (index - 1 + results.length) % results.length : 0) }
    else if (event.key === 'Enter') { event.preventDefault(); if (results[index]) run(results[index]) }
    else if (event.key === 'Tab') event.preventDefault()
  }

  return <div className="palette-backdrop" onMouseDown={event => { if (event.target === event.currentTarget) setOpen(false) }}>
    <div className="palette" role="dialog" aria-modal="true" aria-label="Command palette">
      <input ref={inputRef} value={query} onChange={event => { setQuery(event.target.value); setCursor(0) }} onKeyDown={onKeyDown} placeholder="Jump to a page, device, control or session" role="combobox" aria-expanded="true" aria-controls="palette-list" aria-activedescendant={results.length ? `palette-${index}` : undefined} />
      <ul id="palette-list" role="listbox">
        {results.map((command, i) => <li key={`${command.group}-${command.label}`} id={`palette-${i}`} role="option" aria-selected={i === index} onMouseEnter={() => setCursor(i)} onMouseDown={event => event.preventDefault()} onClick={() => run(command)}><span>{command.label}</span><small>{command.group}</small></li>)}
        {!results.length && <li className="palette-empty">Nothing matches.</li>}
      </ul>
    </div>
  </div>
}
