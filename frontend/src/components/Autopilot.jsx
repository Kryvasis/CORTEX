import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'

const STEPS = [
  { path: '/dashboard', title: 'The evidence', caption: 'Every device in scope, with passes, failures and unresolved checks kept apart.' },
  { path: '/training', tab: 'xray', title: 'Proof, line by line', caption: 'Each verdict points at the configuration lines that produced it.' },
  { path: '/topology', tab: 'replay', title: 'Why it matters', caption: 'Step through the exposure path inferred from configuration. Press Play.' },
  { path: '/topology', tab: 'defuse', title: 'Defuse it', caption: 'Flip a fix switch. Java predicts the outcome without applying anything.' },
  { path: '/training', tab: 'fog', title: 'Honest unknowns', caption: 'Dark cells are unproven. Cortex never counts them as passing.' },
  { path: '/results', tab: 'time', title: 'What changed', caption: 'Play back every upload and see which findings were resolved.' },
  { path: '/assurance', title: 'Sign it', caption: 'Issue a local signed receipt. No external ledger anchor is claimed.' },
]
const STEP_MS = 20000

export default function Autopilot({ session, toast }) {
  const [step, setStep] = useState(-1)
  const [playing, setPlaying] = useState(false)
  const navigate = useNavigate()

  useEffect(() => {
    function start() {
      if (!session) { toast('Open a session before starting the autopilot.', 'info'); return }
      setStep(0); setPlaying(true)
    }
    window.addEventListener('cortex:autopilot', start)
    return () => window.removeEventListener('cortex:autopilot', start)
  }, [session, toast])

  useEffect(() => { setStep(-1); setPlaying(false) }, [session])

  useEffect(() => {
    if (step < 0) return
    const { path, tab } = STEPS[step]
    const params = new URLSearchParams({ session })
    if (tab) params.set('tab', tab)
    navigate(`${path}?${params}`)
    // Navigation follows the step only; session changes stop the tour above.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step])

  useEffect(() => {
    if (step < 0 || !playing) return undefined
    if (step >= STEPS.length - 1) { setPlaying(false); return undefined }
    const timer = setTimeout(() => setStep(value => value + 1), STEP_MS)
    return () => clearTimeout(timer)
  }, [step, playing])

  useEffect(() => {
    if (step < 0) return undefined
    const key = event => { if (event.key === 'Escape') { setStep(-1); setPlaying(false) } }
    window.addEventListener('keydown', key)
    return () => window.removeEventListener('keydown', key)
  }, [step])

  if (step < 0) return null
  const current = STEPS[step]
  const move = delta => { setPlaying(false); setStep(value => Math.min(STEPS.length - 1, Math.max(0, value + delta))) }
  return <aside className="autopilot" aria-label="Judge autopilot">
    {playing && <span className="autopilot-progress" key={step} style={{ animationDuration: `${STEP_MS}ms` }} />}
    <div role="status"><small>{step + 1} / {STEPS.length}</small><strong>{current.title}</strong><p>{current.caption}</p></div>
    <div className="autopilot-actions">
      <button type="button" className="btn-secondary" disabled={step === 0} onClick={() => move(-1)}>Back</button>
      <button type="button" className="btn-secondary" onClick={() => setPlaying(value => !value)} disabled={step >= STEPS.length - 1}>{playing ? 'Pause' : 'Auto'}</button>
      <button type="button" className="btn-primary" disabled={step >= STEPS.length - 1} onClick={() => move(1)}>Next</button>
      <button type="button" className="btn-secondary" onClick={() => { setStep(-1); setPlaying(false) }}>Exit</button>
    </div>
  </aside>
}
