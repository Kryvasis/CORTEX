import { useEffect, useMemo, useState } from 'react'
import { computeBlastLayers } from '../../utils/blastLayers'
import { replaySteps } from '../../utils/lab'
import RingStage from './RingStage'

export default function ReplayPanel({ topology, device }) {
  const codes = Object.entries(topology?.blast_paths?.[device] || {}).filter(([code, paths]) => paths.length && (topology.nodes.find(n => n.device_id === device)?.failed_controls || []).includes(code)).map(([code]) => code)
  const [chosen, setChosen] = useState('')
  const control = codes.includes(chosen) ? chosen : (codes[0] || '')
  const layers = useMemo(() => control ? computeBlastLayers(topology, device, control) : null, [topology, device, control])
  const steps = useMemo(() => replaySteps(layers), [layers])
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)
  useEffect(() => { setStep(0); setPlaying(false) }, [steps])
  useEffect(() => {
    if (!playing) return undefined
    if (step >= steps.length - 1) { setPlaying(false); return undefined }
    const timer = setTimeout(() => setStep(value => value + 1), 1700)
    return () => clearTimeout(timer)
  }, [playing, step, steps.length])
  if (!codes.length) return <p className="lab-state">{device ? `${device} has no failing control with a recorded exposure path to replay.` : 'Choose a device to replay.'}</p>
  const index = Math.min(step, steps.length - 1)
  const visible = new Set(steps.slice(0, index + 1).map(item => item.key))
  const current = steps[index]
  return <div className="replay">
    <div className="assessment-toolbar">
      <label>Control<select value={control} onChange={event => setChosen(event.target.value)}>{codes.map(code => <option key={code} value={code}>{code}</option>)}</select></label>
      <button type="button" className="btn-primary" onClick={() => { if (!playing && index >= steps.length - 1) setStep(0); setPlaying(!playing) }}>{playing ? 'Pause' : 'Play attack path'}</button>
      <button type="button" className="btn-secondary" disabled={index === 0} onClick={() => { setPlaying(false); setStep(index - 1) }}>Back</button>
      <button type="button" className="btn-secondary" disabled={index >= steps.length - 1} onClick={() => { setPlaying(false); setStep(index + 1) }}>Next</button>
      <span>Hop {index + 1} of {steps.length}</span>
    </div>
    <p className="replay-caption" role="status" key={current?.key}>{current?.caption}</p>
    <RingStage layers={layers} visible={visible} active={current?.key} label={`Attack path replay for ${device} ${control}`} />
    <p className="field-help">Config-inferred from interface, ACL, subnet and neighbor statements. Not a live reachability proof and no traffic is sent.</p>
  </div>
}
