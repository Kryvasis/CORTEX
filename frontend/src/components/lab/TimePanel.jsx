import { useEffect, useMemo, useState } from 'react'
import { SEMANTIC_CODES, countVerdicts, timelineFrames, verdictTone } from '../../utils/lab'

export default function TimePanel({ timeline, onInspect }) {
  const frames = useMemo(() => timelineFrames(timeline.devices), [timeline])
  const [step, setStep] = useState(0)
  const [playing, setPlaying] = useState(false)
  useEffect(() => { setStep(Math.max(0, frames.length - 1)); setPlaying(false) }, [frames])
  useEffect(() => {
    if (!playing) return undefined
    if (step >= frames.length - 1) { setPlaying(false); return undefined }
    const timer = setTimeout(() => setStep(value => value + 1), 1400)
    return () => clearTimeout(timer)
  }, [playing, step, frames.length])
  if (!frames.length) return <p className="lab-state">No assessments recorded yet.</p>
  const frame = frames[Math.min(step, frames.length - 1)]
  return <div className="time">
    <div className="time-controls">
      <button type="button" className="btn-primary" disabled={frames.length < 2} onClick={() => { if (!playing && step >= frames.length - 1) setStep(0); setPlaying(!playing) }}>{playing ? 'Pause' : 'Play history'}</button>
      <input type="range" min="0" max={frames.length - 1} value={Math.min(step, frames.length - 1)} onChange={event => { setPlaying(false); setStep(Number(event.target.value)) }} aria-label="Assessment history" aria-valuetext={`Upload ${step + 1} of ${frames.length}`} />
      <span>Upload {Math.min(step, frames.length - 1) + 1} of {frames.length}</span>
    </div>
    <div className="time-event" role="status">
      <p><strong>{frame.device_id}</strong> assessed <time dateTime={frame.timestamp}>{frame.timestamp ? new Date(frame.timestamp).toLocaleString() : 'at an unrecorded time'}</time></p>
      <div className="lab-chips">{frame.first ? <span>First sighting</span> : frame.changes.length ? frame.changes.map(change => <span key={change.code} className={`time-change ${change.kind === 'resolved' ? 'is-good' : change.kind === 'newly failing' ? 'is-bad' : ''}`}>{change.code} {change.kind}</span>) : <span>No verdict changed</span>}</div>
    </div>
    <div className="time-grid">
      {timeline.devices.map(device => {
        const assessment = frame.state[device.device_id]
        const counts = countVerdicts(assessment?.verdicts)
        return <button type="button" key={device.device_id} className={`time-card${!assessment ? ' is-absent' : counts.fail ? ' is-fail' : ''}${frame.device_id === device.device_id ? ' is-now' : ''}`} disabled={!assessment} onClick={() => onInspect(device.device_id)}>
          <strong>{device.device_id}</strong>
          <span>{assessment ? `${counts.fail} fail · ${counts.pass} pass · ${counts.fog} unproven` : 'Not yet seen'}</span>
          <span className="time-dots" aria-hidden="true">{SEMANTIC_CODES.map(code => <i key={code} title={code} className={`is-${verdictTone(assessment?.verdicts[code])}`} />)}</span>
        </button>
      })}
    </div>
  </div>
}
