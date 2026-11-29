import { useEffect, useMemo, useRef, useState } from 'react'
import { computeBlastLayers } from '../../utils/blastLayers'
import { SEMANTIC_CODES, latestAssessment, verdictTone } from '../../utils/lab'
import DiffView from '../DiffView'
import Spinner from '../Spinner'
import RingStage from './RingStage'

const readable = value => String(value || 'not recorded').replaceAll('_', ' ')

export default function DefusePanel({ api, session, timeline, topology, device, toast }) {
  const record = timeline.devices.find(item => item.device_id === device)
  const verdicts = useMemo(() => latestAssessment(record)?.verdicts || {}, [record])
  const fixable = timeline.controls.filter(item => item.fixable && verdicts[item.id] === 'fail').map(item => item.id)
  const origins = Object.keys(verdicts).filter(code => verdicts[code] === 'fail' && topology?.blast_paths?.[device]?.[code]?.length)
  const [armed, setArmed] = useState([])
  const [result, setResult] = useState(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [view, setView] = useState('')
  const request = useRef(0)

  useEffect(() => { request.current += 1; setArmed([]); setResult(null); setError(''); setBusy(false); setView('') }, [session, device])

  async function predict(codes) {
    const id = ++request.current
    setArmed(codes); setError('')
    if (!codes.length) { setResult(null); setBusy(false); return }
    setBusy(true)
    try {
      const response = await fetch(`${api}/session/${encodeURIComponent(session)}/devices/${encodeURIComponent(device)}/lab/defuse`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ vcodes: codes }) })
      const data = await response.json()
      if (!response.ok) throw new Error(data.error || `Prediction failed (${response.status})`)
      if (request.current !== id) return
      setResult(data)
      toast('Prediction ready. Nothing was applied.', 'info')
    } catch (err) {
      if (request.current === id) { setError(err.message); setResult(null) }
    } finally {
      if (request.current === id) setBusy(false)
    }
  }

  if (!record) return <p className="lab-state">Choose a device to defuse.</p>
  const control = origins.includes(view) ? view : (origins.find(code => armed.includes(code)) || origins[0] || '')
  const layers = control && topology ? computeBlastLayers(topology, device, control) : null
  const after = result?.after || null
  const collapsed = Boolean(after && control && after[control] && after[control] !== 'fail')
  const passes = map => SEMANTIC_CODES.filter(code => map[code] === 'pass').length
  const fails = map => SEMANTIC_CODES.filter(code => map[code] === 'fail').length
  return <div className="defuse">
    <div className="defuse-controls">
      <h3>Fix switches</h3>
      {fixable.length === 0 && <p className="field-help">No failing check on this device has a patch template (templates cover V-003, V-006, V-013 and V-057).</p>}
      {fixable.map(code => <label key={code} className={`defuse-switch${armed.includes(code) ? ' is-on' : ''}`}>
        <input type="checkbox" role="switch" checked={armed.includes(code)} disabled={busy} onChange={() => predict(armed.includes(code) ? armed.filter(item => item !== code) : [...armed, code])} />
        <span className="defuse-track" aria-hidden="true" />
        <span><strong>{code}</strong><small>{timeline.controls.find(item => item.id === code)?.description}</small></span>
      </label>)}
      {fixable.length > 1 && <button type="button" className="btn-primary" disabled={busy} onClick={() => predict(fixable)}>Defuse all</button>}
      {busy && <p role="status"><Spinner size={14} /> Java is evaluating the patched copy…</p>}
      {error && <p role="alert" className="field-error">{error}</p>}
      {result && <div className="defuse-score">
        <span className="predicted-stamp">Predicted</span>
        <div><strong>{passes(result.before)} → {passes(result.after)}</strong><small>passing</small></div>
        <div><strong>{fails(result.before)} → {fails(result.after)}</strong><small>failing</small></div>
        <small>across the {SEMANTIC_CODES.length} config-checkable controls</small>
      </div>}
    </div>
    <div className="defuse-stage">
      {origins.length > 1 && <div className="lab-chips" role="group" aria-label="Blast origin">{origins.map(code => <button type="button" key={code} aria-pressed={control === code} onClick={() => setView(code)}>{code}</button>)}</div>}
      <RingStage layers={layers} collapsed={collapsed} label={`Blast rings for ${device} ${control}`} />
      {collapsed && <p role="status" className="defused-note">Predicted: {control} would no longer fail ({readable(after[control])}). Re-upload the corrected file to record it.</p>}
      {after && control && after[control] === 'fail' && <p role="status" className="field-help">{control} still fails with the selected fixes, so its rings stay.</p>}
    </div>
    <div className="defuse-board">
      {SEMANTIC_CODES.map(code => {
        const before = result?.before?.[code] || verdicts[code]
        const next = result?.after?.[code]
        const changed = next && next !== before
        return <div key={code} className={`defuse-cell is-${verdictTone(next || before)}${changed ? ' is-changed' : ''}`}><strong>{code}</strong><span>{changed ? `${readable(before)} → ${readable(next)}` : readable(next || before)}</span></div>
      })}
    </div>
    {result && <><p className="field-help defuse-wide">{result.basis}</p><div className="defuse-wide"><DiffView diff={result.diff} /></div></>}
  </div>
}
