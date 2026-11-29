import { useEffect, useRef, useState } from 'react'
import { useLabData } from '../../utils/useLabData'
import LabState from './LabState'

const STATE_LABEL = { fail: 'proved a failure', pass: 'proved a pass', review: 'cited, undecided', unrecognized: 'not recognized', quiet: 'proved nothing' }

export default function XrayPanel({ api, session, device, control }) {
  const url = device ? `${api}/session/${encodeURIComponent(session)}/devices/${encodeURIComponent(device)}/lab/xray` : null
  const { data, error, loading, reload } = useLabData(url)
  const [focus, setFocus] = useState('')
  const [only, setOnly] = useState('')
  const listRef = useRef(null)

  useEffect(() => { setFocus(control || ''); setOnly('') }, [control, device])
  useEffect(() => {
    if (!data || !focus) return
    const finding = data.findings.find(item => item.code === focus)
    const line = finding?.lines[0]
    if (line) listRef.current?.querySelector(`[data-line="${line}"]`)?.scrollIntoView({ block: 'center', behavior: 'smooth' })
  }, [data, focus])

  if (!data) return <LabState loading={loading} error={error} reload={reload} empty="Choose a device to X-ray." />
  const totals = data.lines.reduce((sum, line) => ({ ...sum, [line.state]: (sum[line.state] || 0) + 1 }), {})
  const cited = data.findings.filter(item => item.lines.length)
  const uncited = data.findings.filter(item => !item.lines.length)
  return <div className="xray">
    <div className="xray-legend" role="group" aria-label="Filter lines by what they proved">
      {Object.entries(STATE_LABEL).map(([state, label]) => <button type="button" key={state} className={`xray-key is-${state}`} aria-pressed={only === state} onClick={() => setOnly(only === state ? '' : state)}><i />{totals[state] || 0} {label}</button>)}
    </div>
    {!data.config_matches_assessment && <p role="alert" className="assessment-notice">The stored file does not match the hash recorded for this assessment. Line highlights may not be accurate.</p>}
    <div className="xray-body">
      <ol className="xray-lines" ref={listRef} key={data.assessment_id} aria-label={`Configuration of ${data.device_id}`}>
        {data.lines.map((line, i) => {
          const focused = focus && line.marks.some(mark => mark.code === focus)
          const dim = (focus && !focused) || (only && line.state !== only)
          return <li key={line.n} data-line={line.n} className={`xray-line is-${line.state}${dim ? ' is-dim' : ''}${focused ? ' is-focus' : ''}`} style={{ animationDelay: `${Math.min(i * 14, 1600)}ms` }}>
            <span className="xray-no">{line.n}</span>
            <code>{line.text || ' '}</code>
            <span className="xray-marks">{line.marks.map((mark, j) => <button type="button" key={j} className={`xray-mark is-${mark.verdict}`} onClick={() => setFocus(mark.code)} title={`${mark.code}: ${String(mark.verdict).replaceAll('_', ' ')}`}>{mark.code}</button>)}</span>
          </li>
        })}
        <span className="xray-beam" aria-hidden="true" />
      </ol>
      <aside className="xray-findings" aria-label="Findings">
        <h3>Verdicts with source lines</h3>
        {cited.length === 0 && <p className="field-help">No verdict cites a numbered line.</p>}
        {cited.map(item => <button type="button" key={item.code} className={`xray-finding is-${item.verdict}`} aria-pressed={focus === item.code} onClick={() => setFocus(focus === item.code ? '' : item.code)}><strong>{item.code}</strong><span>{item.verdict.replaceAll('_', ' ')}</span><small>line {item.lines.join(', ')}</small></button>)}
        <details><summary>{uncited.length} checks cite no line</summary>{uncited.map(item => <p key={item.code}><code>{item.code}</code> {item.verdict.replaceAll('_', ' ')}{item.reason ? ` · ${item.reason.replaceAll('_', ' ')}` : ''}</p>)}</details>
      </aside>
    </div>
    <p className="field-help">{data.redaction_notice}{data.truncated ? ' Only the first 5000 lines are shown.' : ''}</p>
  </div>
}
