import { latestAssessment, verdictTone } from '../../utils/lab'

export default function FogPanel({ timeline, onInspect }) {
  const rows = timeline.devices.map(device => ({ id: device.device_id, verdicts: latestAssessment(device)?.verdicts || {} }))
  const cells = rows.length * timeline.controls.length
  const proven = rows.reduce((sum, row) => sum + timeline.controls.filter(control => ['pass', 'fail'].includes(row.verdicts[control.id])).length, 0)
  if (!cells) return <p className="lab-state">No devices recorded yet.</p>
  return <div className="fog">
    <p className="fog-headline"><strong>{Math.round((proven / cells) * 100)}%</strong> of this map is lit. {cells - proven} of {cells} cells are unproven, and unproven is not a pass.</p>
    <div className="fog-scroll" tabIndex={0} role="region" aria-label="Evidence coverage by device and control">
      <table className="fog-table">
        <thead><tr><th scope="col">Device</th>{timeline.controls.map(control => <th scope="col" key={control.id} title={control.description}><span>{control.id}</span></th>)}</tr></thead>
        <tbody>{rows.map((row, r) => <tr key={row.id}><th scope="row">{row.id}</th>{timeline.controls.map((control, c) => {
          const verdict = row.verdicts[control.id]
          const tone = verdictTone(verdict)
          const text = `${row.id} ${control.id}: ${verdict ? verdict.replaceAll('_', ' ') : 'not recorded'}`
          return <td key={control.id}><button type="button" className={`fog-cell is-${tone}${control.config_checkable ? '' : ' is-deep'}`} style={{ animationDelay: `${(r + c) * 25}ms` }} title={`${text}. ${control.description}`} aria-label={text} onClick={() => onInspect(row.id, control.id)}>{tone === 'pass' ? '✓' : tone === 'fail' ? '✕' : ''}</button></td>
        })}</tr>)}</tbody>
      </table>
    </div>
    <div className="xray-legend"><span className="xray-key is-pass"><i />✓ proven pass</span><span className="xray-key is-fail"><i />✕ proven fail</span><span className="xray-key is-review"><i />fog: config text was inconclusive</span><span className="xray-key is-quiet"><i />deep fog: needs live or other evidence</span></div>
  </div>
}
