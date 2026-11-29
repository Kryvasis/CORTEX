import { splitDiff } from '../utils/lab'

function Cell({ side, kind }) {
  if (!side) return <><span className="diff-no" /><code className="diff-empty" /></>
  return <><span className="diff-no">{side.n}</span><code className={`diff-code is-${kind}`}>{side.text || ' '}</code></>
}

export default function DiffView({ diff, label = 'Configuration patch' }) {
  const rows = splitDiff(diff)
  if (!rows.length) return <pre className="diff-raw">{diff}</pre>
  return <div className="diff-view" role="region" aria-label={label} tabIndex={0}>
    <div className="diff-head"><span>Before</span><span>After (proposed)</span></div>
    {rows.map((row, i) => row.kind === 'hunk'
      ? <div key={i} className="diff-hunk">{row.text}</div>
      : <div key={i} className="diff-row">
        <Cell side={row.left} kind={row.kind === 'same' ? 'same' : 'remove'} />
        <Cell side={row.right} kind={row.kind === 'same' ? 'same' : 'add'} />
      </div>)}
  </div>
}
