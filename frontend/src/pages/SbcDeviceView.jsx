import { useCallback, useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import SceneHeader from '../components/SceneHeader'
import Spinner from '../components/Spinner'

const STATE_LABELS = {
  IDLE: 'Idle',
  CONSENT_PENDING: 'Consent pending',
  SCANNING: 'Scanning',
  CANDIDATES_READY: 'Candidates ready',
  AWAITING_SELECTION: 'Awaiting selection',
  TRANSFERRING: 'Transferring',
  INGESTING: 'Ingesting',
  GRAPH_BUILDING: 'Building graph',
  COMPLETE: 'Complete',
  PARTIAL: 'Partial',
  CANCELLED: 'Cancelled',
  ERROR: 'Error',
  EXPIRED: 'Expired',
}

function stateLabel(value) {
  return STATE_LABELS[value] || String(value || 'unknown').replaceAll('_', ' ')
}

function badgeClass(value) {
  if (value === 'flagged' || value === 'blocked' || value === 'error') return 'badge-fail'
  if (value === 'review' || value === 'partial' || value === 'expired') return 'badge-review'
  if (value === 'clean' || value === 'complete') return 'badge-pass'
  return ''
}

function utcTime(value) {
  if (!value) return 'Not recorded'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return 'Not recorded'
  return `${date.toISOString().slice(0, 19).replace('T', ' ')}Z`
}

function consentExpired(record) {
  if (!record?.expires_at) return false
  const expires = Date.parse(record.expires_at)
  return Number.isFinite(expires) && expires < Date.now()
}

function prettyBytes(value) {
  if (!Number.isFinite(value)) return '—'
  if (value < 1024) return `${value} B`
  if (value < 1024 * 1024) return `${(value / 1024).toFixed(1)} KiB`
  return `${(value / (1024 * 1024)).toFixed(1)} MiB`
}

function Counts({ counts }) {
  if (!counts || typeof counts !== 'object') return null
  return <dl className="sbc-counts">
    <div><dt>Total</dt><dd>{counts.total ?? '—'}</dd></div>
    <div><dt>Blocked</dt><dd>{counts.blocked ?? '—'}</dd></div>
    <div><dt>Flagged</dt><dd>{counts.flagged ?? '—'}</dd></div>
    <div><dt>Review</dt><dd>{counts.review ?? '—'}</dd></div>
    <div><dt>Clean</dt><dd>{counts.clean ?? '—'}</dd></div>
  </dl>
}

function CandidateLedger({ record }) {
  const manifest = record?.candidates
  const files = Array.isArray(manifest?.files) ? manifest.files : []
  if (!files.length) {
    return <p className="sbc-empty-inline">No redacted candidate list has been published for this scan.</p>
  }
  return <div className="table-wrap" tabIndex={0} role="region" aria-label={`Redacted SBC candidates for ${record.device_id}`}>
    <table className="sbc-candidate-table">
      <caption className="sr-only">Redacted configuration candidates reported by the SBC</caption>
      <thead><tr>
        <th scope="col">File</th>
        <th scope="col">Screen</th>
        <th scope="col">Vendor hint</th>
        <th scope="col">Size</th>
        <th scope="col">Redacted flags</th>
        <th scope="col">SHA-256</th>
        <th scope="col">Suggested ID</th>
      </tr></thead>
      <tbody>{files.map(file => <tr key={file.file_id}>
        <td><strong>{file.relative_path}</strong><small>{file.file_id}</small></td>
        <td><span className={`badge ${badgeClass(file.classification)}`}>{file.classification}</span></td>
        <td>{file.vendor_hint || 'unknown'}</td>
        <td>{prettyBytes(file.bytes)}</td>
        <td>
          {Array.isArray(file.flags) && file.flags.length
            ? <ul className="sbc-flags">{file.flags.map(flag => <li key={`${flag.rule_id}-${flag.line_hint || 0}-${flag.token_class || ''}`}>
              <span className="sbc-flag-id">{flag.rule_id}</span>
              <span>{flag.severity || 'info'}</span>
              <span>line {flag.line_hint ?? '—'}</span>
              <span>{flag.token_class || 'no token class'}</span>
              {Array.isArray(flag.v_code_hint) && flag.v_code_hint.length > 0 && <span>hint: {flag.v_code_hint.join(', ')}</span>}
            </li>)}</ul>
            : <span className="sbc-muted">No first-pass flags</span>}
        </td>
        <td><code>{String(file.sha256 || '').slice(0, 16) || 'not available'}</code></td>
        <td><code>{file.suggested_device_id}</code></td>
      </tr>)}</tbody>
    </table>
  </div>
}

function DeviceCard({ record }) {
  const selection = record?.selection
  const expired = consentExpired(record)
  return <details className="sbc-device-card">
    <summary>
      <span className="sbc-device-id">{record.device_id}</span>
      <span className={`badge ${badgeClass(record.state)}`}>{stateLabel(record.state)}</span>
      <small>Updated {utcTime(record.updated_at)}</small>
    </summary>

    <div className="sbc-device-body">
      <div className="sbc-device-meta">
        <div><span>Scan</span><code>{record.scan_id || '—'}</code></div>
        <div><span>Consent</span><code>{record.consent_id || '—'}</code></div>
        <div><span>Consent expires</span><code>{utcTime(record.expires_at)}</code></div>
      </div>
      {expired && <p className="sbc-notice">This consent has expired. Start a new consent and scan on the SBC; no renewal is performed here.</p>}

      <Counts counts={record.counts} />

      <div className="sbc-subhead">
        <h3>Redacted candidates</h3>
        <p>Line numbers and token classes only. No configuration text is transferred by this view.</p>
      </div>
      <CandidateLedger record={record} />

      {selection && <div className="sbc-selection">
        <h3>Operator selection</h3>
        <p>Bundle <code>{selection.bundle_id}</code> was published for scan <code>{selection.scan_id}</code>. The browser cannot change this selection.</p>
        <ul className="sbc-selection-list">{Array.isArray(selection.selected_file_ids)
          ? selection.selected_file_ids.map(id => <li key={id}><code>{id}</code></li>)
          : <li>No file IDs recorded</li>}</ul>
      </div>}
    </div>
  </details>
}

export default function SbcDeviceView({ api, toast, session }) {
  const [devices, setDevices] = useState([])
  const [loading, setLoading] = useState(false)
  const [loaded, setLoaded] = useState(false)
  const [error, setError] = useState('')
  const [graph, setGraph] = useState(null)
  const [graphLoading, setGraphLoading] = useState(false)
  const [graphError, setGraphError] = useState('')
  const statusController = useRef(null)

  const loadStatus = useCallback(async () => {
    statusController.current?.abort()
    const controller = new AbortController()
    statusController.current = controller
    setLoading(true)
    setError('')
    try {
      const response = await fetch(`${api}/sbc/status`, { signal: controller.signal, cache: 'no-store' })
      const raw = await response.text()
      let data = {}
      try { data = raw ? JSON.parse(raw) : {} } catch { data = {} }
      if (!response.ok) throw new Error(data.error || `SBC status returned HTTP ${response.status}`)
      setDevices(Array.isArray(data.devices) ? data.devices : [])
      setLoaded(true)
    } catch (err) {
      if (err.name !== 'AbortError') {
        setError('Published SBC scan state is unavailable. The SBC feature may be disabled or the bridge may still be starting.')
      }
    } finally {
      if (!controller.signal.aborted) setLoading(false)
    }
  }, [api])

  useEffect(() => {
    loadStatus()
    return () => statusController.current?.abort()
  }, [loadStatus])

  useEffect(() => {
    setGraph(null)
    setGraphError('')
  }, [session])

  async function loadGraph(format) {
    if (!session || graphLoading) return
    setGraphLoading(true)
    setGraphError('')
    try {
      const response = await fetch(
        `${api}/session/${encodeURIComponent(session)}/evidence-graph?format=${format}`,
        { cache: 'no-store' },
      )
      const raw = await response.text()
      if (!response.ok) {
        let message = `Graph returned HTTP ${response.status}`
        try {
          const data = JSON.parse(raw)
          message = data.error || message
        } catch { /* keep the generic status message */ }
        throw new Error(message)
      }
      const payload = format === 'json' ? JSON.parse(raw) : raw
      const hash = response.headers.get('X-Cortex-Graph-Sha256') || payload?.graph_sha256 || ''
      setGraph({ format, payload, hash })
      toast?.('Derived evidence graph loaded', 'info')
    } catch (err) {
      setGraphError('The derived graph is unavailable for this assessment. Findings and signed receipts are unchanged.')
    } finally {
      setGraphLoading(false)
    }
  }

  const graphIsJson = graph?.format === 'json'
  const graphSummary = graphIsJson ? graph.payload : null
  const graphPreview = typeof graph?.payload === 'string' ? graph.payload.slice(0, 1200) : ''

  return <div className="sbc-view">
    <SceneHeader
      title="Debian SBC device"
      description="Review only the redacted scan state published by a consented Debian-based SBC. Device screening is advisory; the existing Java engine still decides every verdict."
    />

    <p className="sbc-claim"><strong>SBC proposes. Human selects. Java decides.</strong> The device never uploads on its own and never assigns a pass, fail or manual-review outcome.</p>

    <div className="sbc-intro-grid">
      <section className="card sbc-workflow" aria-labelledby="sbc-workflow-heading">
        <h2 id="sbc-workflow-heading">Operator workflow</h2>
        <ol className="sbc-steps">
          <li><span>Pair on the device</span><p>The SBC displays a six-digit code. The host relay carries the device token over mTLS; this page never handles it.</p></li>
          <li><span>Grant expiring consent</span><p>Choose one allowlisted local root or one commit-pinned GitHub repository. Consent lasts 300 seconds and cannot be renewed here.</p></li>
          <li><span>Review redacted candidates</span><p>PF-001–PF-010 flags show rule IDs, line numbers and token classes only. A flag is a hint, not a verdict.</p></li>
          <li><span>Confirm on the SBC</span><p>Only operator-selected files are transferred. Blocked and unselected files stay on the device.</p></li>
          <li><span>Read authoritative results</span><p>Java evaluates each selected configuration. The derived graph and local receipt are read-only views afterwards.</p></li>
        </ol>
      </section>

      <section className="card sbc-state-panel" aria-labelledby="sbc-state-heading">
        <div className="section-heading">
          <div>
            <h2 id="sbc-state-heading">Published scan state</h2>
            <p>Read once from the loopback bridge. No background scan is started by opening this page.</p>
          </div>
          <button type="button" className="btn-secondary" onClick={loadStatus} disabled={loading}>
            {loading ? <><Spinner size={14} /> Refreshing…</> : 'Refresh state'}
          </button>
        </div>
        {error && <p className="field-error" role="alert">{error}</p>}
        {!loaded && !error && <p className="field-help" role="status"><Spinner size={16} /> Loading published SBC state…</p>}
        {loaded && !error && !devices.length && <div className="sbc-empty">
          <h3>No SBC scan state published</h3>
          <p>Pair an authorized Debian SBC, grant consent and publish its candidate list from the device. This page updates when you refresh.</p>
        </div>}
        {loaded && !error && devices.length > 0 && <div className="sbc-device-list">
          {devices.map(record => <DeviceCard key={record.device_id} record={record} />)}
        </div>}
      </section>
    </div>

    <div className="sbc-lower-grid">
      <section className="card sbc-graph-panel" aria-labelledby="sbc-graph-heading">
        <h2 id="sbc-graph-heading">Derived evidence graph</h2>
        <p>A read-only view built after ingestion from recorded artifacts. It is not hash-chained, not covered by the receipt and not a compliance certification.</p>
        {!session && <p className="field-help">Choose an assessment session to inspect its graph.</p>}
        {session && <>
          <div className="sbc-graph-actions" role="group" aria-label="Graph export format">
            {['json', 'mermaid', 'dot'].map(format => <button
              key={format}
              type="button"
              className={graph?.format === format ? 'btn-primary' : 'btn-secondary'}
              aria-pressed={graph?.format === format}
              onClick={() => loadGraph(format)}
              disabled={graphLoading}
            >{format === 'json' ? 'JSON view' : `${format} text`}</button>)}
          </div>
          <p className="sbc-graph-session">Assessment <code>{session}</code></p>
          {graphLoading && <p className="field-help" role="status"><Spinner size={14} /> Building derived view…</p>}
          {graphError && <p className="field-error" role="alert">{graphError}</p>}
          {graph && <div className="sbc-graph-summary">
            <dl>
              <div><dt>Schema</dt><dd><code>{graphSummary?.schema || 'cortex.evidence-graph.v1'}</code></dd></div>
              <div><dt>Nodes</dt><dd>{graphSummary?.nodes?.length ?? '—'}</dd></div>
              <div><dt>Edges</dt><dd>{graphSummary?.edges?.length ?? '—'}</dd></div>
              <div><dt>Graph SHA-256</dt><dd><code>{graph.hash || '—'}</code></dd></div>
            </dl>
            {graphPreview && <pre>{graphPreview}{graph.payload.length > 1200 ? '\n… truncated preview' : ''}</pre>}
            {graphSummary?.claim_boundary && <p className="field-help">{graphSummary.claim_boundary}</p>}
          </div>}
          <Link className="sbc-results-link" to={`/results?session=${encodeURIComponent(session)}`}>Open recorded results →</Link>
        </>}
      </section>

      <section className="card sbc-boundary" aria-labelledby="sbc-boundary-heading">
        <h2 id="sbc-boundary-heading">What this page does not do</h2>
        <ul>
          <li>It does not pair, authorize or revoke a device.</li>
          <li>It does not select files or start an ingest.</li>
          <li>It does not show raw configuration text, credentials or tokens.</li>
          <li>It does not change verdicts, scores, consent or the evidence chain.</li>
          <li>It does not claim autonomous compliance proof or external anchoring.</li>
        </ul>
        <p className="field-help">Run the SBC agent and host relay to publish state. Keep this browser view read-only.</p>
      </section>
    </div>
  </div>
}
