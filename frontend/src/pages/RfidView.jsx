import { useEffect, useRef, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import SceneHeader from '../components/SceneHeader'
import Spinner from '../components/Spinner'
import { rememberSession, sessionSearch, validSession } from '../utils/activeSession'

const HEX_RE = /^[0-9a-fA-F]{64}$/
const UID_RE = /^[0-9a-fA-F]{4,32}$/
const normalizeUid = value => {
  const candidate = String(value || '').trim().replace(/[\s:_-]/g, '').toUpperCase()
  return UID_RE.test(candidate) ? candidate : ''
}
const normalizeHash = value => {
  const candidate = String(value || '').trim().toLowerCase().replace(/^sha256:/, '')
  return HEX_RE.test(candidate) ? candidate : ''
}

export default function RfidView({ api, toast }) {
  const [params] = useSearchParams()
  const [status, setStatus] = useState(null)
  const [statusError, setStatusError] = useState('')
  const [uid, setUid] = useState('')
  const [cardHash, setCardHash] = useState('')
  const [session, setSession] = useState(params.get('session') || 'rfid-scan')
  const [runTests, setRunTests] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const statusRef = useRef(null)
  const scanRef = useRef(null)

  useEffect(() => {
    const controller = new AbortController()
    statusRef.current = controller
    fetch(`${api}/rfid/status`, { signal: controller.signal })
      .then(async response => {
        const data = await response.json()
        if (!response.ok) throw new Error(data.error || 'RFID status unavailable')
        setStatus(data)
      })
      .catch(err => { if (err.name !== 'AbortError') setStatusError(err.message) })
    return () => controller.abort()
  }, [api])

  useEffect(() => () => scanRef.current?.abort(), [])

  async function scan(event) {
    event.preventDefault()
    if (busy) return
    const canonicalUid = normalizeUid(uid)
    const hash = normalizeHash(cardHash)
    if (!canonicalUid) {
      setError('Enter the card UID (4–32 hex characters, colons are fine).')
      return
    }
    if (!hash) {
      setError('Enter the 64-character SHA-256 digest derived from the UID on the SBC.')
      return
    }
    if (!validSession(session.trim())) {
      setError('Use 1–64 letters, numbers, hyphens or underscores for the session name.')
      return
    }
    scanRef.current?.abort()
    const controller = new AbortController()
    scanRef.current = controller
    const timeout = setTimeout(() => controller.abort(), runTests ? 900000 : 180000)
    setBusy(true); setError(''); setResult(null)
    try {
      const response = await fetch(`${api}/rfid/scan`, {
        method: 'POST',
        signal: controller.signal,
        headers: { 'Content-Type': 'application/json', 'X-Cortex-Operation': `rfid-${Date.now().toString(36)}` },
        body: JSON.stringify({
          uid: canonicalUid, hash, session: session.trim(), run_tests: runTests,
        }),
      })
      const data = await response.json()
      if (!response.ok && data.auth !== 1) {
        throw new Error(data.message || data.error || `RFID tap failed (${response.status})`)
      }
      setResult(data)
      if (data.auth === 1) {
        rememberSession(session.trim())
        toast(`auth=1 — ${data.reason === 'first_bind' ? 'hash bound' : 'hash matched'}; ${data.files_ingested} configurations assessed in ${data.session}`, 'success')
        const refresh = await fetch(`${api}/rfid/status`)
        if (refresh.ok) setStatus(await refresh.json())
      } else {
        toast(`auth=0 — ${data.reason}`, 'error')
      }
    } catch (err) {
      const message = err.name === 'AbortError' ? 'RFID tap timed out or was cancelled.' : err.message
      setError(message)
      toast(message, 'error')
    } finally {
      clearTimeout(timeout)
      setBusy(false)
    }
  }

  const resultBadgeClass = result?.auth === 0 ? 'badge-fail'
    : result?.status === 'partial' ? 'badge-review'
      : result?.status === 'failed' ? 'badge-fail' : 'badge-pass'

  return (
    <>
      <SceneHeader
        title="RFID gate"
        description="Present a provisioned card UID and the hash derived on the SBC. The first tap binds the hash to the UID; later taps must match. The server returns auth 1 or 0 to the reader and, on success, assesses every eligible file in the hardcoded input folder. This is a local flow control for a single-user tool, not user identity or multi-user authentication."
      />

      <div className="card">
        <h2 className="collect-section-title">Card tap<span>UID + SBC hash → bind or match → auth 0/1 → assessment.</span></h2>
        <form onSubmit={scan} noValidate className="rfid-form">
          <div className="form-group">
            <label htmlFor="rfid-uid">Card UID</label>
            <input
              id="rfid-uid"
              type="text"
              value={uid}
              onChange={event => { setUid(event.target.value); setError('') }}
              placeholder="UID read from the card"
              spellCheck="false"
            />
          </div>
          <div className="form-group">
            <label htmlFor="rfid-card-hash">SBC-derived hash</label>
            <input
              id="rfid-card-hash"
              type="text"
              value={cardHash}
              onChange={event => { setCardHash(event.target.value); setError('') }}
              placeholder="SHA-256 of the canonical UID"
              spellCheck="false"
              aria-invalid={Boolean(error)}
            />
            {status?.uid1 && status?.uid1_hash && (
              <button
                type="button"
                className="btn-secondary btn-small"
                onClick={() => { setUid(status.uid1); setCardHash(status.uid1_hash); setError('') }}
              >
                Fill UID1
              </button>
            )}
          </div>
          <div className="form-group">
            <label htmlFor="rfid-session">Session name</label>
            <input
              id="rfid-session"
              type="text"
              value={session}
              onChange={event => { setSession(event.target.value); setError('') }}
              placeholder="rfid-scan"
            />
          </div>
          <label className="rfid-option">
            <input type="checkbox" checked={runTests} onChange={event => setRunTests(event.target.checked)} />
            Also run live stat scripts (slow; requires reachable targets)
          </label>
          <div className="collect-actions">
            <button type="submit" className="btn-primary" disabled={busy}>
              {busy ? <><Spinner /> Tapping and assessing…</> : 'Tap card & run assessment'}
            </button>
          </div>
        </form>
        {error && <div className="field-error" role="alert">{error}</div>}
      </div>

      <div className="grid-2">
        <div className="card">
          <h2 className="collect-section-title">Hardcoded input<span>Read after auth 1.</span></h2>
          <p className="field-help"><code>{status?.input_dir || 'Loading…'}</code></p>
          {statusError && <div className="field-error" role="alert">{statusError}</div>}
          {status?.input_files?.length ? (
            <div className="table-wrap" tabIndex={0} role="region" aria-label="Hardcoded input files">
              <table><caption className="sr-only">Eligible files in the hardcoded input directory</caption>
                <thead><tr><th scope="col">File</th><th scope="col">Device ID</th><th scope="col">Bytes</th></tr></thead>
                <tbody>{status.input_files.map(file => (
                  <tr key={file.filename}><td><code>{file.filename}</code></td><td>{file.device_id}</td><td>{file.size_bytes}</td></tr>
                ))}</tbody>
              </table>
            </div>
          ) : <p className="field-help">No eligible configuration files were found.</p>}
        </div>

        <div className="card">
          <h2 className="collect-section-title">Gate state<span>Provisioned UIDs and current trigger flag.</span></h2>
          <p className="field-help">Provisioned: {status?.cards?.length ?? '—'} · bound: {status?.cards?.filter(card => card.bound).length ?? '—'}</p>
          {status?.cards?.length ? (
            <ul className="rfid-card-list">{status.cards.map(card => (
              <li key={card.uid}>
                <code>{card.uid}</code>
                <span className={`badge ${card.active ? (card.bound ? 'badge-pass' : 'badge-review') : 'badge-fail'}`}>
                  {card.active ? (card.bound ? 'bound' : 'unbound') : 'revoked'}
                </span>
                <span><code>{card.hash}</code></span>
                <span>{card.label || 'No label'}</span>
              </li>
            ))}</ul>
          ) : <p className="field-help">No UIDs are provisioned.</p>}
          <p className="field-help">
            Current flag: {status?.flag?.flag
              ? <strong className="rfid-flag"><code>{status.flag.flag}</code></strong>
              : <span className="status-neutral">locked — no authorized tap yet</span>}
          </p>
          {status?.flag?.flag && <p className="field-help">Session {status.flag.session} · {status.flag.status}</p>}
          <p className="field-help">Manage UIDs with <code>python -m bridge.rfid provision &lt;uid&gt;</code>.</p>
        </div>
      </div>

      {result && (
        <div className="card">
          <h2 className="collect-section-title">
            {result.auth === 1 ? 'Assessment triggered' : 'Card denied'}
            <span>auth={result.auth} · {result.reason}{result.flag ? ` · flag: ${result.flag}` : ''}</span>
          </h2>
          {result.auth === 0 ? (
            <p className="field-help">{result.message} No file was read or ingested.</p>
          ) : (
            <>
              <div className="results-grid">
                <div className="stat-card"><div className="stat-value">{result.files_discovered}</div><div className="stat-label">Input files</div></div>
                <div className="stat-card"><div className="stat-value" style={{ color: 'var(--green)' }}>{result.files_ingested}</div><div className="stat-label">Ingested</div></div>
                <div className="stat-card"><div className="stat-value" style={{ color: 'var(--red)' }}>{result.files_failed}</div><div className="stat-label">Failed to ingest</div></div>
                <div className="stat-card"><div className="stat-value">{result.tests_executed}</div><div className="stat-label">Live test runs completed{result.tests_skipped ? ` · ${result.tests_skipped} skipped` : ''}</div></div>
              </div>
              <p><span className={`badge ${resultBadgeClass}`}>{result.status}</span> <Link className="btn-secondary btn-small" to={`/results${sessionSearch('', result.session)}`}>View detailed results</Link></p>
              <div className="table-wrap" tabIndex={0} role="region" aria-label="RFID assessment devices">
                <table><caption className="sr-only">Devices assessed after the RFID tap</caption>
                  <thead><tr><th scope="col">File</th><th scope="col">Device</th><th scope="col">Vendor</th><th scope="col">Pass / Fail</th><th scope="col">Checks</th><th scope="col">Outcome</th></tr></thead>
                  <tbody>{result.devices.map(device => (
                    <tr key={device.device_id}>
                      <td><code>{device.filename}</code></td>
                      <td>{device.device_id}</td>
                      <td>{device.vendor || '—'}</td>
                      <td>{device.status === 'ingested' ? `${device.passed} / ${device.failed}` : '—'}</td>
                      <td>{device.total_checks ?? '—'}</td>
                      <td><span className={`badge ${device.status === 'ingested' ? 'badge-pass' : 'badge-fail'}`}>{device.status}</span>{device.error && <small className="table-detail">{device.error}</small>}</td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            </>
          )}
        </div>
      )}

      {status?.events?.length > 0 && (
        <div className="card">
          <h2 className="collect-section-title">Recent taps<span>Every HTTPS tap is recorded with its auth decision.</span></h2>
          <ul className="rfid-card-list">{status.events.slice(0, 6).map((event, index) => (
            <li key={`${event.created_at}-${index}`}>
              <code>{event.created_at}</code>
              <span className={`badge ${event.decision === 1 ? 'badge-pass' : 'badge-fail'}`}>auth={event.decision}</span>
              <span className="badge">{event.reason}</span>
              <span><code>{event.uid}</code>{event.session ? ` · ${event.session}` : ''}</span>
            </li>
          ))}</ul>
        </div>
      )}
    </>
  )
}
