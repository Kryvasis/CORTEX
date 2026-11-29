import Spinner from '../Spinner'

export default function LabState({ loading, error, reload, empty }) {
  if (loading) return <p role="status" className="lab-state"><Spinner size={14} /> Reading recorded evidence…</p>
  if (error) return <div role="alert" className="lab-state"><p>{error}</p>{reload && <button type="button" className="btn-secondary" onClick={reload}>Retry</button>}</div>
  return empty ? <p className="lab-state">{empty}</p> : null
}
