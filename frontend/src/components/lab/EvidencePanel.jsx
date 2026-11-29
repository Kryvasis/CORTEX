import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { validSession } from '../../utils/activeSession'
import { useLabData } from '../../utils/useLabData'
import { VIEWS } from '../../utils/views'
import CityPanel from './CityPanel'
import DefusePanel from './DefusePanel'
import FogPanel from './FogPanel'
import LabState from './LabState'
import ReplayPanel from './ReplayPanel'
import TimePanel from './TimePanel'
import XrayPanel from './XrayPanel'

const DEVICE_VIEWS = new Set(['xray', 'defuse', 'replay'])
const TOPOLOGY_VIEWS = new Set(['defuse', 'replay', 'city'])

/** One evidence view for the session named in the URL. */
export default function EvidencePanel({ api, toast, view, topologyData = null }) {
  const [params, setParams] = useSearchParams()
  const navigate = useNavigate()
  const session = validSession(params.get('session')) ? params.get('session') : ''
  const root = session ? `${api}/session/${encodeURIComponent(session)}` : ''
  const timeline = useLabData(session ? `${root}/lab/timeline` : null)
  // A page that already loaded the topology passes it in to avoid refetching.
  const fetched = useLabData(session && TOPOLOGY_VIEWS.has(view) && !topologyData ? `${root}/topology` : null)
  const topology = topologyData ? { data: topologyData } : fetched
  const devices = timeline.data?.devices || []
  const failing = devices.find(item => Object.values(item.assessments.at(-1)?.verdicts || {}).includes('fail'))
  const requested = params.get('device')
  const device = devices.some(item => item.device_id === requested) ? requested : (failing || devices[0])?.device_id || ''
  const current = VIEWS.find(item => item.id === view)

  function choose(id) {
    const next = new URLSearchParams(params)
    next.set('device', id)
    next.delete('control')
    next.delete('tab')
    setParams(next, { replace: true })
  }
  function inspect(id, control = '') {
    const next = new URLSearchParams({ session, tab: 'xray', device: id })
    if (control) next.set('control', control)
    navigate(`/training?${next}`)
  }

  function panel() {
    const data = timeline.data
    if (!data) return <LabState loading={timeline.loading} error={timeline.error} reload={timeline.reload} />
    if (view === 'xray') return <XrayPanel api={api} session={session} device={device} control={params.get('control') || ''} />
    if (view === 'fog') return <FogPanel timeline={data} onInspect={inspect} />
    if (view === 'time') return <TimePanel timeline={data} onInspect={inspect} />
    if (!topology.data) return <LabState loading={topology.loading} error={topology.error} reload={topology.reload} />
    if (view === 'defuse') return <DefusePanel api={api} session={session} timeline={data} topology={topology.data} device={device} toast={toast} />
    if (view === 'replay') return <ReplayPanel topology={topology.data} device={device} />
    return <CityPanel timeline={data} topology={topology.data} onInspect={inspect} />
  }

  if (!session) return <div className="empty-state card"><h2>No session open</h2><p>Load a saved session, or collect a configuration first.</p><Link className="btn-secondary" to="/upload">Upload & collect</Link></div>
  return <section className="lab card lab-panel" aria-labelledby={`lab-panel-${view}`}>
    <div className="section-heading section-heading-compact">
      <div><h2 id={`lab-panel-${view}`}>{current.label}</h2><p>{current.blurb}</p></div>
      {DEVICE_VIEWS.has(view) && devices.length > 0 && <label className="lab-device">Device<select value={device} onChange={event => choose(event.target.value)}>{devices.map(item => <option key={item.device_id} value={item.device_id}>{item.device_id}</option>)}</select></label>}
    </div>
    {panel()}
  </section>
}
