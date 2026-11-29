import SceneHeader from '../components/SceneHeader'
import DashboardView from './DashboardView'
import SessionDevicesView from './SessionDevicesView'

export default function SystemsView({ api, toast }) {
  return <div>
    <SceneHeader title="Systems" description="Devices in the selected assessment, followed by local service health and saved sessions." />
    <section className="systems-section" aria-labelledby="systems-devices">
      <h2 id="systems-devices">Session devices</h2>
      <SessionDevicesView api={api} toast={toast} />
    </section>
    <section className="systems-section" aria-labelledby="systems-health">
      <h2 id="systems-health">System status</h2>
      <DashboardView api={api} toast={toast} />
    </section>
  </div>
}
