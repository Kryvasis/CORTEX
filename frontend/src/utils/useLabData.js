import { useCallback, useEffect, useState } from 'react'

/** Abortable JSON loader shared by the Lab views. A null url stays idle. */
export function useLabData(url) {
  const [state, setState] = useState({ url: null, data: null, error: '', loading: false })
  const [revision, setRevision] = useState(0)
  useEffect(() => {
    if (!url) { setState({ url: null, data: null, error: '', loading: false }); return undefined }
    const controller = new AbortController()
    let active = true
    setState(previous => ({ url, data: previous.url === url ? previous.data : null, error: '', loading: true }))
    fetch(url, { signal: controller.signal, cache: 'no-store' })
      .then(async response => {
        const data = await response.json().catch(() => ({}))
        if (!response.ok) throw new Error(data.error || `Unavailable (${response.status})`)
        if (active) setState({ url, data, error: '', loading: false })
      })
      .catch(error => { if (active && error.name !== 'AbortError') setState({ url, data: null, error: error.message, loading: false }) })
    return () => { active = false; controller.abort() }
  }, [url, revision])
  const reload = useCallback(() => setRevision(value => value + 1), [])
  // Never hand a previous url's data to a caller during the first render of a new url.
  return state.url === url ? { ...state, reload } : { data: null, error: '', loading: Boolean(url), reload }
}
