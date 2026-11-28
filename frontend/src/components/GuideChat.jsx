import { useCallback, useEffect, useRef, useState } from 'react'

const POLL_LIMIT = 30

function messageId() {
  const random = globalThis.crypto?.randomUUID?.() ||
    `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
  return `msg_${random}`
}

export default function GuideChat({ api, session, toast }) {
  const [open, setOpen] = useState(false)
  const [ready, setReady] = useState(false)
  const [starting, setStarting] = useState(false)
  const [sending, setSending] = useState(false)
  const [error, setError] = useState('')
  const [draft, setDraft] = useState('')
  const [messages, setMessages] = useState([])
  const launcherRef = useRef(null)
  const closeRef = useRef(null)
  const transcriptRef = useRef(null)
  const aliveRef = useRef(true)
  const openRef = useRef(false)
  const sessionRef = useRef('')
  const timerRef = useRef(null)
  const pollRef = useRef(null)

  const stopPolling = useCallback(() => {
    window.clearTimeout(timerRef.current)
    timerRef.current = null
    pollRef.current?.abort()
    pollRef.current = null
  }, [])

  useEffect(() => {
    aliveRef.current = true
    return () => {
      aliveRef.current = false
      stopPolling()
    }
  }, [stopPolling])

  const closeChat = useCallback((restoreFocus = true) => {
    stopPolling()
    openRef.current = false
    setOpen(false)
    if (restoreFocus) window.requestAnimationFrame(() => launcherRef.current?.focus())
  }, [stopPolling])

  useEffect(() => {
    if (!open) return undefined
    const focusTimer = window.requestAnimationFrame(() => closeRef.current?.focus())
    const onKeyDown = event => {
      if (event.key === 'Escape') closeChat()
    }
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.cancelAnimationFrame(focusTimer)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [open, closeChat])

  useEffect(() => {
    if (sessionRef.current && session !== sessionRef.current) {
      stopPolling()
      openRef.current = false
      sessionRef.current = ''
      setOpen(false)
      setReady(false)
      setMessages([])
      setError('')
    }
  }, [session, stopPolling])

  useEffect(() => {
    if (transcriptRef.current) transcriptRef.current.scrollTop = transcriptRef.current.scrollHeight
  }, [messages])

  const initialize = useCallback(async name => {
    setStarting(true)
    setReady(false)
    setError('')
    setMessages([])
    try {
      const response = await fetch(`${api}/assistant/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session: name }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.error || `Assistant session returned HTTP ${response.status}`)
      if (!aliveRef.current || sessionRef.current !== name) return
      setReady(true)
    } catch (err) {
      if (aliveRef.current) setError('Cortex Guide is unavailable. Assessments, evidence and receipts still work.')
    } finally {
      if (aliveRef.current) setStarting(false)
    }
  }, [api])

  const pollReply = useCallback(async (after, attempt = 0) => {
    if (!openRef.current || !aliveRef.current) return
    try {
      const response = await fetch(
        `${api}/assistant/message?session=${encodeURIComponent(session)}&after=${encodeURIComponent(after)}`,
        { signal: pollRef.current?.signal, cache: 'no-store' },
      )
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.error || `Guide reply returned HTTP ${response.status}`)
      const incoming = Array.isArray(data.messages) ? data.messages : []
      if (incoming.length) {
        setMessages(previous => [
          ...previous,
          ...incoming.filter(item => !previous.some(known => known.id === item.id)),
        ])
        setError('')
        return
      }
    } catch (err) {
      if (err.name !== 'AbortError' && aliveRef.current) {
        setError('The guide reply is temporarily unavailable. You can ask again.')
      }
      return
    }
    if (attempt < POLL_LIMIT && openRef.current) {
      timerRef.current = window.setTimeout(() => pollReply(after, attempt + 1), 1000)
    }
  }, [api, session])

  const openChat = () => {
    if (!session) {
      setError('Choose an assessment session first.')
    }
    if (!openRef.current) {
      openRef.current = true
      setOpen(true)
    }
    if (!session || sessionRef.current === session) return
    sessionRef.current = session
    initialize(session)
  }

  const send = async event => {
    event.preventDefault()
    const text = draft.trim()
    if (!ready || sending || !text) return
    const id = messageId()
    setSending(true)
    setError('')
    setDraft('')
    setMessages(previous => [...previous, { id, role: 'user', text }])
    try {
      const response = await fetch(`${api}/assistant/message`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session, text, message_id: id }),
      })
      const data = await response.json().catch(() => ({}))
      if (!response.ok) throw new Error(data.error || `Question returned HTTP ${response.status}`)
      toast?.('Question sent to Cortex Guide', 'info')
      stopPolling()
      pollRef.current = new AbortController()
      await pollReply(id, 0)
    } catch (err) {
      if (aliveRef.current) {
        setError(err.message || 'Question was not queued. Try again.')
        setDraft(text)
      }
    } finally {
      if (aliveRef.current) setSending(false)
    }
  }

  return <>
    <button
      ref={launcherRef}
      type="button"
      className="guide-launcher"
      onClick={openChat}
      aria-expanded={open}
      aria-controls="guide-chat-drawer"
    >
      Ask Cortex Guide
    </button>

    {open && <aside className="guide-drawer" id="guide-chat-drawer" aria-labelledby="guide-heading">
      <header className="guide-head">
        <div>
          <h2 id="guide-heading">Cortex Guide</h2>
          <p>Explains the digest for <code>{session || 'no session'}</code>.</p>
        </div>
        <button ref={closeRef} type="button" className="guide-close" onClick={() => closeChat()} aria-label="Close Cortex Guide">
          Close
        </button>
      </header>

      <p className="guide-notice">Advisory only. It cites recorded graph nodes and cannot change verdicts, scores, selection or consent.</p>
      {error && <p id="guide-error" className="field-error" role="alert">{error}</p>}
      {starting && <p className="field-help" role="status">Opening a read-only guide session…</p>}
      {!starting && !error && !ready && <p className="field-help">Choose an assessment to start the guide.</p>}

      <div className="guide-transcript" ref={transcriptRef} aria-live="polite">
        {messages.map(item => <article key={item.id} className={item.role === 'user' ? 'is-user' : 'is-guide'}>
          <strong>{item.role === 'user' ? 'You' : 'Cortex Guide'}</strong>
          <p>{item.text}</p>
        </article>)}
      </div>

      <form className="guide-form" onSubmit={send}>
        <label htmlFor="guide-draft">Ask about recorded evidence</label>
        <textarea
          id="guide-draft"
          rows={3}
          maxLength={4000}
          value={draft}
          onChange={event => setDraft(event.target.value)}
          placeholder="For example: which checks are recorded as fail?"
          aria-describedby={error ? 'guide-error' : undefined}
        />
        <button type="submit" className="btn-primary" disabled={!ready || sending || !draft.trim()}>
          {sending ? 'Waiting for reply…' : 'Send question'}
        </button>
      </form>
    </aside>}
  </>
}
