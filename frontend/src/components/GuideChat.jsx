import { useCallback, useEffect, useRef, useState } from 'react'

const POLL_DELAY_MS = 1000
const POLL_ATTEMPTS = 30

const COPY = {
  noSession: 'Choose an assessment session first.',
  starting: 'Opening a read-only guide session…',
  chooseSession: 'Choose an assessment to start the guide.',
  unavailable: 'Cortex Guide is unavailable. Assessments, evidence and receipts still work.',
  queueFailed: 'Question was not queued. Try again.',
  expired: 'The guide session expired. Reconnecting…',
  replyUnavailable: 'The guide reply is temporarily unavailable. You can ask again.',
  noReply: 'No reply yet. You can ask again.',
}

function messageId() {
  const random = globalThis.crypto?.randomUUID?.() ||
    `${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 10)}`
  return `msg_${random}`
}

async function readJson(response) {
  const data = await response.json().catch(() => ({}))
  if (!response.ok) {
    const error = new Error(data.error || `HTTP ${response.status}`)
    error.status = response.status
    throw error
  }
  return data
}

export default function GuideChat({ api, session, toast }) {
  const [open, setOpen] = useState(false)
  const [starting, setStarting] = useState(false)
  const [ready, setReady] = useState(false)
  const [sending, setSending] = useState(false)
  const [waiting, setWaiting] = useState(false)
  const [error, setError] = useState('')
  const [draft, setDraft] = useState('')
  const [messages, setMessages] = useState([])
  const [provider, setProvider] = useState('')

  const launcherRef = useRef(null)
  const closeRef = useRef(null)
  const drawerRef = useRef(null)
  const draftRef = useRef(null)
  const transcriptRef = useRef(null)
  const aliveRef = useRef(true)
  const openRef = useRef(false)
  const sessionRef = useRef('')
  const lastSessionRef = useRef(session)
  const initControllerRef = useRef(null)
  const sendControllerRef = useRef(null)
  const pollControllerRef = useRef(null)
  const timerRef = useRef(null)
  const pollGenerationRef = useRef(0)

  const stopPolling = useCallback(() => {
    pollGenerationRef.current += 1
    window.clearTimeout(timerRef.current)
    timerRef.current = null
    pollControllerRef.current?.abort()
    pollControllerRef.current = null
    setWaiting(false)
  }, [])

  const stopAll = useCallback(() => {
    stopPolling()
    initControllerRef.current?.abort()
    initControllerRef.current = null
    sendControllerRef.current?.abort()
    sendControllerRef.current = null
  }, [stopPolling])

  useEffect(() => {
    aliveRef.current = true
    return () => {
      aliveRef.current = false
      stopAll()
    }
  }, [stopAll])

  const closeChat = useCallback((restoreFocus = true) => {
    const initialising = Boolean(initControllerRef.current)
    stopAll()
    if (initialising) {
      sessionRef.current = ''
      setStarting(false)
      setReady(false)
    }
    openRef.current = false
    setOpen(false)
    if (restoreFocus) window.requestAnimationFrame(() => launcherRef.current?.focus())
  }, [stopAll])

  const initialize = useCallback(async name => {
    stopAll()
    sessionRef.current = name
    setStarting(true)
    setReady(false)
    setError('')
    setMessages([])
    setDraft('')
    const controller = new AbortController()
    initControllerRef.current = controller
    try {
      const created = await readJson(await fetch(`${api}/assistant/session`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session: name }),
        signal: controller.signal,
        cache: 'no-store',
      }))
      if (!aliveRef.current || sessionRef.current !== name || initControllerRef.current !== controller) return
      setProvider(created.provider || '')
      setReady(true)
    } catch (err) {
      if (err.name !== 'AbortError' && aliveRef.current && sessionRef.current === name) {
        setError(COPY.unavailable)
      }
    } finally {
      if (initControllerRef.current === controller) initControllerRef.current = null
      if (aliveRef.current && sessionRef.current === name) setStarting(false)
    }
  }, [api, stopAll])

  const pollReply = useCallback(async (name, after, generation, attempt = 0) => {
    if (!aliveRef.current || !openRef.current || sessionRef.current !== name ||
        generation !== pollGenerationRef.current) return

    const controller = new AbortController()
    pollControllerRef.current = controller
    try {
      const data = await readJson(await fetch(
        `${api}/assistant/message?session=${encodeURIComponent(name)}&after=${encodeURIComponent(after)}`,
        { signal: controller.signal, cache: 'no-store' },
      ))
      if (!aliveRef.current || sessionRef.current !== name || generation !== pollGenerationRef.current) return
      const incoming = Array.isArray(data.messages)
        ? data.messages.filter(item => item && item.id && typeof item.text === 'string')
        : []
      if (incoming.length) {
        setMessages(previous => {
          const known = new Set(previous.map(item => item.id))
          return [...previous, ...incoming.filter(item => !known.has(item.id))]
        })
        setError('')
        setWaiting(false)
        return
      }
    } catch (err) {
      if (err.name === 'AbortError' || generation !== pollGenerationRef.current) return
      if (!aliveRef.current || sessionRef.current !== name) return
      if (err.status === 409) {
        sessionRef.current = ''
        setReady(false)
        setError(COPY.expired)
        initialize(name)
      } else {
        setError(COPY.replyUnavailable)
      }
      setWaiting(false)
      return
    } finally {
      if (pollControllerRef.current === controller) pollControllerRef.current = null
    }

    const active = aliveRef.current && openRef.current && sessionRef.current === name &&
      generation === pollGenerationRef.current
    if (active && attempt < POLL_ATTEMPTS) {
      timerRef.current = window.setTimeout(
        () => pollReply(name, after, generation, attempt + 1),
        POLL_DELAY_MS,
      )
    } else if (active) {
      setError(COPY.noReply)
      setWaiting(false)
    }
  }, [api, initialize])

  useEffect(() => {
    if (lastSessionRef.current === session) return
    lastSessionRef.current = session
    stopAll()
    sessionRef.current = ''
    setReady(false)
    setStarting(false)
    setSending(false)
    setWaiting(false)
    setMessages([])
    setDraft('')
    setError(openRef.current && !session ? COPY.noSession : '')
  }, [session, stopAll])

  useEffect(() => {
    if (!open || !session || sessionRef.current === session) return
    initialize(session)
  }, [open, session, initialize])

  useEffect(() => {
    if (!open) return undefined
    const focusTimer = window.requestAnimationFrame(() => closeRef.current?.focus())
    const onKeyDown = event => {
      if (event.key === 'Escape') {
        event.preventDefault()
        closeChat()
        return
      }
      if (event.key !== 'Tab') return
      const focusable = Array.from(drawerRef.current?.querySelectorAll(
        'button:not([disabled]), textarea:not([disabled]), [href], [tabindex]:not([tabindex="-1"])',
      ) || [])
      if (!focusable.length) return
      const first = focusable[0]
      const last = focusable[focusable.length - 1]
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault()
        last.focus()
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault()
        first.focus()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.cancelAnimationFrame(focusTimer)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [open, closeChat])

  useEffect(() => {
    const transcript = transcriptRef.current
    if (transcript) transcript.scrollTop = transcript.scrollHeight
  }, [messages, waiting])

  const openChat = () => {
    openRef.current = true
    setOpen(true)
    if (!session) setError(COPY.noSession)
  }

  const send = async event => {
    event.preventDefault()
    const text = draft.trim()
    if (!ready || sending || waiting || !text || !session) return

    const id = messageId()
    setSending(true)
    setError('')
    setDraft('')
    setMessages(previous => [...previous, { id, role: 'user', text }])

    const controller = new AbortController()
    sendControllerRef.current = controller
    try {
      await readJson(await fetch(`${api}/assistant/message`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ session, text, message_id: id }),
        signal: controller.signal,
        cache: 'no-store',
      }))
      if (!aliveRef.current || sessionRef.current !== session || sendControllerRef.current !== controller) return
      toast?.('Question sent to Cortex Guide', 'info')
      stopPolling()
      setWaiting(true)
      pollReply(session, id, pollGenerationRef.current, 0)
    } catch (err) {
      if (err.name !== 'AbortError' && aliveRef.current && sessionRef.current === session) {
        if (err.status === 409) {
          sessionRef.current = ''
          setReady(false)
          initialize(session)
        }
        setError(err.status === 409 ? COPY.expired : COPY.queueFailed)
        setDraft(text)
        setMessages(previous => previous.filter(item => item.id !== id))
      }
    } finally {
      if (sendControllerRef.current === controller) sendControllerRef.current = null
      if (aliveRef.current) setSending(false)
    }
  }

  const retry = () => {
    if (!session) {
      setError(COPY.noSession)
      return
    }
    initialize(session)
  }

  const busy = starting || sending || waiting

  return <>
    <button
      ref={launcherRef}
      type="button"
      className="guide-launcher"
      onClick={openChat}
      aria-expanded={open}
      aria-controls="guide-chat-drawer"
    >
      <svg viewBox="0 0 24 24" aria-hidden="true">
        <path d="M4 5.5h16v10H9l-5 3.5z" />
        <path d="M8 9h8M8 12h5" />
      </svg>
      <span className="guide-launcher-copy">
        <strong>Ask Cortex Guide</strong>
        <small>Read-only evidence explainer</small>
      </span>
    </button>

    {open && <aside
      ref={drawerRef}
      className="guide-drawer"
      id="guide-chat-drawer"
      role="dialog"
      aria-modal="false"
      aria-labelledby="guide-heading"
    >
      <header className="guide-head">
        <div className="guide-head-copy">
          <span className="guide-eyebrow">Advisory assistant</span>
          <h2 id="guide-heading">Cortex Guide</h2>
          <p>Explains the digest for <code>{session || 'no session'}</code>.</p>
        </div>
        <button
          ref={closeRef}
          type="button"
          className="guide-close"
          onClick={() => closeChat()}
          aria-label="Close Cortex Guide"
        >
          Close
        </button>
      </header>

      <p className="guide-notice">
        <strong>Advisory only.</strong> It explains recorded evidence and cannot change
        verdicts, scores, selection or consent.
        {provider === 'gemini' && ' Answers come from Google Gemini: your question, device names and recorded verdicts are sent to Google.'}
      </p>

      {error && <div id="guide-error" className="guide-error" role="alert">
        <span>{error}</span>
        {session && !starting && <button type="button" onClick={retry}>Retry</button>}
      </div>}

      {starting && <p className="guide-status" role="status">
        <span className="guide-pulse" aria-hidden="true" />{COPY.starting}
      </p>}
      {!starting && !ready && !error && <p className="guide-status">{COPY.chooseSession}</p>}

      <div className="guide-transcript" ref={transcriptRef} aria-live="polite" aria-busy={waiting}>
        {messages.length === 0 ? (
          <div className="guide-empty">
            <strong>No questions yet</strong>
            <p>Ask about recorded verdicts, devices, controls or finding reasons.</p>
          </div>
        ) : messages.map(item => (
          <article key={item.id} className={item.role === 'user' ? 'is-user' : 'is-guide'}>
            <strong>{item.role === 'user' ? 'You' : 'Cortex Guide'}</strong>
            <p>{item.text}</p>
          </article>
        ))}
        {waiting && <p className="guide-typing" role="status">Cortex Guide is preparing a reply…</p>}
      </div>

      <form className="guide-form" onSubmit={send}>
        <label htmlFor="guide-draft">Ask about recorded evidence</label>
        <textarea
          ref={draftRef}
          id="guide-draft"
          rows={3}
          maxLength={4000}
          value={draft}
          onChange={event => setDraft(event.target.value)}
          placeholder="For example: which checks are recorded as fail?"
          aria-describedby={`guide-count${error ? ' guide-error' : ''}`}
        />
        <div className="guide-form-foot">
          <span id="guide-count" className="guide-count">{draft.length}/4000</span>
          <button type="submit" className="btn-primary guide-send" disabled={!ready || busy || !draft.trim()}>
            {waiting ? 'Waiting for reply…' : sending ? 'Sending…' : 'Send question'}
          </button>
        </div>
      </form>
    </aside>}
  </>
}
