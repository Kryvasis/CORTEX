import { useEffect, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { stashDroppedFiles } from '../utils/dropStash'

const carriesFiles = event => Array.from(event.dataTransfer?.types || []).includes('Files')
const onFileInput = event => event.target instanceof HTMLInputElement && event.target.type === 'file'

export default function DropZone({ session }) {
  const [over, setOver] = useState(false)
  const navigate = useNavigate()
  useEffect(() => {
    let depth = 0
    const enter = event => { if (carriesFiles(event)) { depth += 1; setOver(true) } }
    const leave = event => { if (carriesFiles(event)) { depth = Math.max(0, depth - 1); if (!depth) setOver(false) } }
    const hover = event => { if (carriesFiles(event)) event.preventDefault() }
    const drop = event => {
      if (!carriesFiles(event)) return
      depth = 0
      setOver(false)
      if (onFileInput(event)) return
      event.preventDefault()
      const files = event.dataTransfer.files
      if (!files.length) return
      stashDroppedFiles(files)
      navigate(session ? `/upload?session=${encodeURIComponent(session)}` : '/upload')
    }
    window.addEventListener('dragenter', enter)
    window.addEventListener('dragleave', leave)
    window.addEventListener('dragover', hover)
    window.addEventListener('drop', drop)
    return () => {
      window.removeEventListener('dragenter', enter)
      window.removeEventListener('dragleave', leave)
      window.removeEventListener('dragover', hover)
      window.removeEventListener('drop', drop)
    }
  }, [navigate, session])
  if (!over) return null
  return <div className="dropzone" aria-hidden="true"><div><strong>Drop configuration files</strong><span>They are added to the upload form. Nothing is scanned until you confirm.</span></div></div>
}
