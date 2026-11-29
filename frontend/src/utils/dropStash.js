/** Hands files dropped anywhere in the workspace to the upload form. */
export const DROP_EVENT = 'cortex:files-dropped'

let stash = []

export function stashDroppedFiles(files) {
  stash = Array.from(files || [])
  window.dispatchEvent(new CustomEvent(DROP_EVENT))
}

export function takeDroppedFiles() {
  const files = stash
  stash = []
  return files
}
