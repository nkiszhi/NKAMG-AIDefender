export async function readDroppedFiles(dataTransfer, { allowDirectories = false, maxFiles = 1 } = {}) {
  // Capture drag entries before the browser clears the event's data store.
  const items = Array.from(dataTransfer.items || []).filter(item => item.kind === 'file')
  const entries = items.map(item => item.webkitGetAsEntry?.() || item.getAsFile?.())
  const fallbackFiles = Array.from(dataTransfer.files || [])
  const files = []
  let hasDirectory = false
  let visited = 0

  async function collect(entry, parent = '', depth = 0) {
    if (!entry) throw new Error('无法读取拖入的文件，请使用选择文件按钮。')
    if (++visited > 1000 || depth > 32) throw new Error('文件夹层级或条目过多，请缩小选择范围。')
    const path = parent + entry.name
    if (entry.isDirectory) {
      if (!allowDirectories) throw new Error('文件夹上传需要高级用户或管理员权限。')
      hasDirectory = true
      const reader = entry.createReader()
      while (true) {
        const children = await new Promise((resolve, reject) => reader.readEntries(resolve, reject))
        if (!children.length) break
        for (const child of children) await collect(child, path + '/', depth + 1)
      }
      return
    }
    if (files.length >= maxFiles) throw new Error(`最多选择 ${maxFiles} 个文件，请缩小选择范围。`)
    const file = entry.isFile ? await new Promise((resolve, reject) => entry.file(resolve, reject)) : entry
    if (parent) Object.defineProperty(file, 'webkitRelativePath', { value: path, configurable: true })
    files.push(file)
  }

  for (const entry of entries.length ? entries : fallbackFiles) await collect(entry)
  if (!files.length) throw new Error('未读取到文件，请拖入文件或包含文件的文件夹。')
  return { files, hasDirectory }
}
