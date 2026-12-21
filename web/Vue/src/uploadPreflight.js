export async function submitWithPreflight({ file, api, baseUrl, requestId, hashFile, signal, onPhase, onFileInfo, csrfToken, isCurrent = () => true }) {
  if (!csrfToken) throw new Error('请先登录后再检测样本')
  const endpoint = '/detect/account'
  const authHeaders = { 'X-CSRF-Token': csrfToken }
  onPhase('preparing')
  const sha256 = await hashFile(file, { signal, onProgress: percent => onPhase('preparing', percent), onFileInfo })
  if (!isCurrent()) throw new Error('登录状态已变更，请重新选择文件')
  onPhase('preflight')
  const preflight = await api.post(`${baseUrl}${endpoint}/preflight`, {
    sha256, filename: file.name, file_size: file.size
  }, { headers: { ...authHeaders, 'X-Detection-ID': requestId }, signal, timeout: 20000 })
  if (preflight.data?.upload_required === false) return preflight
  if (!isCurrent()) throw new Error('登录状态已变更，请重新选择文件')
  if (preflight.data?.upload_required !== true || preflight.data.sha256 !== sha256) {
    throw new Error('样本库查询响应异常，请稍后重试')
  }
  onPhase('uploading')
  const formData = new FormData()
  formData.append('file', file)
  return api.post(`${baseUrl}${endpoint}`, formData, {
    headers: { ...authHeaders, 'X-Detection-ID': requestId, 'X-Expected-SHA256': sha256 }, signal
  })
}
