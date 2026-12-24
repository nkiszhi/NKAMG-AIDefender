export async function submitWithPreflight({ file, api, baseUrl, requestId, hashFile, signal, onPhase, onFileInfo, csrfToken, forceModels = false, onEstimate = () => {}, isCurrent = () => true }) {
  const endpoint = csrfToken ? '/detect/account' : '/detect'
  const authHeaders = csrfToken ? { 'X-CSRF-Token': csrfToken } : {}
  onPhase('preparing')
  const sha256 = await hashFile(file, { signal, onProgress: percent => onPhase('preparing', percent), onFileInfo })
  if (!isCurrent()) throw new Error('登录状态已变更，请重新选择文件')
  onPhase('preflight')
  const preflight = await api.post(`${baseUrl}${endpoint}/preflight`, {
    sha256, filename: file.name, file_size: file.size, ...(forceModels ? { force_models: true } : {})
  }, { headers: { ...authHeaders, 'X-Detection-ID': requestId }, signal, timeout: 20000 })
  if (preflight.data?.upload_required === false) return preflight
  if (!isCurrent()) throw new Error('登录状态已变更，请重新选择文件')
  if (preflight.data?.upload_required !== true || preflight.data.sha256 !== sha256) {
    throw new Error('样本库查询响应异常，请稍后重试')
  }
  onEstimate(preflight.data?.duration_estimate)
  onPhase('uploading')
  const formData = new FormData()
  formData.append('file', file)
  const shouldForceModels = forceModels || preflight.data?.force_models === true
  return api.post(`${baseUrl}${endpoint}${shouldForceModels ? '?force_models=true' : ''}`, formData, {
    headers: { ...authHeaders, 'X-Detection-ID': requestId, 'X-Expected-SHA256': sha256 }, signal
  })
}
