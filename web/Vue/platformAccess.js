// The local data gateway verifies every protected request with the account API.
export const authApiUrl = process.env.AIDEFENDER_AUTH_API_URL || 'http://127.0.0.1:5007'

export async function authorizeRequest(request, response, capability, fetcher = fetch) {
  response.setHeader('Cache-Control', 'no-store')
  try {
    const upstream = await fetcher(`${authApiUrl}/auth/authorize?${new URLSearchParams({ capability })}`, {
      headers: { Cookie: request.headers.cookie || '' },
      redirect: 'error',
      signal: AbortSignal.timeout(5000)
    })
    if (upstream.ok && (await upstream.json()).allowed === true) return true
    const status = [401, 403].includes(upstream.status) ? upstream.status : 503
    response.statusCode = status
    response.setHeader('Content-Type', 'application/json; charset=utf-8')
    response.end(JSON.stringify({ detail: status === 401 ? '请登录账号' : status === 403
      ? '当前账号没有此项访问权限' : '权限服务暂时不可用，请稍后重试' }))
  } catch {
    response.statusCode = 503
    response.setHeader('Content-Type', 'application/json; charset=utf-8')
    response.end(JSON.stringify({ detail: '权限服务暂时不可用，请稍后重试' }))
  }
  return false
}

export function isBasicShaQuery(type, query) {
  return type === 'hash' && /^(?:sha256\s*:\s*)?[a-f\d]{64}$/i.test(query)
}

export function basicSampleFields(sample) {
  const { sha256, names, hashes, file_type, file_size, first_submission, vt_stats } = sample
  return { sha256, names, hashes, file_type, file_size, first_submission, vt_stats }
}

export async function protectPlatformStats(request, response, next) {
  let path
  try {
    path = decodeURIComponent(new URL(request.url, 'http://localhost').pathname)
  } catch {
    response.statusCode = 400
    response.end()
    return
  }
  if (/^\/+(?:stats|detection-stats)(?:\/|$)/.test(path)
      && !await authorizeRequest(request, response, 'stats.platform')) return
  next()
}
