const encoder = new TextEncoder()
const decoder = new TextDecoder()
const activeRequests = new WeakMap()
let publicKeyPromise

function fromBase64(value) {
  const binary = atob(value)
  return Uint8Array.from(binary, char => char.charCodeAt(0))
}

function toBase64(value) {
  let binary = ''
  for (const byte of value) binary += String.fromCharCode(byte)
  return btoa(binary)
}

function pemBytes(pem) {
  const body = pem.replace(/-----BEGIN PUBLIC KEY-----|-----END PUBLIC KEY-----|\s/g, '')
  return fromBase64(body)
}

function apiPath(config) {
  const url = new URL(config.url, window.location.origin)
  return url.pathname.replace(/^\/api-backend(?=\/|$)/, '')
}

async function protectSensitiveHeaders(headers, sessionKey, method, path) {
  const metadata = {}
  for (const name of ['X-Detection-ID', 'X-Expected-SHA256', 'X-Client-ID']) {
    const value = typeof headers.get === 'function' ? headers.get(name) : headers[name]
    if (value == null) continue
    metadata[name.toLowerCase()] = String(value)
    if (typeof headers.delete === 'function') headers.delete(name)
    else delete headers[name]
  }
  if (!Object.keys(metadata).length) return
  const nonce = crypto.getRandomValues(new Uint8Array(12))
  const sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce,
    additionalData: encoder.encode(`META\n${method}\n${path}`), tagLength: 128 }, sessionKey,
  encoder.encode(JSON.stringify(metadata)))
  const nonceText = toBase64(nonce)
  const sealedText = toBase64(new Uint8Array(sealed))
  if (typeof headers.set === 'function') {
    headers.set('X-NKAMG-Encrypted-Metadata', sealedText)
    headers.set('X-NKAMG-Encrypted-Metadata-Nonce', nonceText)
  } else {
    headers['X-NKAMG-Encrypted-Metadata'] = sealedText
    headers['X-NKAMG-Encrypted-Metadata-Nonce'] = nonceText
  }
}

function isSensitive(config) {
  const path = apiPath(config)
  return /^\/(?:detect(?:\/|$)|api\/v1\/detect(?:\/|$)|sample-search(?:\/|$)|dga\/predict(?:\/|$)|url(?:\/|$))/.test(path)
}

async function loadServerPublicKey(baseUrl) {
  if (!publicKeyPromise) {
    publicKeyPromise = fetch(`${baseUrl}/transport/public-key`, { cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error('加密传输公钥暂不可用')
        const pem = await response.text()
        return crypto.subtle.importKey('spki', pemBytes(pem),
          { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
      })
      .catch(error => {
        publicKeyPromise = undefined
        throw error
      })
  }
  return publicKeyPromise
}

async function serializeBody(config) {
  if (config.data == null) return { body: new ArrayBuffer(0), contentType: null }
  if (config.data instanceof FormData) {
    const request = new Request(new URL(config.url, window.location.origin), {
      method: config.method.toUpperCase(), body: config.data
    })
    return { body: await request.arrayBuffer(), contentType: request.headers.get('content-type') }
  }
  if (config.data instanceof ArrayBuffer || ArrayBuffer.isView(config.data)) {
    const view = config.data instanceof ArrayBuffer
      ? new Uint8Array(config.data)
      : new Uint8Array(config.data.buffer, config.data.byteOffset, config.data.byteLength)
    return { body: view, contentType: config.headers?.['Content-Type'] || 'application/octet-stream' }
  }
  return { body: encoder.encode(JSON.stringify(config.data)), contentType: 'application/json' }
}

async function encryptRequest(config, baseUrl) {
  if (!isSensitive(config)) return config
  const method = (config.method || 'get').toUpperCase()
  const path = apiPath(config)
  const publicKey = await loadServerPublicKey(baseUrl)
  const sessionRaw = crypto.getRandomValues(new Uint8Array(32))
  const sessionKey = await crypto.subtle.importKey('raw', sessionRaw, 'AES-GCM', false, ['encrypt', 'decrypt'])
  const wrappedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, sessionRaw)
  const { body, contentType } = await serializeBody(config)
  const headers = config.headers
  await protectSensitiveHeaders(headers, sessionKey, method, path)
  headers['X-NKAMG-Encrypted'] = 'v1'
  headers['X-NKAMG-Encrypted-Key'] = toBase64(new Uint8Array(wrappedKey))
  if (contentType) headers['Content-Type'] = contentType
  if (body.byteLength) {
    const nonce = crypto.getRandomValues(new Uint8Array(12))
    const aad = encoder.encode(`${method}\n${path}`)
    const sealed = new Uint8Array(await crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, sessionKey, body))
    headers['X-NKAMG-Encrypted-Tag'] = toBase64(sealed.slice(-16))
    config.data = sealed.slice(0, -16).buffer
    headers['X-NKAMG-Encrypted-Nonce'] = toBase64(nonce)
  } else {
    config.data = undefined
    delete headers['Content-Type']
    delete headers['X-NKAMG-Encrypted-Nonce']
    delete headers['X-NKAMG-Encrypted-Tag']
  }
  config.responseType = 'arraybuffer'
  activeRequests.set(config, { sessionKey, path })
  return config
}

async function decryptResponse(response) {
  const session = activeRequests.get(response.config)
  if (!session || response.headers['x-nkamg-encrypted'] !== 'v1') return response
  const nonceHeader = response.headers['x-nkamg-response-nonce']
  const tagHeader = response.headers['x-nkamg-response-tag']
  if (!nonceHeader || !tagHeader) throw new Error('加密响应缺少校验信息')
  const nonce = fromBase64(nonceHeader)
  const ciphertext = response.data instanceof ArrayBuffer ? new Uint8Array(response.data) : new Uint8Array(await new Response(response.data).arrayBuffer())
  const tag = fromBase64(tagHeader)
  const body = new Uint8Array(ciphertext.length + tag.length)
  body.set(ciphertext)
  body.set(tag, ciphertext.length)
  const aad = encoder.encode(`RESPONSE\n${response.status}\n${session.path}`)
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: nonce, additionalData: aad, tagLength: 128 }, session.sessionKey, body)
  response.data = JSON.parse(decoder.decode(plain))
  response.headers['content-type'] = 'application/json'
  activeRequests.delete(response.config)
  return response
}

export async function secureFetch(url, options = {}, baseUrl = '/api-backend') {
  const method = (options.method || 'GET').toUpperCase()
  const requestUrl = new URL(url, window.location.origin)
  const path = requestUrl.pathname.replace(/^\/api-backend(?=\/|$)/, '')
  const publicKey = await loadServerPublicKey(baseUrl)
  const sessionRaw = crypto.getRandomValues(new Uint8Array(32))
  const sessionKey = await crypto.subtle.importKey('raw', sessionRaw, 'AES-GCM', false, ['decrypt'])
  const wrappedKey = await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, publicKey, sessionRaw)
  const headers = new Headers(options.headers || {})
  await protectSensitiveHeaders(headers, sessionKey, method, path)
  headers.set('X-NKAMG-Encrypted', 'v1')
  headers.set('X-NKAMG-Encrypted-Key', toBase64(new Uint8Array(wrappedKey)))
  let body
  if (options.body != null) {
    const plain = typeof options.body === 'string' ? encoder.encode(options.body) : options.body
    const nonce = crypto.getRandomValues(new Uint8Array(12))
    const requestKey = await crypto.subtle.importKey('raw', sessionRaw, 'AES-GCM', false, ['encrypt'])
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce,
      additionalData: encoder.encode(`${method}\n${path}`), tagLength: 128 }, requestKey, plain))
    body = sealed.slice(0, -16).buffer
    headers.set('X-NKAMG-Encrypted-Tag', toBase64(sealed.slice(-16)))
    headers.set('X-NKAMG-Encrypted-Nonce', toBase64(nonce))
  }
  const response = await fetch(requestUrl, { ...options, method, headers, body })
  if (response.headers.get('X-NKAMG-Encrypted') !== 'v1') {
    throw new Error('服务器没有返回可验证的加密响应')
  }
  const nonceHeader = response.headers.get('X-NKAMG-Response-Nonce')
  const tagHeader = response.headers.get('X-NKAMG-Response-Tag')
  if (!nonceHeader || !tagHeader) throw new Error('加密响应缺少校验信息')
  const ciphertext = new Uint8Array(await response.arrayBuffer())
  const tag = fromBase64(tagHeader)
  const sealed = new Uint8Array(ciphertext.length + tag.length)
  sealed.set(ciphertext)
  sealed.set(tag, ciphertext.length)
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(nonceHeader),
    additionalData: encoder.encode(`RESPONSE\n${response.status}\n${path}`), tagLength: 128 },
  sessionKey, sealed)
  return new Response(plain, { status: response.status, statusText: response.statusText,
    headers: { 'Content-Type': 'application/json' } })
}

export function installSecureTransport(api, baseUrl) {
  window.nkamgSecureFetch = (url, options = {}) => secureFetch(url, options, baseUrl)
  api.interceptors.request.use(config => encryptRequest(config, baseUrl))
  api.interceptors.response.use(decryptResponse, async error => {
    if (error.response) {
      try {
        error.response = await decryptResponse(error.response)
      } catch (decryptError) {
        error.message = `无法验证加密响应：${decryptError.message}`
      }
    }
    throw error
  })
}
