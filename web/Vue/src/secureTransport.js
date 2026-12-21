import forge from 'node-forge'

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
  for (let offset = 0; offset < value.length; offset += 0x8000) {
    binary += String.fromCharCode(...value.subarray(offset, offset + 0x8000))
  }
  return btoa(binary)
}

function bytesToBinary(bytes) {
  let binary = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return binary
}

function binaryToBytes(binary) {
  return Uint8Array.from(binary, char => char.charCodeAt(0))
}

function randomBytes(length) {
  if (!window.crypto?.getRandomValues) throw new Error('浏览器安全随机数不可用')
  return window.crypto.getRandomValues(new Uint8Array(length))
}

function pemPublicKey(pem) {
  try {
    return forge.pki.publicKeyFromPem(pem)
  } catch (error) {
    throw new Error(`TXY 加密公钥格式无效：${error.message}`)
  }
}

function wrapSessionKey(publicKey, rawKey) {
  const encrypted = publicKey.encrypt(bytesToBinary(rawKey), 'RSA-OAEP', {
    md: forge.md.sha256.create(),
    mgf1: { md: forge.md.sha256.create() }
  })
  return forge.util.encode64(encrypted)
}

function encryptGcm(rawKey, nonce, plaintext, aad) {
  const cipher = forge.cipher.createCipher('AES-GCM', bytesToBinary(rawKey))
  cipher.start({ iv: bytesToBinary(nonce), additionalData: bytesToBinary(aad), tagLength: 128 })
  cipher.update(forge.util.createBuffer(bytesToBinary(plaintext)))
  if (!cipher.finish()) throw new Error('请求加密失败')
  return {
    ciphertext: binaryToBytes(cipher.output.getBytes()),
    tag: binaryToBytes(cipher.mode.tag.getBytes())
  }
}

function decryptGcm(rawKey, nonce, ciphertext, tag, aad) {
  const decipher = forge.cipher.createDecipher('AES-GCM', bytesToBinary(rawKey))
  decipher.start({
    iv: bytesToBinary(nonce),
    additionalData: bytesToBinary(aad),
    tagLength: 128,
    tag: forge.util.createBuffer(bytesToBinary(tag))
  })
  decipher.update(forge.util.createBuffer(bytesToBinary(ciphertext)))
  if (!decipher.finish()) throw new Error('加密响应校验失败')
  return binaryToBytes(decipher.output.getBytes())
}

function apiPath(config) {
  const url = new URL(config.url, window.location.origin)
  return url.pathname.replace(/^\/api-backend(?=\/|$)/, '')
}

async function protectSensitiveHeaders(headers, sessionKey, method, path) {
  const metadata = {}
  for (const name of ['Authorization', 'X-Detection-ID', 'X-Expected-SHA256', 'X-Client-ID', 'X-CSRF-Token']) {
    const value = typeof headers.get === 'function' ? headers.get(name) : headers[name]
    if (value == null) continue
    metadata[name.toLowerCase()] = String(value)
    if (typeof headers.delete === 'function') headers.delete(name)
    else delete headers[name]
  }
  if (!Object.keys(metadata).length) return
  const nonce = randomBytes(12)
  const aad = encoder.encode(`META\n${method}\n${path}`)
  const sealed = encryptGcm(sessionKey, nonce, encoder.encode(JSON.stringify(metadata)), aad)
  const nonceText = toBase64(nonce)
  const sealedText = toBase64(new Uint8Array([...sealed.ciphertext, ...sealed.tag]))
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
  return /^\/(?:detection-stats$|detect(?:\/|$)|api\/v1\/detect(?:\/|$)|api\/v2\/detect(?:\/|$)|samples(?:\/|$)|sample-search(?:\/|$)|dga\/predict(?:\/|$)|url(?:\/|$))/.test(path)
}

async function loadServerPublicKey(baseUrl) {
  if (!publicKeyPromise) {
    publicKeyPromise = fetch(`${baseUrl}/transport/public-key`, { cache: 'no-store' })
      .then(async response => {
        if (!response.ok) throw new Error('加密传输公钥暂不可用')
        return pemPublicKey(await response.text())
      })
      .catch(error => {
        publicKeyPromise = undefined
        throw error
      })
  }
  return publicKeyPromise
}

async function serializeBody(config) {
  if (config.data == null) return { body: new Uint8Array(0), contentType: null }
  if (config.data instanceof FormData) {
    const request = new Request(new URL(config.url, window.location.origin), {
      method: config.method.toUpperCase(), body: config.data
    })
    return { body: new Uint8Array(await request.arrayBuffer()), contentType: request.headers.get('content-type') }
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
  const sessionKey = randomBytes(32)
  const { body, contentType } = await serializeBody(config)
  const headers = config.headers
  await protectSensitiveHeaders(headers, sessionKey, method, path)
  headers['X-NKAMG-Encrypted'] = 'v1'
  headers['X-NKAMG-Encrypted-Key'] = wrapSessionKey(publicKey, sessionKey)
  if (contentType) headers['Content-Type'] = contentType
  if (body.byteLength) {
    const nonce = randomBytes(12)
    const sealed = encryptGcm(sessionKey, nonce, body, encoder.encode(`${method}\n${path}`))
    headers['X-NKAMG-Encrypted-Tag'] = toBase64(sealed.tag)
    config.data = sealed.ciphertext.buffer.slice(
      sealed.ciphertext.byteOffset, sealed.ciphertext.byteOffset + sealed.ciphertext.byteLength
    )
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
  if (!session) return response
  if (response.headers['x-nkamg-encrypted'] !== 'v1') {
    throw new Error('服务器没有返回可验证的加密响应')
  }
  const nonceHeader = response.headers['x-nkamg-response-nonce']
  const tagHeader = response.headers['x-nkamg-response-tag']
  if (!nonceHeader || !tagHeader) throw new Error('加密响应缺少校验信息')
  const ciphertext = response.data instanceof ArrayBuffer
    ? new Uint8Array(response.data)
    : new Uint8Array(await new Response(response.data).arrayBuffer())
  const plain = decryptGcm(session.sessionKey, fromBase64(nonceHeader), ciphertext,
    fromBase64(tagHeader), encoder.encode(`RESPONSE\n${response.status}\n${session.path}`))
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
  const sessionKey = randomBytes(32)
  const wrappedKey = wrapSessionKey(publicKey, sessionKey)
  const headers = new Headers(options.headers || {})
  await protectSensitiveHeaders(headers, sessionKey, method, path)
  headers.set('X-NKAMG-Encrypted', 'v1')
  headers.set('X-NKAMG-Encrypted-Key', wrappedKey)
  let body
  if (options.body != null) {
    const plain = typeof options.body === 'string' ? encoder.encode(options.body) : new Uint8Array(options.body)
    const nonce = randomBytes(12)
    const sealed = encryptGcm(sessionKey, nonce, plain, encoder.encode(`${method}\n${path}`))
    body = sealed.ciphertext.buffer.slice(
      sealed.ciphertext.byteOffset, sealed.ciphertext.byteOffset + sealed.ciphertext.byteLength
    )
    headers.set('X-NKAMG-Encrypted-Tag', toBase64(sealed.tag))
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
  const plain = decryptGcm(sessionKey, fromBase64(nonceHeader), ciphertext,
    fromBase64(tagHeader), encoder.encode(`RESPONSE\n${response.status}\n${path}`))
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
