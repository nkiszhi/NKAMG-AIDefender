import test from 'node:test'
import assert from 'node:assert/strict'
import forge from 'node-forge'
import { secureFetch } from '../src/secureTransport.js'

function binary(bytes) {
  let value = ''
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    value += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000))
  }
  return value
}

function decryptGcm(key, nonce, ciphertext, tag, aad) {
  const decipher = forge.cipher.createDecipher('AES-GCM', key)
  decipher.start({ iv: nonce, additionalData: aad, tagLength: 128,
    tag: forge.util.createBuffer(tag) })
  decipher.update(forge.util.createBuffer(ciphertext))
  assert.equal(decipher.finish(), true)
  return decipher.output.getBytes()
}

function encryptGcm(key, nonce, plaintext, aad) {
  const cipher = forge.cipher.createCipher('AES-GCM', key)
  cipher.start({ iv: nonce, additionalData: aad, tagLength: 128 })
  cipher.update(forge.util.createBuffer(plaintext))
  assert.equal(cipher.finish(), true)
  return { ciphertext: cipher.output.getBytes(), tag: cipher.mode.tag.getBytes() }
}

test('HTTP-context client encrypts request metadata/body and decrypts response', async () => {
  const previousWindow = globalThis.window
  const previousFetch = globalThis.fetch
  const keys = forge.pki.rsa.generateKeyPair({ bits: 2048, e: 0x10001 })
  const publicPem = forge.pki.publicKeyToPem(keys.publicKey)
  const path = '/api/v1/detect'
  let checkedRequest = false
  globalThis.window = { crypto: globalThis.crypto, location: { origin: 'http://example.test' } }

  globalThis.fetch = async (url, options = {}) => {
    if (String(url).endsWith('/transport/public-key')) return new Response(publicPem, { status: 200 })
    assert.equal(String(url), `http://example.test/api-backend${path}?wait_seconds=0`)
    assert.equal(options.method, 'POST')
    const headers = new Headers(options.headers)
    assert.equal(headers.get('X-NKAMG-Encrypted'), 'v1')
    assert.equal(headers.has('X-Detection-ID'), false)
    assert.equal(headers.has('Authorization'), false)
    const sessionKey = keys.privateKey.decrypt(
      forge.util.decode64(headers.get('X-NKAMG-Encrypted-Key')), 'RSA-OAEP',
      { md: forge.md.sha256.create(), mgf1: { md: forge.md.sha256.create() } })
    const body = new Uint8Array(options.body)
    const plaintext = decryptGcm(sessionKey,
      forge.util.decode64(headers.get('X-NKAMG-Encrypted-Nonce')), binary(body),
      forge.util.decode64(headers.get('X-NKAMG-Encrypted-Tag')), `POST\n${path}`)
    assert.equal(plaintext, '{"input":"https://example.test/file"}')

    const metadataSealed = forge.util.decode64(headers.get('X-NKAMG-Encrypted-Metadata'))
    const metadataNonce = forge.util.decode64(headers.get('X-NKAMG-Encrypted-Metadata-Nonce'))
    const metadata = decryptGcm(sessionKey, metadataNonce, metadataSealed.slice(0, -16),
      metadataSealed.slice(-16), `META\nPOST\n${path}`)
    assert.deepEqual(JSON.parse(metadata), {
      'x-detection-id': 'a'.repeat(32),
      'x-csrf-token': 'session-csrf-token',
      authorization: 'Bearer aid_' + 'k'.repeat(43)
    })
    checkedRequest = true

    const responseNonce = forge.random.getBytesSync(12)
    const response = encryptGcm(sessionKey, responseNonce, '{"result":"Benign"}',
      `RESPONSE\n200\n${path}`)
    return new Response(Uint8Array.from(response.ciphertext, char => char.charCodeAt(0)), { status: 200, headers: {
      'X-NKAMG-Encrypted': 'v1',
      'X-NKAMG-Response-Nonce': forge.util.encode64(responseNonce),
      'X-NKAMG-Response-Tag': forge.util.encode64(response.tag)
    } })
  }

  try {
    const response = await secureFetch('/api-backend/api/v1/detect?wait_seconds=0', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Detection-ID': 'a'.repeat(32),
        'X-CSRF-Token': 'session-csrf-token',
        Authorization: 'Bearer aid_' + 'k'.repeat(43)
      },
      body: JSON.stringify({ input: 'https://example.test/file' })
    }, '/api-backend')
    assert.equal(response.status, 200)
    assert.deepEqual(await response.json(), { result: 'Benign' })
    assert.equal(checkedRequest, true)
  } finally {
    globalThis.window = previousWindow
    globalThis.fetch = previousFetch
  }
})
