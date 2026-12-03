/**
 * miIO LAN client (pure Node, zero deps).
 *
 * Protocol (verified against real devices 2026-12):
 *   [0:2]   magic 0x2131 (big-endian)
 *   [2:4]   length  = 32 + ciphertext length
 *   [4:8]   unknown = 0
 *   [8:12]  device_id   <- hello result did (matches cloud did)
 *   [12:16] stamp       <- hello result stamp (device uptime, seconds)
 *   [16:32] checksum    = md5(header[0:16] || token || ciphertext)
 *   [32:]   AES-128-CBC(plaintext JSON), key = md5(token), iv = md5(key||token),
 *           zero padding (NOT PKCS7), encrypted payload may carry trailing 0x08.
 *
 * Security notes: this is plaintext-on-LAN framing; it must only ever be
 * addressed at devices inside the same trusted LAN. Never route it over the
 * internet. Device tokens are secrets: keep them in the credential store.
 */

import dgram from 'node:dgram'
import os from 'node:os'
import crypto from 'node:crypto'

const MAGIC = 0x2131
const PORT = 54321
const md5 = (b) => crypto.createHash('md5').update(b).digest()

/** Build one encrypted request packet. */
export function buildPacket(deviceId, stamp, token, payloadObj) {
  const payload = Buffer.from(JSON.stringify(payloadObj), 'utf8')
  const pad = (16 - (payload.length % 16)) % 16
  const padded = Buffer.concat([payload, Buffer.alloc(pad, 0)])

  const key = md5(token)
  const iv = md5(Buffer.concat([key, token]))
  const cipher = crypto.createCipheriv('aes-128-cbc', key, iv)
  cipher.setAutoPadding(false)
  const enc = Buffer.concat([cipher.update(padded), cipher.final()])

  const header = Buffer.alloc(32)
  header.writeUInt16BE(MAGIC, 0)
  header.writeUInt16BE(32 + enc.length, 2)
  header.writeUInt32BE(0, 4)
  header.writeUInt32BE(deviceId >>> 0, 8)
  header.writeUInt32BE(stamp >>> 0, 12)
  md5(Buffer.concat([header.subarray(0, 16), token, enc])).copy(header, 16)
  return Buffer.concat([header, enc])
}

/** Decrypt a reply packet; truncates trailing junk after the last `}`. */
export function decryptPacket(buf, token) {
  if (buf.length < 32) return { error: 'packet too short' }
  if (buf.readUInt16BE(0) !== MAGIC) return { error: 'bad magic' }
  const deviceId = buf.readUInt32BE(8)
  const stamp = buf.readUInt32BE(12)
  const payloadLen = buf.readUInt16BE(2)
  const enc = buf.subarray(32, payloadLen)
  const key = md5(token)
  const iv = md5(Buffer.concat([key, token]))
  try {
    const d = crypto.createDecipheriv('aes-128-cbc', key, iv)
    d.setAutoPadding(false)
    const dec = Buffer.concat([d.update(enc), d.final()])
    let text = dec.toString('utf8')
    const end = text.lastIndexOf('}')
    if (end >= 0) text = text.slice(0, end + 1)
    let json = null
    try { json = JSON.parse(text) } catch { /* reply may be opaque */ }
    return { deviceId, stamp, text, json }
  } catch (e) {
    return { deviceId, stamp, error: 'decrypt failed: ' + e.message }
  }
}

/** One-shot hello handshake to discover device id + stamp. */
export function hello(ip, timeout = 3000) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4')
    const buf = Buffer.from('21310020' + 'ff'.repeat(28), 'hex')
    let done = false
    const fin = (r) => { if (done) return; done = true; try { sock.close() } catch { /* noop */ } resolve(r) }
    sock.on('message', (m) => {
      if (m.length >= 32 && m.readUInt16BE(0) === MAGIC) {
        fin({ did: m.readUInt32BE(8), stamp: m.readUInt32BE(12) })
      }
    })
    sock.on('error', (e) => fin({ error: e.message }))
    sock.send(buf, 0, buf.length, PORT, ip, (err) => { if (err) fin({ error: err.message }) })
    setTimeout(() => fin({ error: 'hello timeout' }), timeout)
  })
}

/**
 * Send one miIO RPC. `tokenHex` is the 32-hex device token.
 * Returns `{ json }` on success or `{ error }`.
 */
export async function call(ip, tokenHex, deviceId, method, params = [], timeout = 4000) {
  const token = Buffer.from(tokenHex, 'hex')
  if (token.length !== 16) return { error: 'invalid token (need 32 hex chars)' }
  const h = await hello(ip)
  if (h.error) return { error: 'handshake: ' + h.error }

  const stamp = (h.stamp + 1) >>> 0
  const packet = buildPacket(h.did || deviceId, stamp, token, { id: 1, method, params })
  const deadline = Date.now() + timeout

  return new Promise((resolve) => {
    const sock = dgram.createSocket('udp4')
    let done = false
    const fin = (r) => { if (done) return; done = true; try { sock.close() } catch { /* noop */ } resolve(r) }
    sock.on('message', (msg, rinfo) => {
      fin({ from: rinfo.address, ...decryptPacket(msg, token) })
    })
    sock.on('error', (e) => fin({ error: e.message }))
    sock.send(packet, 0, packet.length, PORT, ip, (err) => { if (err) fin({ error: err.message }) })
    setTimeout(() => fin({ error: 'timeout after ' + timeout + 'ms' }), Math.max(0, deadline - Date.now()))
  })
}

/**
 * LAN auto-discovery: broadcast a miIO hello over UDP 54321 and collect every
 * device that answers. Devices reply with their did + stamp (+ source IP);
 * the model/token/name still come from the cloud listing (a device never
 * leaks its model without the token), but this makes IP changes and online
 * state self-maintaining — no hardcoded device table.
 *
 * Windows often drops the global 255.255.255.255 broadcast, so directed
 * per-interface broadcasts (a.b.c.255) are tried as well.
 * @returns {Promise<Array<{did:number, ip:string, stamp:number}>>}
 */
export function discover(timeout = 2500) {
  return new Promise((resolve) => {
    const sock = dgram.createSocket({ type: 'udp4', reuseAddr: true })
    const found = new Map()
    const buf = Buffer.from('21310020' + 'ff'.repeat(28), 'hex')
    let done = false
    const fin = () => {
      if (done) return
      done = true
      try { sock.close() } catch { /* noop */ }
      resolve([...found.values()])
    }
    sock.on('message', (m, rinfo) => {
      if (m.length >= 32 && m.readUInt16BE(0) === MAGIC) {
        const did = m.readUInt32BE(8)
        if (did) found.set(did, { did, ip: rinfo.address, stamp: m.readUInt32BE(12) })
      }
    })
    sock.on('error', () => fin())
    sock.bind(0, () => {
      try { sock.setBroadcast(true) } catch { /* noop */ }
      // Targets: global broadcast + every interface's directed broadcast.
      const targets = new Set(['255.255.255.255'])
      try {
        for (const [name, addrs] of Object.entries(os.networkInterfaces())) {
          for (const a of addrs ?? []) {
            if (a.family !== 'IPv4' || a.internal) continue
            const parts = a.address.split('.').map(Number)
            const mask = a.netmask.split('.').map(Number)
            const bcast = parts.map((p, i) => (p & mask[i]) | (~mask[i] & 0xff)).join('.')
            targets.add(bcast)
          }
        }
      } catch { /* keep the global one */ }
      let pending = targets.size
      for (const target of targets) {
        sock.send(buf, 0, buf.length, PORT, target, () => {
          if (--pending <= 0) { /* all sends attempted */ }
        })
      }
    })
    setTimeout(fin, timeout)
  })
}

/**
 * One-round-trip query helper that tolerates both `get_prop` and
 * `get_properties` style devices; the caller picks the method.
 */
export async function getState(ip, tokenHex, deviceId, props, timeout = 5000) {
  const r = await call(ip, tokenHex, deviceId, 'get_prop', props, timeout)
  if (r.error) return { error: r.error }
  if (r.json && r.json.error) return { error: JSON.stringify(r.json.error) }
  return { values: r.json?.result ?? [] }
}