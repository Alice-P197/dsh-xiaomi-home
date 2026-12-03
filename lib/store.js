/**
 * Encrypted-at-rest store for the Xiaomi session and device cache.
 *
 * Protection model:
 *   - Encryption key is NOT stored next to the payload. The Host plugin holds
 *     it (e.g. from the DSH credentials vault) and passes it via env var
 *     XIAOMI_STORE_KEY when it spawns the bridge. If that var is absent the
 *     bridge refuses to persist cloud session secrets (in-memory only) so a
 *     clone of the plugin directory never yields usable credentials.
 *   - Files are written with the tightest permissions the platform allows.
 *   - Nothing here is ever logged.
 */

import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'

const FILE_MODE = 0o600

function deriveKey(secret) {
  return crypto.createHash('sha256').update(String(secret)).digest()
}

function encryptJson(data, key) {
  const iv = crypto.randomBytes(12)
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv)
  const plain = Buffer.from(JSON.stringify(data), 'utf8')
  const enc = Buffer.concat([cipher.update(plain), cipher.final()])
  const tag = cipher.getAuthTag()
  return Buffer.concat([iv, tag, enc]).toString('base64')
}

function decryptJson(payload, key) {
  const buf = Buffer.from(payload, 'base64')
  if (buf.length < 12 + 16 + 1) throw new Error('store: malformed payload')
  const iv = buf.subarray(0, 12)
  const tag = buf.subarray(12, 28)
  const enc = buf.subarray(28)
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv)
  decipher.setAuthTag(tag)
  const plain = Buffer.concat([decipher.update(enc), decipher.final()])
  return JSON.parse(plain.toString('utf8'))
}

function writeFileAtomic(file, content) {
  const tmp = file + '.tmp-' + crypto.randomBytes(4).toString('hex')
  fs.writeFileSync(tmp, content, { mode: FILE_MODE })
  try { fs.chmodSync(tmp, FILE_MODE) } catch { /* platform without chmod */ }
  fs.renameSync(tmp, file)
}

export class SecretStore {
  /**
   * @param dir  directory for store files
   * @param key  encryption secret (32+ bytes) or null for memory-only mode
   */
  constructor(dir, key = null) {
    this.dir = dir
    this.key = key ? deriveKey(key) : null
    this.session = null // { userId, ssecurity, passToken, serviceToken }
    this.homes = []
    this.devices = []   // full cloud records incl. LAN tokens
    if (dir) fs.mkdirSync(dir, { recursive: true })
  }

  get sessionFile() { return path.join(this.dir, 'session.enc') }
  get devicesFile() { return path.join(this.dir, 'devices.enc') }

  load() {
    for (const [file, field] of [[this.sessionFile, 'session'], [this.devicesFile, 'devices']]) {
      try {
        if (this.key && fs.existsSync(file)) {
          const raw = fs.readFileSync(file, 'utf8')
          this[field] = decryptJson(raw, this.key)
        }
      } catch {
        // Corrupt or unreadable store: ignore and let the user re-auth.
        this[field] = null
      }
    }
    if (this.session) {
      this.session = { ...this.session }
    }
    if (this.devices) this.devices = [...this.devices]
  }

  persist() {
    if (!this.key || !this.dir) return
    if (this.session) {
      writeFileAtomic(this.sessionFile, encryptJson(this.session, this.key))
    } else if (fs.existsSync(this.sessionFile)) {
      fs.rmSync(this.sessionFile, { force: true })
    }
    if (this.devices) {
      writeFileAtomic(this.devicesFile, encryptJson(this.devices, this.key))
    }
  }

  clear() {
    this.session = null
    this.homes = []
    this.devices = []
    this.persist()
  }

  /** Redacted view safe to send to the UI. */
  summary() {
    return {
      signedIn: Boolean(this.session?.userId),
      userIdSuffix: this.session?.userId ? String(this.session.userId).slice(-4) : null,
      homeCount: this.homes.length,
      deviceCount: this.devices.length,
    }
  }
}