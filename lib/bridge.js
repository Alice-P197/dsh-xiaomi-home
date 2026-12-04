/**
 * Xiaomi Home bridge: the ONLY local HTTP surface of this plugin.
 *
 * Security posture (hard requirements):
 *   - Listens on 127.0.0.1 only; refuses to bind anything else.
 *   - Every request: Host header must be a loopback name (127.0.0.1 /
 *     localhost / [::1]) on our port -> blocks DNS rebinding.
 *   - CORS: explicit Origin allowlist (defaults to the DSH Web UI origins,
 *     overridable via ALLOWED_ORIGINS). Preflight denies everything else;
 *     responses echo the allowed origin, never `*`.
 *   - State-changing endpoints additionally require the X-Bridge-Key header
 *     when BRIDGE_KEY is set (Host passes it; agent-side tools always send it).
 *   - QR endpoints are rate limited; bodies are size capped; JSON is parsed
 *     strictly; errors are generic (no stack traces, no internals).
 *   - Audit log lines contain method/route/status/duration only — never
 *     bodies, never tokens, never account identifiers.
 *
 * Privacy: snapshots and recordings are only ever produced on an explicit
 * request; they land in dataDir (never outside it) and are swept by TTL
 * (RECORD_TTL_HOURS, default 24).
 */

import http from 'node:http'
import crypto from 'node:crypto'
import fs from 'node:fs'
import path from 'node:path'
import { spawn } from 'node:child_process'

import { XiaomiCloud } from './xiaomi-cloud.js'
import { SecretStore } from './store.js'
import { Go2rtc } from './go2rtc.js'
import * as miio from './miio.js'
import { lightAction, readLightState, probeCamera, probeAllProps, setProp, invokeAction } from './devices.js'
import { readSensors, scanDevices } from './ble.js'
import { publicDevice, classifyDevice } from './xiaomi-cloud.js'

const VERSION = '1.1.0'
const MAX_BODY = 1 * 1024 * 1024
const QR_TICKET_TTL_MS = 5 * 60 * 1000
const CSRF_TTL_MS = 60 * 1000
const STREAM_RE = /^[A-Za-z0-9_-]{1,64}$/

function sha256hex(s) {
  return crypto.createHash('sha256').update(String(s)).digest('hex')
}

function parseEnvInt(name, fallback) {
  const v = Number(process.env[name])
  return Number.isFinite(v) && v > 0 ? v : fallback
}

export class Bridge {
  constructor(options = {}) {
    this.port = options.port ?? parseEnvInt('BRIDGE_PORT', 1985)
    this.host = options.host ?? process.env.BRIDGE_HOST ?? '127.0.0.1'
    this.dataDir = options.dataDir ?? process.env.XIAOMI_DATA_DIR ?? null
    this.storeKey = options.storeKey ?? process.env.XIAOMI_STORE_KEY ?? null
    // Bridge auth key is DERIVED from the same secret (HKDF-style one-way
    // derivation), so the HTTP key and the disk-encryption key are distinct
    // values: leaking one never reveals the other.
    this.bridgeKey = options.bridgeKey ?? process.env.BRIDGE_KEY ?? (this.storeKey ? sha256hex(this.storeKey + ':bridge-auth') : null)
    this.go2rtc = new Go2rtc({
      baseUrl: options.go2rtcUrl ?? process.env.GO2RTC_URL ?? 'http://127.0.0.1:1984',
      dataDir: this.dataDir,
    })
    this.ffmpegPath = options.ffmpegPath ?? process.env.FFMPEG_PATH ?? 'ffmpeg'
    this.recordTtlHours = parseEnvInt('RECORD_TTL_HOURS', 24)
    this.allowedOrigins = (options.allowedOrigins ?? process.env.ALLOWED_ORIGINS ?? 'http://127.0.0.1:5195,http://localhost:5195,dsh-app://app')
      .split(',').map((s) => s.trim()).filter(Boolean)

    if (!/^127\.0\.0\.1$|^localhost$|^::1$/.test(this.host)) {
      throw new Error(`refusing to bind non-loopback host: ${this.host}`)
    }
    if (!this.dataDir || !this.storeKey) {
      // Cloud session secrets would be unprotected; forbid persistence.
      this.store = new SecretStore(null, null) // memory-only mode
    } else {
      this.store = new SecretStore(this.dataDir, this.storeKey)
      this.store.load()
    }
    this.qrTickets = new Map() // ticket -> { cloud, startedAt }
    this.rateBuckets = new Map() // key -> { count, resetAt }
    this.csrf = { token: null, expiresAt: 0, origin: null } // single rotating GUI token
    this.liveCount = 0 // concurrent MJPEG streams
    // On-disk audit trail (same TTL sweep as recordings/snapshots). Lines hold
    // only method/route/status/duration and boolean flags — no bodies, no
    // tokens, no account identifiers.
    this.auditPath = this.dataDir ? path.join(this.dataDir, 'bridge.log') : null
    if (this.auditPath && !fs.existsSync(this.auditPath)) { try { fs.writeFileSync(this.auditPath, '') } catch { /* dir may be absent */ } }
    // Only sweep when the data dir already exists; never create side effects
    // (recordings/ etc.) just by starting the bridge.
    if (this.dataDir && fs.existsSync(this.dataDir)) this.sweepRecordings()
    this.sweepTimer = setInterval(() => { try { this.sweepRecordings() } catch { /* keep alive */ } }, 30 * 60 * 1000)
    this.sweepTimer.unref?.()
  }

  /* ---------- security helpers ---------- */

  isLoopbackHost(hostHeader) {
    if (!hostHeader) return false
    const h = hostHeader.toLowerCase()
    return h === `127.0.0.1:${this.port}` || h === `localhost:${this.port}` || h === `[::1]:${this.port}`
  }

  originAllowed(origin) {
    if (!origin) return false
    return this.allowedOrigins.includes(origin)
  }

  timingSafeEq(a, b) {
    const ba = Buffer.from(String(a))
    const bb = Buffer.from(String(b))
    if (ba.length !== bb.length) return false
    return crypto.timingSafeEqual(ba, bb)
  }

  /** Rotate/return the GUI CSRF token, bound to one allowed Origin. */
  csrfToken(origin) {
    const now = Date.now()
    if (this.csrf.token && this.csrf.origin === origin && now < this.csrf.expiresAt) {
      return { token: this.csrf.token, expiresIn: Math.round((this.csrf.expiresAt - now) / 1000) }
    }
    this.csrf = {
      token: crypto.randomBytes(18).toString('hex'),
      expiresAt: now + CSRF_TTL_MS,
      origin,
    }
    return { token: this.csrf.token, expiresIn: CSRF_TTL_MS / 1000 }
  }

  csrfOk(req, origin) {
    const supplied = req.headers['x-csrf-token'] || req.url.split('?')[1]?.match(/(?:^|&)token=([^&]+)/)?.[1]
    if (!supplied || !this.csrf.token) return false
    if (Date.now() > this.csrf.expiresAt) return false
    if (this.csrf.origin !== origin) return false
    return this.timingSafeEq(supplied, this.csrf.token)
  }

  /**
   * Authorization for guarded routes. Writes AND sensitive reads require
   * either the bridge key (Host agent tools) or (allowed Origin + valid CSRF
   * token, GUI browser frames — whose hostile pages can never read the token
   * because CORS blocks reading the /csrf response). Remote CSRF / forged
   * origins are therefore rejected; only same-machine processes that can
   * already read local state can pass, which is the declared threat model.
   */
  authorized(req, origin) {
    if (!this.bridgeKey) return true // dev mode: no key configured
    const hk = req.headers['x-bridge-key']
    if (typeof hk === 'string' && hk && this.timingSafeEq(hk, this.bridgeKey)) return true
    if (this.originAllowed(origin) && this.csrfOk(req, origin)) return true
    return false
  }

  rateLimit(key, limit = 5, windowMs = 15 * 60 * 1000) {
    const now = Date.now()
    let b = this.rateBuckets.get(key)
    if (!b || now > b.resetAt) {
      b = { count: 0, resetAt: now + windowMs }
      this.rateBuckets.set(key, b)
    }
    b.count += 1
    return b.count <= limit
  }

  /* ---------- QR login state machine ---------- */

  async beginQr() {
    const ticket = crypto.randomBytes(12).toString('hex')
    const cloud = new XiaomiCloud()
    const startedAt = Date.now()
    this.qrTickets.set(ticket, { cloud, startedAt })
    await cloud.beginQrLogin()
    // Async scan waiter fills the ticket at completion.
    void cloud.waitForScan(() => undefined)
      .then(async () => {
        await cloud.fetchServiceToken()
        const entry = this.qrTickets.get(ticket)
        if (!entry) return
        this.store.session = {
          userId: cloud.userId,
          ssecurity: cloud.ssecurity,
          passToken: cloud.passToken,
          serviceToken: cloud.serviceToken,
          cUserId: cloud.cUserId ?? null,
        }
        // Keep the scan response shape for diagnostics (never the values).
        this.scanKeys = cloud.scanKeys ?? null
        this.scanHasSsecurity = cloud.scanHasSsecurity ?? null
        try {
          const homes = await cloud.listHomes('cn')
          this.store.homes = homes
          if (homes[0]) {
            this.store.devices = await cloud.listDevices(homes[0], 'cn')
          }
        } catch (e) {
          // Never silently lose this: record the failure for diagnostics.
          this.lastLoginError = String((e && e.message) || e)
          try {
            if (this.auditPath) fs.appendFileSync(this.auditPath, JSON.stringify({ ts: new Date().toISOString(), login: 'home-listing-failed', msg: this.lastLoginError.slice(0, 400) }) + '\n')
          } catch { /* best effort */ }
        }
        this.store.persist()
        return
      })
      .catch(() => undefined)
    return { ticket }
  }

  qrImage(ticket) {
    const entry = this.qrTickets.get(ticket)
    if (!entry) return null
    return entry.cloud.fetchQrImage()
  }

  async qrStatus(ticket) {
    const entry = this.qrTickets.get(ticket)
    if (!entry) return { error: 'unknown ticket' }
    if (Date.now() - entry.startedAt > QR_TICKET_TTL_MS) {
      this.qrTickets.delete(ticket)
      return { error: 'ticket expired' }
    }
    const ok = Boolean(this.store.session?.userId)
    return { phase: ok ? 'done' : 'waiting', store: this.store.summary() }
  }

  /* ---------- device helpers ---------- */

  /** Pull homes + devices from the cloud with the stored session, then persist. */
  async syncFromCloud() {
    const s = this.store.session
    if (!s?.userId) return false
    const cloud = new XiaomiCloud()
    cloud.userId = s.userId
    cloud.ssecurity = s.ssecurity
    cloud.passToken = s.passToken
    cloud.serviceToken = s.serviceToken
    cloud.cUserId = s.cUserId ?? null
    const homes = await cloud.listHomes('cn')
    this.store.homes = homes
    if (homes[0]) this.store.devices = await cloud.listDevices(homes[0], 'cn')
    this.store.persist()
    return true
  }

  deviceByDid(did) {
    return (this.store.devices ?? []).find((d) => String(d.did) === String(did)) ?? null
  }

  /**
   * Resolve a device's MIoT spec into `siid-piid -> {name, format, unit, values}`
   * (cached per URN on disk). Returns null when the spec service is unreachable,
   * in which case the panel falls back to raw siid/piid.
   */
  async loadSpec(specType) {
    if (!specType) return null
    let cache = {}
    const cacheFile = this.dataDir ? path.join(this.dataDir, 'spec-cache.json') : null
    if (cacheFile) {
      try { cache = JSON.parse(fs.readFileSync(cacheFile, 'utf8')) } catch { cache = {} }
      if (cache[specType]) return cache[specType]
    }
    try {
      const r = await fetch('https://miot-spec.org/miot-spec-v2/instance?type=' + encodeURIComponent(specType),
        { signal: AbortSignal.timeout(8000) })
      if (!r.ok) return null
      const j = await r.json()
      const index = {}
      for (const s of j.services ?? []) {
        for (const p of s.properties ?? []) {
          index[s.iid + '-' + p.iid] = {
            name: p.description || null,
            format: p.format || null,
            unit: p.unit || null,
            values: p['value-list'] || null,
          }
        }
      }
      if (cacheFile) {
        cache[specType] = index
        try { fs.writeFileSync(cacheFile, JSON.stringify(cache)) } catch { /* ignore */ }
      }
      return index
    } catch {
      return null
    }
  }

  lanReachable(d) {
    return Boolean(d.ip && d.token && d.online !== false)
  }

  /* ---------- recordings ---------- */

  recordingsDir() {
    const dir = this.dataDir ? path.join(this.dataDir, 'recordings') : null
    if (dir) fs.mkdirSync(dir, { recursive: true })
    return dir
  }

  listRecordings() {
    const dir = this.recordingsDir()
    if (!dir) return []
    try {
      return fs.readdirSync(dir).filter((f) => f.endsWith('.mp4')).map((f) => {
        const st = fs.statSync(path.join(dir, f))
        return { name: f, size: st.size, mtime: st.mtimeMs }
      }).sort((a, b) => b.mtime - a.mtime)
    } catch { return [] }
  }

  deleteRecording(name) {
    if (!/^rec-[\w-]+\.mp4$/.test(name)) return { error: 'invalid name' }
    const file = path.join(this.recordingsDir(), name)
    // Destructive op guard: resolved path must stay inside recordingsDir.
    const root = path.resolve(this.recordingsDir())
    const target = path.resolve(file)
    if (target !== path.join(root, name)) return { error: 'path escape refused' }
    try { fs.rmSync(target, { force: true }); return { deleted: name } }
    catch { return { error: 'delete failed' } }
  }

  sweepRecordings() {
    // TTL sweep for every privacy-sensitive directory the bridge knows:
    // recordings (mp4) and snapshots (jpg) share the same RECORD_TTL window.
    const ttl = this.recordTtlHours * 3600 * 1000
    const now = Date.now()
    for (const sub of ['recordings', 'snapshots']) {
      const dir = this.dataDir ? path.join(this.dataDir, sub) : null
      if (!dir || !fs.existsSync(dir)) continue
      try {
        for (const f of fs.readdirSync(dir)) {
          if (!/\.(mp4|jpe?g)$/i.test(f)) continue
          const st = fs.statSync(path.join(dir, f))
          if (now - st.mtimeMs > ttl) fs.rmSync(path.join(dir, f), { force: true })
        }
      } catch { /* best effort */ }
    }
    // Audit log shares the same TTL window.
    if (this.auditPath && fs.existsSync(this.auditPath)) {
      try {
        const st = fs.statSync(this.auditPath)
        if (now - st.mtimeMs > ttl) fs.rmSync(this.auditPath, { force: true })
      } catch { /* best effort */ }
    }
  }

  /* ---------- HTTP ---------- */

  json(res, status, body) {
    const txt = JSON.stringify(body)
    res.writeHead(status, {
      'content-type': 'application/json; charset=utf-8',
      'cache-control': 'no-store',
    })
    res.end(txt)
  }

  cors(res, origin) {
    if (origin) res.setHeader('access-control-allow-origin', origin)
    res.setHeader('access-control-allow-methods', 'GET,POST,OPTIONS')
    res.setHeader('access-control-allow-headers', 'content-type, x-bridge-key, x-requested-with, x-csrf-token')
    // Chromium's Private Network Access check: a secure-context page (the
    // desktop app's dsh-app:// origin) asking for a loopback address must see
    // this on the preflight/target response, else the request is blocked.
    res.setHeader('access-control-allow-private-network', 'true')
  }

  readBody(req) {
    return new Promise((resolve, reject) => {
      let size = 0
      const chunks = []
      req.on('data', (c) => {
        size += c.length
        if (size > MAX_BODY) { reject(new Error('body too large')); req.destroy(); return }
        chunks.push(c)
      })
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
      req.on('error', reject)
    })
  }

  async handle(req, res) {
    const started = Date.now()
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`)
    const route = `${req.method} ${url.pathname}`
    const origin = req.headers.origin || null
    const ip = req.socket.remoteAddress || '?'

    if (!this.isLoopbackHost(req.headers.host)) {
      this.json(res, 400, { error: { code: 'bad_host', message: 'loopback only' } })
      return
    }
    if (origin && !this.originAllowed(origin)) {
      this.json(res, 403, { error: { code: 'origin_denied', message: 'origin not allowed' } })
      return
    }
    // A request carrying an allowed Origin is a browser frame from the DSH
    // GUI (hostile pages never pass the CORS preflight above). Guarded routes
    // then still require a short-lived CSRF token (see authorized()).
    const browserTrusted = Boolean(origin && this.originAllowed(origin))
    const authed = this.authorized(req, origin)
    if (req.method === 'OPTIONS') {
      this.cors(res, origin)
      res.writeHead(204)
      res.end()
      return
    }
    this.cors(res, origin)

    // Request path routing: no route matched -> generic 404.
    const write = (status, body) => this.json(res, status, body)
    // Privacy-safe store summary for external endpoints: no account suffix.
    const safeSummary = () => {
      const s = this.store.summary()
      return { signedIn: s.signedIn, homeCount: s.homeCount, deviceCount: s.deviceCount }
    }
    try {
      if (url.pathname === '/api/v1/health' && req.method === 'GET') {
        const g = await this.go2rtc.ping()
        write(200, { ok: true, version: VERSION, signedIn: Boolean(this.store.session), go2rtc: g, store: safeSummary() })
      } else if (url.pathname === '/api/v1/status' && req.method === 'GET') {
        write(200, {
          version: VERSION,
          store: safeSummary(),
          devices: (this.store.devices ?? []).map(publicDevice),
        })
      } else if (url.pathname === '/api/v1/csrf' && req.method === 'GET') {
        // GUI frames must hold a live CSRF token for guarded routes; the
        // response can only be read by an allowed origin (CORS), so a hostile
        // page can never obtain it.
        if (!browserTrusted) return write(403, { error: { code: 'origin_denied', message: 'origin not allowed' } })
        if (!this.rateLimit('csrf:' + ip, 20, 60000)) return write(429, { error: { code: 'rate_limited' } })
        write(200, this.csrfToken(origin))
      } else if (url.pathname === '/api/v1/auth/qr-begin' && req.method === 'POST') {
        if (!this.rateLimit('qr:' + ip)) return write(429, { error: { code: 'rate_limited', message: 'try again later' } })
        const { ticket } = await this.beginQr()
        write(200, { ticket })
      } else if (url.pathname === '/api/v1/auth/qr-image' && req.method === 'GET') {
        const ticket = url.searchParams.get('ticket') || ''
        // Rate limit image fetches too.
        if (!this.rateLimit('qrimg:' + ip, 20, 60000)) return write(429, { error: { code: 'rate_limited' } })
        let png
        try { png = await this.qrImage(ticket) } catch (e) { return write(400, { error: { code: 'qr_image', message: 'qr unavailable' } }) }
        if (!png) return write(404, { error: { code: 'no_ticket', message: 'unknown ticket' } })
        res.writeHead(200, { 'content-type': 'image/png', 'cache-control': 'no-store' })
        res.end(png)
      } else if (url.pathname === '/api/v1/auth/qr-status' && req.method === 'GET') {
        const ticket = url.searchParams.get('ticket') || ''
        // Longish wait so the frontend can poll sparingly.
        for (let i = 0; i < 24; i++) {
          const s = await this.qrStatus(ticket)
          if (s.phase === 'done' || s.error) return write(s.error ? 404 : 200, s)
          await new Promise((r) => setTimeout(r, 1000))
        }
        write(200, { phase: 'waiting', store: this.store.summary() })
      } else if (url.pathname === '/api/v1/auth/logout' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        this.store.clear()
        write(200, { ok: true })
      } else if (url.pathname === '/api/v1/devices' && req.method === 'GET') {
        const ping = url.searchParams.get('ping') === '1'
        // Auto-sync: a signed-in session whose device cache is empty (first
        // login, restored session, earlier failed sync) pulls the cloud list
        // on the next refresh. Older caches missing the per-device MIoT spec
        // URN are re-synced so every device resolves readable property names.
        if (ping && this.store.session && (
          !(this.store.devices?.length) ||
          (this.store.devices ?? []).some((d) => !d.specType) ||
          // Caches written before v1.1.0 carry no mac, which the BLE reader
          // needs to resolve a sensor; one resync fills it in.
          (this.store.devices ?? []).some(
            (d) => String(d.did).startsWith('blt.') && !d.mac,
          )
        )) {
          try { await this.syncFromCloud() } catch { /* surfaced as empty list */ }
        }
        if (ping) {
          // Auto-discovery first: one directed-broadcast hello finds every
          // awake LAN device and corrects stale IPs (DHCP), then unicast
          // probes cover what the broadcast missed. No device table, any model.
          const found = new Map()
          for (const d of await miio.discover(2500)) found.set(String(d.did), d)
          let ipChanged = false
          for (const full of this.store.devices ?? []) {
            const hit = found.get(String(full.did))
            if (hit) {
              full.online = true
              if (hit.ip && hit.ip !== full.ip) { full.ip = hit.ip; ipChanged = true }
              continue
            }
            if (classifyDevice(full.model) === 'camera') {
              const g = await this.go2rtc.ping()
              full.online = Boolean(g.ok)
              continue
            }
            if (!this.lanReachable(full)) { full.online = false; continue }
            const h = await miio.hello(full.ip, 1200)
            full.online = !h.error
          }
          if (ipChanged) this.store.persist()
        }
        const devices = (this.store.devices ?? []).map(publicDevice)
        write(200, { devices })
      } else if (url.pathname === '/api/v1/diag/cloud' && req.method === 'GET') {
        // Read-only cloud diagnostics using the stored session: retries the
        // home/device listing and reports the exact failure (no secrets).
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        const s = this.store.session
        if (!s) return write(400, { error: { code: 'not_signed_in' } })
        const cloud = new XiaomiCloud()
        cloud.userId = s.userId
        cloud.ssecurity = s.ssecurity
        cloud.passToken = s.passToken
        cloud.serviceToken = s.serviceToken
        cloud.cUserId = s.cUserId ?? null
        const result = { ok: false, homes: 0, devices: 0, error: null, lastLoginError: this.lastLoginError ?? null }
        result.session = {
          userId: Boolean(s.userId),
          ssecurity: Boolean(s.ssecurity),
          passToken: Boolean(s.passToken),
          serviceToken: Boolean(s.serviceToken),
        }
        result.scanKeys = this.scanKeys ?? null
        result.scanHasSsecurity = this.scanHasSsecurity ?? null
        try {
          const homes = await cloud.listHomes('cn')
          result.homes = homes.length
          if (homes[0]) {
            const devs = await cloud.listDevices(homes[0], 'cn')
            result.devices = devs.length
            result.sample = devs.slice(0, 3).map((d) => ({ name: d.name, model: d.model, ip: d.ip ?? null, hasToken: Boolean(d.token) }))
          }
          result.ok = true
        } catch (e) {
          result.error = String((e && e.message) || e).slice(0, 400)
        }
        write(200, result)
      } else if (url.pathname === '/api/v1/devices/scan' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('scan:' + ip, 10, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const found = await miio.discover(2500)
        const byDid = new Map((this.store.devices ?? []).map((d) => [String(d.did), d]))
        const list = found.map((f) => {
          const known = byDid.get(String(f.did))
          if (known && f.ip && known.ip !== f.ip) known.ip = f.ip
          return {
            did: String(f.did), ip: f.ip, stamp: f.stamp,
            name: known?.name ?? null, model: known?.model ?? null, known: Boolean(known),
          }
        })
        this.store.persist()
        write(200, { found: list.length, devices: list })
      } else if (url.pathname === '/api/v1/devices/props' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('props:' + ip, 30, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const did = url.searchParams.get('did') || ''
        const d = this.deviceByDid(did)
        if (!d) return write(404, { error: { code: 'no_device' } })
        if (!this.lanReachable(d)) return write(200, { error: { code: 'unreachable', message: 'device offline or lacks token' } })
        const r = await probeAllProps(d)
        // Enrich every property with its MIoT-spec meaning (name/format/unit/
        // enum labels) so the panel shows "Switch Status (bool)" instead of s2p1.
        const spec = await this.loadSpec(d.specType || null)
        const props = (r.properties ?? []).map((p) => {
          const meta = spec ? spec[p.siid + '-' + p.piid] : null
          return {
            ...p,
            name: meta?.name ?? null,
            format: meta?.format ?? null,
            unit: meta?.unit ?? null,
            values: meta?.values ?? null,
          }
        })
        write(200, { did: String(d.did), mode: r.mode ?? null, properties: props, error: r.error })
      } else if (url.pathname === '/api/v1/devices/set' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('set:' + ip, 40, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const body = JSON.parse(await this.readBody(req) || '{}')
        const d = this.deviceByDid(body.did)
        if (!d) return write(404, { error: { code: 'no_device' } })
        if (!this.lanReachable(d)) return write(200, { error: { code: 'unreachable', message: 'device offline or lacks token' } })
        const r = await setProp(d, { siid: body.siid, piid: body.piid, value: body.value })
        write(200, r)
      } else if (url.pathname === '/api/v1/devices/invoke' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('invoke:' + ip, 20, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const body = JSON.parse(await this.readBody(req) || '{}')
        const d = this.deviceByDid(body.did)
        if (!d) return write(404, { error: { code: 'no_device' } })
        if (!this.lanReachable(d)) return write(200, { error: { code: 'unreachable', message: 'device offline or lacks token' } })
        const r = await invokeAction(d, { siid: body.siid, aiid: body.aiid, input: body.input })
        write(200, r)
      } else if (url.pathname === '/api/v1/devices/state' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('state:' + ip, 60, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const did = url.searchParams.get('did') || ''
        const d = this.deviceByDid(did)
        if (!d) return write(404, { error: { code: 'no_device' } })
        if (!this.lanReachable(d)) return write(200, { error: { code: 'unreachable', message: 'device offline or lacks token' } })
        let state
        try {
          if (classifyDevice(d.model) === 'light') state = await readLightState(d)
          else if (classifyDevice(d.model) === 'camera') state = await probeCamera(d)
          else state = await readLightState(d).catch(() => ({ power: null }))
        } catch {
          state = { error: 'failed to read device state' }
        }
        write(200, { did: String(d.did), state })
      } else if (url.pathname === '/api/v1/devices/action' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('action:' + ip, 40, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const body = JSON.parse(await this.readBody(req) || '{}')
        if (!body.did || !body.action) return write(422, { error: { code: 'bad_input' } })
        const d = this.deviceByDid(body.did)
        if (!d) return write(404, { error: { code: 'no_device' } })
        if (!this.lanReachable(d)) return write(200, { error: { code: 'unreachable', message: 'device offline or lacks token' } })
        if (classifyDevice(d.model) !== 'light') {
          return write(422, { error: { code: 'unsupported', message: 'action only supported for lights' } })
        }
        const result = await lightAction(d, body.action, body.value)
        if (result.error) return write(200, { error: { code: 'device', message: result.error } })
        write(200, { did: String(d.did), result })
      } else if (url.pathname === '/api/v1/ble/sensors' && req.method === 'GET') {
        // BLE sensors are invisible to the LAN miIO path (no ip/token), so they
        // get their own read route. Slow by nature: each sensor needs a scan
        // window before it can be connected, so keep this off auto-refresh.
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('ble:' + ip, 6, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const bleDevices = (this.store.devices ?? []).filter(
          (d) => String(d.did).startsWith('blt.') && d.mac,
        )
        if (bleDevices.length === 0) {
          return write(200, {
            ok: true, sensors: [],
            note: 'no BLE device carries a known MAC yet; refresh the device list while signed in',
          })
        }
        const result = await readSensors(bleDevices.map((d) => d.mac))
        const byMac = new Map(bleDevices.map((d) => [String(d.mac).toUpperCase(), d]))
        const sensors = (result.sensors ?? []).map((sensor) => {
          const device = byMac.get(String(sensor.mac).toUpperCase())
          return {
            ...sensor,
            name: device?.name ?? null,
            did: device?.did ?? null,
            model: device?.model ?? null,
          }
        })
        write(200, {
          ok: result.ok !== false,
          error: result.error ?? null,
          interpreter: result.interpreter ?? null,
          sensors,
        })
      } else if (url.pathname === '/api/v1/ble/scan' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('blescan:' + ip, 6, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const seconds = Math.min(30, Math.max(3, Number(url.searchParams.get('seconds') || 8)))
        const result = await scanDevices(seconds)
        write(200, {
          ok: result.ok !== false,
          error: result.error ?? null,
          interpreter: result.interpreter ?? null,
          devices: result.devices ?? [],
        })
      } else if (url.pathname === '/api/v1/camera/snapshot' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.store.session) return write(401, { error: { code: 'not_signed_in' } })
        if (!this.rateLimit('snap:' + ip, 30, 60000)) return write(429, { error: { code: 'rate_limited' } })
        const stream = url.searchParams.get('stream') || 'camera'
        if (!STREAM_RE.test(stream)) return write(422, { error: { code: 'bad_stream' } })
        const buf = await this.go2rtc.frame(stream)
        res.writeHead(200, { 'content-type': 'image/jpeg', 'cache-control': 'no-store' })
        res.end(buf)
      } else if (url.pathname === '/api/v1/camera/live' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.store.session) return write(401, { error: { code: 'not_signed_in' } })
        if (this.liveCount >= 2) return write(429, { error: { code: 'busy', message: 'too many live streams' } })
        const stream = url.searchParams.get('stream') || 'camera'
        if (!STREAM_RE.test(stream)) return write(422, { error: { code: 'bad_stream' } })
        const fps = Math.min(4, Math.max(0.2, Number(url.searchParams.get('fps') || 1)))
        this.liveCount += 1
        const headers = { 'content-type': 'multipart/x-mixed-replace; boundary=frame', 'cache-control': 'no-store' }
        if (origin) headers['access-control-allow-origin'] = origin
        res.writeHead(200, headers)
        let closed = false
        req.on('close', () => { closed = true; this.liveCount = Math.max(0, this.liveCount - 1) })
        let lastError = 0
        while (!closed) {
          try {
            const frame = await this.go2rtc.frame(stream)
            res.write(`--frame\r\ncontent-type: image/jpeg\r\ncontent-length: ${frame.length}\r\n\r\n`)
            res.write(frame)
            res.write('\r\n')
            if (res.writableNeedDrain) await new Promise((r) => res.once('drain', r))
          } catch (e) {
            if (Date.now() - lastError > 5000) { try { res.write('--frame\r\ncontent-type: text/plain\r\n\r\nstream-error\r\n\r\n') } catch { /* ignore */ } lastError = Date.now() }
          }
          await new Promise((r) => setTimeout(r, 1000 / fps))
        }
        try { res.end() } catch { /* already closed */ }
      } else if (url.pathname === '/api/v1/camera/record' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.store.session) return write(401, { error: { code: 'not_signed_in' } })
        if (!this.rateLimit('rec:' + ip, 6, 600000)) return write(429, { error: { code: 'rate_limited' } })
        const body = JSON.parse(await this.readBody(req) || '{}')
        const seconds = Math.min(600, Math.max(1, Number(body.seconds) || 15))
        const stream = body.stream || 'camera'
        if (!STREAM_RE.test(stream)) return write(422, { error: { code: 'bad_stream' } })
        const rec = await this.go2rtc.record({
          seconds,
          stream,
          ffmpegPath: this.ffmpegPath,
        })
        write(200, { name: rec.name, rel: 'recordings/' + rec.name, size: rec.size, seconds: rec.seconds, ok: true })
      } else if (url.pathname === '/api/v1/recordings' && req.method === 'GET') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        write(200, { recordings: this.listRecordings(), dir: this.recordingsDir() })
      } else if (url.pathname === '/api/v1/recordings/open' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        const dir = this.recordingsDir()
        if (!dir) return write(422, { error: { code: 'no_dir' } })
        try {
          const child = spawn('explorer.exe', [dir], { detached: true, stdio: 'ignore', windowsHide: true })
          child.unref()
          write(200, { opened: true, dir })
        } catch (e) { write(500, { error: { code: 'open_failed' } }) }
      } else if (url.pathname === '/api/v1/recordings/delete' && req.method === 'POST') {
        if (!authed) return write(401, { error: { code: 'bad_key', message: 'unauthorized' } })
        if (!this.rateLimit('delrec:' + ip, 20, 600000)) return write(429, { error: { code: 'rate_limited' } })
        const body = JSON.parse(await this.readBody(req) || '{}')
        const r = this.deleteRecording(String(body.name || ''))
        write(r.error ? 400 : 200, r)
      } else {
        write(404, { error: { code: 'not_found', message: 'route not found' } })
      }
    } catch (e) {
      // Generic error: never leak internals to the client.
      write(500, { error: { code: 'internal', message: 'request failed' } })
    } finally {
      const line = JSON.stringify({
        ts: new Date().toISOString(), m: req.method, p: url.pathname, s: res.statusCode,
        ms: Date.now() - started, o: Boolean(origin), a: authed,
      })
      console.log(line)
      if (this.auditPath) { try { fs.appendFileSync(this.auditPath, line + '\n') } catch { /* best effort */ } }
    }
  }

  start() {
    this.server = http.createServer((req, res) => { void this.handle(req, res) })
    return new Promise((resolve, reject) => {
      this.server.once('error', reject)
      this.server.listen(this.port, this.host, () => {
        console.log(JSON.stringify({ ts: new Date().toISOString(), m: 'bridge', p: `listening on ${this.host}:${this.port}` }))
        resolve(this.server.address())
      })
    })
  }

  close() {
    clearInterval(this.sweepTimer)
    return new Promise((r) => this.server?.close(r))
  }
}

/** Standalone launcher: `node bridge.js` starts the service. */
if (process.argv[1] && process.argv[1].endsWith('bridge.js')) {
  const bridge = new Bridge()
  bridge.start().catch((e) => { console.error('bridge failed to start: ' + e.message); process.exit(1) })
}