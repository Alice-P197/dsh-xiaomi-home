/**
 * Xiaomi Cloud client (pure Node, zero deps): QR login, signed API calls,
 * home + device listing. Ported 1:1 from the algorithm of the widely used
 * python token extractor (algorithm is public knowledge), reimplemented here
 * in JS with explicit allowlist outbound policy.
 *
 * Outbound allowlist (the ONLY hosts this module ever contacts):
 *   - account.xiaomi.com            (QR metadata, login)
 *   - *.mi.com / *.xiaomi.com       (QR image, long-poll, service token)
 *   - api.io.mi.com / <cc>.api.io.mi.com (signed API)
 * Requests to any other host throw before the socket is opened.
 *
 * Secrets (ssecurity, passToken, serviceToken, device tokens) must never be
 * logged or rendered into responses meant for the UI.
 */

import crypto from 'node:crypto'

const ALLOWED_HOST_RE = /(^|\.)(mi\.com|xiaomi\.com|io\.mi\.com)$/

function assertAllowedUrl(rawUrl) {
  let host
  try {
    host = new URL(rawUrl).hostname
  } catch {
    throw new Error('url-policy: malformed URL refused')
  }
  if (!ALLOWED_HOST_RE.test(host)) {
    throw new Error('url-policy: host not on allowlist: ' + host)
  }
  return rawUrl
}

const b64decode = (s) => Buffer.from(s, 'base64')
const b64encode = (b) => Buffer.from(b).toString('base64')

/** Pure-JS RC4 with the standard 1024-byte drop (xiaomiio's cipher). */
function rc4Drop(key, data, encrypt = true) {
  // Xiaomi uses the BASE64-DECODED signedNonce bytes as the RC4 key
  // (token_extractor: ARC4.new(base64.b64decode(password))).
  const keyBuf = Buffer.isBuffer(key) ? key : b64decode(String(key))
  const input = encrypt ? Buffer.from(data, 'utf8') : b64decode(data)
  const S = new Uint8Array(256)
  for (let i = 0; i < 256; i++) S[i] = i
  let j = 0
  for (let i = 0; i < 256; i++) {
    j = (j + S[i] + keyBuf[i % keyBuf.length]) & 0xff
    const t = S[i]; S[i] = S[j]; S[j] = t
  }
  let x = 0, y = 0
  const out = Buffer.alloc(input.length)
  // Skip the first 1024 keystream bytes, then XOR the payload.
  for (let n = -1024; n < input.length; n++) {
    x = (x + 1) & 0xff
    y = (y + S[x]) & 0xff
    const t = S[x]; S[x] = S[y]; S[y] = t
    if (n >= 0) out[n] = input[n] ^ S[(S[x] + S[y]) & 0xff]
  }
  return out
}

function generateAgent() {
  const id = Array.from({ length: 13 }, () => String.fromCharCode(65 + Math.floor(Math.random() * 5))).join('')
  const text = Array.from({ length: 18 }, () => String.fromCharCode(97 + Math.floor(Math.random() * 26))).join('')
  return `${text}-${id} APP/com.xiaomi.mihome APPV/10.5.201`
}

const generateDeviceId = () =>
  Array.from({ length: 6 }, () => String.fromCharCode(97 + Math.floor(Math.random() * 26))).join('')

function generateNonce(millis) {
  const rnd = crypto.randomBytes(8)
  const ts = Buffer.alloc(4)
  ts.writeUInt32BE(Math.floor(millis / 60000), 0)
  return b64encode(Buffer.concat([rnd, ts]))
}

const signedNonce = (ssecurity, nonce) =>
  b64encode(crypto.createHash('sha256').update(b64decode(ssecurity)).update(b64decode(nonce)).digest())

function generateEncSignature(url, method, signedNonce, params) {
  const path = url.split('com')[1].replace('/app/', '/')
  const parts = [method.toUpperCase(), path]
  for (const k of Object.keys(params)) parts.push(`${k}=${params[k]}`)
  parts.push(signedNonce)
  const sig = crypto.createHash('sha1').update(parts.join('&')).digest()
  return b64encode(sig)
}

function generateEncParams(url, method, signedNonce, nonce, params, ssecurity) {
  const out = { ...params }
  out.rc4_hash__ = generateEncSignature(url, method, signedNonce, out)
  for (const k of Object.keys(out)) {
    out[k] = rc4Drop(signedNonce, out[k], true).toString('base64')
  }
  out.signature = generateEncSignature(url, method, signedNonce, out)
  out.ssecurity = ssecurity
  out._nonce = nonce
  return out
}

/** Minimal cookie jar for the few XiaoMi flows that need cross-request cookies. */
class CookieJar {
  constructor() { this.map = new Map() }
  absorb(setCookieHeader) {
    if (!setCookieHeader) return
    const all = Array.isArray(setCookieHeader) ? setCookieHeader : [setCookieHeader]
    for (const raw of all) {
      const pair = raw.split(';')[0]
      const eq = pair.indexOf('=')
      if (eq < 1) continue
      this.map.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim())
    }
  }
  header() {
    return [...this.map.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
  }
}

export class XiaomiCloud {
  constructor({ timeoutMs = 15000 } = {}) {
    this.timeoutMs = timeoutMs
    this.agent = generateAgent()
    this.deviceId = generateDeviceId()
    this.jar = new CookieJar()
    this.userId = null
    this.ssecurity = null
    this.passToken = null
    this.serviceToken = null
  }

  /**
   * Fetch with redirects re-validated against the domain allowlist. We never
   * auto-follow: every hop's target must pass assertAllowedUrl, so a 3xx to an
   * unexpected host (SSRF via redirect) is refused. Max 4 hops.
   */
  async _fetchGuarded(url, init = {}) {
    let current = url
    for (let hop = 0; hop < 4; hop++) {
      const target = assertAllowedUrl(current)
      const res = await fetch(target, { ...init, redirect: 'manual' })
      if (res.status >= 300 && res.status < 400) {
        const loc = res.headers.get('location')
        if (!loc) return res
        current = new URL(loc, target).href
        continue
      }
      return res
    }
    throw new Error('too many redirects')
  }

  async _get(url, extraHeaders = {}) {
    const target = assertAllowedUrl(url)
    const res = await this._fetchGuarded(target, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        'User-Agent': this.agent,
        Cookie: this.jar.header(),
        ...extraHeaders,
      },
    })
    this.jar.absorb(res.headers.getSetCookie?.() ?? [])
    const text = await res.text()
    if (res.status !== 200) throw new Error(`xiaomi http ${res.status}`)
    return text
  }

  async _getJson(url, extraHeaders = {}) {
    const text = await this._get(url, extraHeaders)
    return JSON.parse(text.replace(/^&&&START&&&/, ''))
  }

  /** Step 1: request QR metadata. Returns { qrUrl, loginUrl, lpUrl, timeout }. */
  async beginQrLogin() {
    const params = new URLSearchParams({
      _qrsize: '480',
      qs: '%3Fsid%3Dxiaomiio%26_json%3Dtrue',
      callback: 'https://sts.api.io.mi.com/sts',
      _hasLogo: 'false',
      sid: 'xiaomiio',
      serviceParam: '',
      _locale: 'en_GB',
      _dc: String(Date.now()),
    })
    const data = await this._getJson('https://account.xiaomi.com/longPolling/loginUrl?' + params.toString())
    this.qrUrl = data.qr
    this.loginUrl = data.loginUrl
    this.lpUrl = data.lp
    this.lpTimeout = data.timeout
    return { qrUrl: this.qrUrl, loginUrl: this.loginUrl }
  }

  /** Fetch the QR image bytes (PNG) for display. */
  async fetchQrImage() {
    if (!this.qrUrl) throw new Error('no qr ticket; call beginQrLogin first')
    const url = assertAllowedUrl(this.qrUrl)
    const res = await this._fetchGuarded(url, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: { 'User-Agent': this.agent, Cookie: this.jar.header() },
    })
    this.jar.absorb(res.headers.getSetCookie?.() ?? [])
    if (!res.ok) throw new Error('qr image http ' + res.status)
    return Buffer.from(await res.arrayBuffer())
  }

  /**
   * Step 2: wait for the phone to scan + confirm. Resolves when the account
   * session is established. Throws on timeout.
   */
  async waitForScan(onStatus) {
    if (!this.lpUrl) throw new Error('no long-poll url; call beginQrLogin first')
    const deadline = Date.now() + (this.lpTimeout ?? 120) * 1000
    let last = null
    while (Date.now() < deadline) {
      try {
        const text = await this._get(this.lpUrl)
        const data = JSON.parse(text.replace(/^&&&START&&&/, ''))
        last = data
        // A scan result carries a location; pending carries only error codes.
        if (data && data.location) break
      } catch (e) {
        onStatus?.({ phase: 'poll', detail: e.message })
      }
    }
    if (!last || !last.location) throw new Error('qr login timed out')
    this.userId = last.userId
    this.ssecurity = last.ssecurity
    this.passToken = last.passToken
    this.location = last.location
    // cUserId is required as a cookie by the device-list API ("no permit").
    this.cUserId = last.cUserId ?? this.cUserId ?? null
    // Diagnose the scan response shape: keys only, never values.
    this.scanKeys = last && typeof last === 'object' ? Object.keys(last) : null
    this.scanHasSsecurity = Boolean(last && last.ssecurity)
    onStatus?.({ phase: 'confirmed', userId: String(last.userId) })
  }

  /** Step 3: exchange the location URL for a serviceToken. */
  async fetchServiceToken() {
    if (!this.location) throw new Error('no location')
    const url = assertAllowedUrl(this.location)
    const res = await this._fetchGuarded(url, {
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        'User-Agent': this.agent,
        Cookie: this.jar.header(),
        'content-type': 'application/x-www-form-urlencoded',
      },
    })
    this.jar.absorb(res.headers.getSetCookie?.() ?? [])
    if (!res.ok) throw new Error('service token http ' + res.status)
    await res.arrayBuffer()
    this.serviceToken = this.jar.map.get('serviceToken') ?? null
    if (!this.serviceToken) throw new Error('service token missing from response')
    return this.serviceToken
  }

  /** Full QR flow: begin -> (frontend shows qr) -> wait -> serviceToken. */
  async qrLogin(onStatus) {
    await this.beginQrLogin()
    onStatus?.({ phase: 'qr-ready' })
    await this.waitForScan(onStatus)
    await this.fetchServiceToken()
    onStatus?.({ phase: 'done' })
    return {
      userId: this.userId,
      ssecurity: this.ssecurity,
      passToken: this.passToken,
      serviceToken: this.serviceToken,
    }
  }

  get apiHost() {
    return 'https://api.io.mi.com/app'
  }

  /** Full cookie set for signed API calls: login cookies + required fields. */
  cookieHeader() {
    const m = new Map(this.jar.map)
    m.set('userId', String(this.userId))
    if (this.cUserId) m.set('cUserId', String(this.cUserId))
    m.set('yetAnotherServiceToken', String(this.serviceToken))
    m.set('serviceToken', String(this.serviceToken))
    m.set('locale', 'en_GB')
    m.set('timezone', 'GMT+08:00')
    m.set('is_daylight', '1')
    m.set('dst_offset', '28800000')
    m.set('channel', 'MI_APP_STORE')
    return [...m.entries()].map(([k, v]) => `${k}=${v}`).join('; ')
  }

  async signedApi(apiPath, dataParam = '{}', country = 'cn') {
    if (!this.ssecurity || !this.serviceToken) throw new Error('not signed in')
    const host = country === 'cn' ? 'https://api.io.mi.com/app' : `https://${country}.api.io.mi.com/app`
    const url = host + apiPath
    assertAllowedUrl(url)
    const params = { data: dataParam }
    const millis = Date.now()
    const nonce = generateNonce(millis)
    const sign = signedNonce(this.ssecurity, nonce)
    const fields = generateEncParams(url, 'POST', sign, nonce, params, this.ssecurity)
    const query = new URLSearchParams(fields)
    const res = await this._fetchGuarded(url + '?' + query.toString(), {
      method: 'POST',
      signal: AbortSignal.timeout(this.timeoutMs),
      headers: {
        'User-Agent': this.agent,
        'Accept-Encoding': 'identity',
        'Content-Type': 'application/x-www-form-urlencoded',
        'x-xiaomi-protocal-flag-cli': 'PROTOCAL-HTTP2',
        'MIOT-ENCRYPT-ALGORITHM': 'ENCRYPT-RC4',
        Cookie: this.cookieHeader(),
      },
    })
    if (!res.ok) throw new Error('signed api http ' + res.status)
    const body = await res.text()
    const decrypted = rc4Drop(signedNonce(this.ssecurity, fields._nonce), body, false).toString('utf8')
    try {
      return JSON.parse(decrypted)
    } catch (e) {
      throw new Error(
        'signed api parse failed: http=' + res.status +
        ' bodyHead=' + JSON.stringify(body.slice(0, 80)) +
        ' plainHead=' + JSON.stringify(decrypted.slice(0, 80)) +
        ' (' + e.message + ')')
    }
  }

  /** List homes; normalizes the reference shape: home id is `id`, owner is the account user. */
  async listHomes(country = 'cn') {
    const r = await this.signedApi('/v2/homeroom/gethome',
      '{"fg": true, "fetch_share": true, "fetch_share_dev": true, "limit": 300, "app_ver": 7}', country)
    if (!r || r.code !== 0) throw new Error('listHomes failed: ' + JSON.stringify(r || {}).slice(0, 200))
    const homelist = r.result?.homelist ?? []
    // The API returns `id` for the home and no owner field; the owner of every
    // home the account can list is the signed-in user (matches the working
    // reference implementation: {"home_id": h["id"], "home_owner": userId}).
    return homelist.map((h) => ({
      ...h,
      home_id: h.id ?? h.home_id,
      owner_id: h.owner_id ?? this.userId,
    }))
  }

  /**
   * List devices for a home. Returns normalized entries with the fields the
   * LAN client needs: did, name, model, ip, token, plus cloud metadata.
   */
  async listDevices(home, country = 'cn') {
    // Match the working reference: home_id / home_owner as STRINGS (the API
    // answers "no permit" when they arrive as JSON numbers).
    const data = JSON.stringify({
      home_owner: String(home.owner_id),
      home_id: String(home.home_id),
      limit: 200,
      get_split_device: true,
      support_smart_home: true,
    })
    const r = await this.signedApi('/v2/home/home_device_list', data, country)
    if (!r || r.code !== 0) throw new Error('listDevices failed: ' + JSON.stringify(r || {}).slice(0, 200))
    const raw = [...(r.result?.device_info ?? [])]
    return raw.map((d) => ({
      did: String(d.did),
      name: d.name,
      model: d.model,
      // Cloud uses `localip`; keep `ip` for legacy shapes.
      ip: d.localip || d.ip || null,
      token: d.token || null,
      online: d.isOnline === 1,
      // MIoT spec URN — lets the plugin resolve human-readable property names.
      specType: d.spec_type || null,
      // BLE sensors expose no LAN ip/token but do publish their MAC; the BLE
      // reader needs it to resolve the GATT device.
      mac: d.mac || null,
      fw: d.fw_version || null,
      mcu: d.mcu_version || null,
      parentId: d.parent_id ? String(d.parent_id) : null,
    }))
  }
}

/** Normalize device metadata into the shape the bridge exposes over HTTP. */
export function publicDevice(d) {
  const kind = classifyDevice(d.model)
  return {
    did: d.did,
    name: d.name,
    model: d.model,
    online: d.online ?? true,
    ip: d.ip ?? null,
    fw: d.fw ?? null,
    kind,
    // BLE sensors never have an ip/token, so `online` can only ever be false for
    // them; `ble` tells the panel that the Bluetooth read path applies instead.
    mac: d.mac ?? null,
    ble: kind === 'sensor' && Boolean(d.mac) && String(d.did).startsWith('blt.'),
  }
}

export function classifyDevice(model = '') {
  if (model.includes('camera')) return 'camera'
  if (model.includes('light')) return 'light'
  if (model.includes('microwave') || model.includes('oven')) return 'appliance'
  if (model.includes('router')) return 'router'
  if (model.includes('scale') || model.includes('sensor') || model.includes('watch')) return 'sensor'
  return 'other'
}