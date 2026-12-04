/**
 * Xiaomi Home — Host half.
 *
 * Responsible for:
 *   1. Generating + vaulting the bridge encryption key (DSH credentials),
 *      applying once to the encrypted-at-rest store.
 *   2. Ensuring the local bridge process is up (loopback only, see lib/bridge.js),
 *      spawned with the vaulted secrets injected via env — nothing secret is
 *      written into this package or any config file.
 *   3. Registering agent tools so the model can control devices, pull camera
 *      frames/recordings, and drive the QR login.
 *
 * Privacy rules enforced here (mirrored by the UI):
 *   - Camera frames/recordings are only ever fetched on an explicit call.
 *   - Tool payloads are bounded; no device tokens ever appear in results.
 */

import { spawn } from 'node:child_process'
import crypto from 'node:crypto'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

import { defineTool } from '@deepseek-ai/dsh-tools'
import { credentialKey } from '@deepseek-ai/dsh-credentials'

export const name = 'xiaomi-home'
export const inject = ['tools', 'credentials']

const BRIDGE_PORT = Number(process.env.XIAOMI_BRIDGE_PORT ?? 1985)
const BRIDGE_BASE = `http://127.0.0.1:${BRIDGE_PORT}`
const __dirname = path.dirname(fileURLToPath(import.meta.url))

/** One-way derivation matching lib/bridge.js: HTTP auth key != disk key. */
function bridgeAuthKey(seed) {
  return crypto.createHash('sha256').update(String(seed) + ':bridge-auth').digest('hex')
}

function profileDataDir(override) {
  if (override) return override
  // Data lives under the active profile when the Host environment exposes it;
  // otherwise falls back to ~/.dsh/data. Configurable via config.dataDir.
  const profile = process.env.DSH_PROFILE_DIR
  const base = profile && fs.existsSync(profile)
    ? path.join(profile, 'data')
    : path.join(os.homedir(), '.dsh', 'data')
  fs.mkdirSync(base, { recursive: true })
  return base
}

let CONFIG_DATA_DIR = null // set from apply(config) once

function dataDir() {
  const dir = path.join(profileDataDir(CONFIG_DATA_DIR), 'xiaomi-home')
  fs.mkdirSync(dir, { recursive: true })
  return dir
}

/** Read (or create once) the vaulted bridge key. */
async function ensureBridgeKey(ctx) {
  const key = credentialKey('xiaomi-home', 'bridge-key')
  const rec = await ctx.credentials.readRecord(key)
  if (rec?.payload?.key) return rec.payload.key
  const generated = crypto.randomBytes(32).toString('hex')
  await ctx.credentials.modifyRecord(key, async () => ({ kind: 'secret', payload: { key: generated } }))
  return generated
}

async function bridgeAlive() {
  try {
    const res = await fetch(BRIDGE_BASE + '/api/v1/health', { signal: AbortSignal.timeout(2000) })
    return res.ok
  } catch {
    return false
  }
}

function bridgeScript() {
  return path.join(__dirname, 'lib', 'bridge.js')
}

async function startBridge(ctx, config) {
  if (await bridgeAlive()) return { started: false }
  if (config.autoStartBridge === false) return { started: false, skipped: true }
  const key = await ensureBridgeKey(ctx)
  const child = spawn(process.execPath, [bridgeScript()], {
    windowsHide: true,
    detached: false,
    env: {
      ...process.env,
      ELECTRON_RUN_AS_NODE: '1',
      BRIDGE_PORT: String(BRIDGE_PORT),
      XIAOMI_DATA_DIR: dataDir(),
      XIAOMI_STORE_KEY: key,
      // Note: no BRIDGE_KEY is injected — the bridge derives its HTTP auth
      // key from XIAOMI_STORE_KEY itself (key separation, lib/bridge.js).
      GO2RTC_URL: config.go2rtcUrl ?? 'http://127.0.0.1:1984',
      FFMPEG_PATH: config.ffmpegPath ?? process.env.FFMPEG_PATH ?? 'ffmpeg',
      RECORD_TTL_HOURS: String(config.recordTtlHours ?? 24),
      ALLOWED_ORIGINS: (config.allowedOrigins ?? [process.env.DSH_GUI_ORIGIN]).filter(Boolean).join(',') || undefined,
    },
    stdio: ['ignore', 'ignore', 'inherit'],
  })
  child.on('error', (e) => { ctx.logger?.warn?.('[xiaomi-home] bridge spawn failed: ' + e.message) })
  // Give the loopback server a moment to bind, then confirm.
  for (let i = 0; i < 20; i++) {
    await new Promise((r) => setTimeout(r, 250))
    if (await bridgeAlive()) return { started: true }
  }
  return { started: false, timedOut: true }
}

/** Bounded bridge request helper shared by the tools. */
async function bridgeJson(method, urlPath, body, key) {
  const options = {
    method,
    signal: AbortSignal.timeout(60000),
    headers: { 'content-type': 'application/json' },
  }
  if (key) options.headers['x-bridge-key'] = key
  if (body !== undefined) options.body = JSON.stringify(body)
  const res = await fetch(BRIDGE_BASE + urlPath, options)
  const text = await res.text()
  let json
  try { json = text ? JSON.parse(text) : {} } catch { json = { raw: text.slice(0, 200) } }
  if (!res.ok) {
    const err = json?.error?.message ?? (`bridge http ${res.status}`)
    throw new Error(err)
  }
  return json
}

export function apply(ctx, config = {}) {
  const secrets = { seed: null }
  CONFIG_DATA_DIR = config.dataDir ?? null

  /** Read the vaulted secret seed once; return the derived auth key. */
  async function agentAuthKey() {
    if (!secrets.seed) {
      const rec = await ctx.credentials.readRecord(credentialKey('xiaomi-home', 'bridge-key'))
      secrets.seed = rec?.payload?.key
    }
    return secrets.seed ? bridgeAuthKey(secrets.seed) : null
  }

  void startBridge(ctx, config)

  ctx.tools.register(defineTool({
    name: 'xiaomi_login',
    description: 'Manage the Xiaomi account session used by the plugin. begin starts a QR login (the user scans with the Mi Home app); status reports whether the session is ready; logout clears it. The session unlocks LAN device control and camera access.',
    parameters: {
      action: { type: 'string', enum: ['begin', 'status', 'logout'], description: 'begin = start QR login and return a ticket (user must scan); status = current session state; logout = sign out.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: true,
        properties: {
          ticket: { type: 'string' }, signedIn: { type: 'boolean' },
          message: { type: 'string' }, signInUrl: { type: 'string' },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    async execute(args) {
      if (args.action === 'begin') {
        const r = await bridgeJson('POST', '/api/v1/auth/qr-begin', {}, null)
        return {
          ticket: r.ticket,
          message: 'QR login started. Tell the user to scan the QR code shown in the category panel (Xiaomi Home) with the Mi Home app within 5 minutes.',
          signInUrl: `http://127.0.0.1:${BRIDGE_PORT}/api/v1/auth/qr-image?ticket=${r.ticket}`,
        }
      }
      if (args.action === 'logout') {
        await bridgeJson('POST', '/api/v1/auth/logout', {}, null)
        return { ok: true, message: 'Signed out. Camera and device control are disabled until the next login.' }
      }
      const h = await bridgeJson('GET', '/api/v1/health', undefined, null)
      return { signedIn: h.signedIn, store: h.store ?? {}, go2rtc: h.go2rtc ?? {} }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'xiaomi_devices',
    description: 'List every device of the signed-in Xiaomi home with liveness. This is model-agnostic — devices come from your account, never a hardcoded table. Lights, switches, appliances and cameras can be read/written through their MIoT properties (see xiaomi_control prop/invoke); the camera streams through go2rtc.',
    parameters: {
      ping: { type: 'boolean', description: 'LAN auto-discovery sweep (directed-broadcast hello, ~2.5s): finds every awake device, marks online state and corrects stale IPs.' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: false,
        properties: {
          devices: {
            type: 'array',
            items: {
              type: 'object',
              additionalProperties: false,
              properties: {
                name: { type: 'string' }, did: { type: 'string' }, model: { type: 'string' },
                kind: { type: 'string' }, online: { type: 'boolean' },
                ip: { oneOf: [{ type: 'string' }, { type: 'null' }] },
              },
            },
          },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    async execute(args) {
      const q = args.ping === true ? '?ping=1' : ''
      const r = await bridgeJson('GET', '/api/v1/devices' + q, undefined, null)
      return { devices: r.devices.map((d) => ({ name: d.name, did: d.did, model: d.model, kind: d.kind, online: d.online, ip: d.ip ?? null })) }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'xiaomi_control',
    description: 'Control any Xiaomi device over the LAN (miIO). Quick actions: power (on/off), brightness (1-100), ct (1700-6500K) for lights. Generic MIoT: action="prop" writes any property (needs siid/piid/value), action="invoke" runs any action (needs siid/aiid/input). Read the current properties first with xiaomi_camera snapshot? Use xiaomi_devices, then read properties via the panel or the bridge route /api/v1/devices/props. Only devices of the signed-in home found on the LAN are reachable.',
    parameters: {
      device: { type: 'string', description: 'Device id (did) from xiaomi_devices.' },
      action: { type: 'string', enum: ['power', 'brightness', 'ct', 'prop', 'invoke'], description: 'Quick light action, or generic prop/invoke.' },
      value: { oneOf: [{ type: 'string' }, { type: 'number' }], description: 'power: "on"|"off"; brightness: 1-100; ct: 1700-6500; prop: the new value.' },
      siid: { type: 'number', description: 'prop/invoke: MIoT service instance id (e.g. 2).' },
      piid: { type: 'number', description: 'prop: MIoT property instance id.' },
      aiid: { type: 'number', description: 'invoke: MIoT action instance id.' },
      input: { type: 'object', additionalProperties: true, description: 'invoke: action input object (usually {}).' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: true,
        properties: {
          did: { type: 'string' }, result: { type: 'object', additionalProperties: true },
          ok: { type: 'boolean' }, error: { type: 'string' },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    async execute(args) {
      const key = await agentAuthKey()
      if (args.action === 'prop') {
        const r = await bridgeJson('POST', '/api/v1/devices/set', {
          did: args.device, siid: args.siid, piid: args.piid, value: args.value,
        }, key)
        return { ok: Boolean(r.ok), did: args.device, result: r }
      }
      if (args.action === 'invoke') {
        const r = await bridgeJson('POST', '/api/v1/devices/invoke', {
          did: args.device, siid: args.siid, aiid: args.aiid, input: args.input ?? {},
        }, key)
        return { ok: Boolean(r.ok), did: args.device, result: r }
      }
      const r = await bridgeJson('POST', '/api/v1/devices/action', {
        did: args.device, action: args.action, value: args.value,
      }, key)
      return { did: r.did, result: r.result ?? r.error }
    },
  }))

  ctx.tools.register(defineTool({
    name: 'xiaomi_camera',
    description: 'Ask the Xiaomi camera for a frame, record a clip, or manage past recordings. snapshot returns a JPEG file you can view; record writes an mp4 of N seconds into local storage (TTL 24h default); recordings lists them; delete removes one. Frames/clips are only ever produced on an explicit call.',
    parameters: {
      action: { type: 'string', enum: ['snapshot', 'record', 'recordings', 'delete'], description: 'What to do.' },
      seconds: { type: 'number', description: 'record only: clip length in seconds (1-600, default 15).' },
      name: { type: 'string', description: 'delete only: recording file name from recordings.' },
      saveTo: { type: 'string', description: 'snapshot only: absolute destination path for the JPEG (default: plugin data dir).' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: true,
        properties: {
          file: { type: 'string' }, bytes: { type: 'number' }, name: { type: 'string' },
          rel: { type: 'string' }, size: { type: 'number' }, seconds: { type: 'number' },
          note: { type: 'string' }, recordings: { type: 'array', items: { type: 'object', additionalProperties: true } },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    async execute(args, exec) {
      const key = await agentAuthKey()
      if (args.action === 'snapshot') {
        // saveTo is model-controlled input: keep it inside the plugin data dir.
        if (args.saveTo) {
          const dd = path.resolve(dataDir())
          const abs = path.resolve(String(args.saveTo))
          if (abs !== dd && !abs.startsWith(dd + path.sep)) {
            throw new Error('saveTo must stay inside the plugin data dir')
          }
        }
        const headers = key ? { 'x-bridge-key': key } : {}
        const res = await fetch(`${BRIDGE_BASE}/api/v1/camera/snapshot`, { headers, signal: AbortSignal.timeout(15000) })
        if (!res.ok) throw new Error('snapshot failed: bridge http ' + res.status)
        const buf = Buffer.from(await res.arrayBuffer())
        let file
        if (args.saveTo) {
          file = path.resolve(String(args.saveTo))
          fs.mkdirSync(path.dirname(file), { recursive: true })
        } else {
          file = path.join(dataDir(), 'snapshots', `snap-${Date.now()}.jpg`)
          fs.mkdirSync(path.dirname(file), { recursive: true })
        }
        fs.writeFileSync(file, buf)
        return { file, bytes: buf.length, note: 'Frame saved locally; view it with the image tool.' }
      }
      if (args.action === 'record') {
        const seconds = Math.min(600, Math.max(1, Number(args.seconds) || 15))
        const r = await bridgeJson('POST', '/api/v1/camera/record', { seconds }, key)
        return { name: r.name, rel: r.rel, size: r.size, seconds: r.seconds, note: 'Saved locally; licensing: only you can access it (dataDir).' }
      }
      if (args.action === 'recordings') {
        const r = await bridgeJson('GET', '/api/v1/recordings', undefined, key)
        return { recordings: r.recordings ?? [] }
      }
      if (args.action === 'delete') {
        if (!args.name) throw new Error('delete requires the recording name')
        const r = await bridgeJson('POST', '/api/v1/recordings/delete', { name: args.name }, key)
        return r
      }
      throw new Error('unknown action')
    },
  }))

  ctx.tools.register(defineTool({
    name: 'xiaomi_sensors',
    description: 'Read the Xiaomi BLE sensors (temperature/humidity) directly over Bluetooth. action="read" (default) connects to each BLE device in the account and returns temperature, humidity and battery; action="scan" lists nearby BLE advertisements instead. This path is independent of the LAN miIO route — BLE sensors never expose an ip or token, so xiaomi_devices shows them as offline while this still works. Requires Python 3 with the bleak package (set XIAOMI_BLE_PYTHON if the interpreter is not on PATH). Slow: each sensor needs a scan window, so expect ~15-40s.',
    parameters: {
      action: { type: 'string', enum: ['read', 'scan'], description: 'read = measurements; scan = nearby advertisements.' },
      seconds: { type: 'number', description: 'scan only: scan duration in seconds (3-30, default 8).' },
    },
    output: {
      schema: {
        type: 'object',
        additionalProperties: true,
        properties: {
          ok: { type: 'boolean' }, error: { type: 'string' },
          sensors: { type: 'array', items: { type: 'object', additionalProperties: true } },
          devices: { type: 'array', items: { type: 'object', additionalProperties: true } },
        },
      },
      render: (_args, value) => [{ type: 'text', text: JSON.stringify(value, null, 2) }],
    },
    async execute(args) {
      const key = await agentAuthKey()
      if (args.action === 'scan') {
        const seconds = Math.min(30, Math.max(3, Number(args.seconds) || 8))
        const r = await bridgeJson('GET', '/api/v1/ble/scan?seconds=' + seconds, undefined, key)
        return { ok: r.ok !== false, error: r.error ?? undefined, devices: r.devices ?? [] }
      }
      const r = await bridgeJson('GET', '/api/v1/ble/sensors', undefined, key)
      return {
        ok: r.ok !== false,
        error: r.error ?? undefined,
        sensors: r.sensors ?? [],
        note: r.note,
      }
    },
  }))
}