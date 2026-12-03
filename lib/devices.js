/**
 * Device drivers: model-specific miIO control and state reading for the
 * hardware families this plugin supports out of the box. Anything not listed
 * here falls back to the generic MIoT get_properties probe.
 *
 * Known families (tested on real hardware 2026-12):
 *   yeelink.light.lamp27 / bslamp2  -> legacy get_prop + set_power/set_bright/set_ct
 *   xiaomi.light.lamp31             -> MIoT get_properties / set_properties (siid 2)
 *   chuangmi.camera.069a01          -> MIoT read-only probe (video is P2P)
 */

import { call } from './miio.js'

const POWER_ALLOWED = new Set(['on', 'off', true, false, 1, 0])

function clampInt(value, min, max) {
  const n = Math.round(Number(value))
  if (!Number.isFinite(n)) throw new Error(`invalid number: ${value}`)
  return Math.min(max, Math.max(min, n))
}

/** Read the on-state of the device using its supported method. */
export async function readPower(device) {
  const { ip, token, did, model } = device
  const r = await call(ip, token, did, 'get_prop', ['power'], 4000)
  if (r.error) return { error: r.error }
  if (r.json?.error) return { error: 'device: ' + JSON.stringify(r.json.error) }
  const v = r.json?.result?.[0]
  if (v === undefined) return { error: 'no power field' }
  return { power: v === 'on' || v === true || v === 1 || v === '1' }
}

export async function setPower(device, value) {
  if (!POWER_ALLOWED.has(value)) return { error: `bad power value: ${String(value)}` }
  const on = value === 'on' || value === true || value === 1
  const v = on ? 'on' : 'off'
  const r = await call(device.ip, device.token, device.did, 'set_power', [v], 4000)
  if (r.error) return { error: r.error }
  if (r.json?.error) return { error: 'device: ' + JSON.stringify(r.json.error) }
  return { power: on }
}

export async function setBrightness(device, value) {
  const bright = clampInt(value, 1, 100)
  // bslamp2 family ignores brightness while off: power on first, then set.
  const r1 = await call(device.ip, device.token, device.did, 'set_power', ['on'], 4000)
  if (r1.error) return { error: 'power-on: ' + r1.error }
  const r2 = await call(device.ip, device.token, device.did, 'set_bright', [bright], 4000)
  if (r2.error) return { error: r2.error }
  return { brightness: bright, power: true }
}

export async function setCt(device, value) {
  const ct = clampInt(value, 1700, 6500)
  const r = await call(device.ip, device.token, device.did, 'set_ct', [ct], 4000)
  if (r.error) return { error: r.error }
  if (r.json?.error) return { error: 'device: ' + JSON.stringify(r.json.error) }
  return { ct }
}

/** MIoT style read for lamp31: siid 2 piid 1..3 = power/brightness/ct. */
export async function readMiotLight(device) {
  const props = [
    { did: String(device.did), siid: 2, piid: 1 },
    { did: String(device.did), siid: 2, piid: 2 },
    { did: String(device.did), siid: 2, piid: 3 },
  ]
  const r = await call(device.ip, device.token, device.did, 'get_properties', props, 5000)
  if (r.error) return { error: r.error }
  const result = r.json?.result ?? []
  const map = {}
  for (const item of result) if (item?.code === 0) map[item.piid] = item.value
  return {
    power: map[1] === true || map[1] === 1,
    brightness: map[2],
    ct: map[3],
  }
}

/** Miot light write (lamp31): set_properties on siid 2. */
async function setMiotLight(device, patch) {
  const props = Object.entries(patch).map(([piid, value]) => ({
    did: String(device.did), siid: 2, piid: Number(piid), value,
  }))
  const r = await call(device.ip, device.token, device.did, 'set_properties', props, 5000)
  if (r.error) return { error: r.error }
  if (r.json?.result) {
    for (const item of r.json.result) if (item?.code !== 0) return { error: 'miot set failed piid=' + item?.piid }
  }
  return patch
}

/** Read state for any known light model. */
export async function readLightState(device) {
  if (device.model === 'xiaomi.light.lamp31') return readMiotLight(device)
  if (device.model === 'yeelink.light.bslamp2') {
    const r = await call(device.ip, device.token, device.did, 'get_prop', ['power', 'bright', 'ct'], 4000)
    if (r.error) return { error: r.error }
    const [power, bright, ct] = r.json?.result ?? []
    return { power: power === 'on', brightness: bright, ct }
  }
  // default legacy
  const r = await call(device.ip, device.token, device.did, 'get_prop', ['power', 'bright', 'ct'], 4000)
  if (r.error) return { error: r.error }
  const [power, bright, ct] = r.json?.result ?? []
  return { power: power === 'on', brightness: bright, ct }
}

/** Apply one named action to a light. Returns the new state on success. */
export async function lightAction(device, action, value) {
  if (device.model === 'xiaomi.light.lamp31') {
    // MIoT-only device.
    const patch = {}
    if (action === 'power') patch[1] = value === 'on' || value === true || value === 1
    else if (action === 'brightness') patch[2] = clampInt(value, 1, 100)
    else if (action === 'ct') patch[3] = clampInt(value, 1700, 6500)
    else return { error: `unknown action: ${action}` }
    const r = await setMiotLight(device, patch)
    if (r.error) return r
    return readLightState(device)
  }
  if (action === 'power') {
    const r = await setPower(device, value)
    if (r.error) return r
    return readLightState(device)
  }
  if (action === 'brightness') {
    const r = await setBrightness(device, value)
    if (r.error && !String(r.error).includes('timeout')) return r
    return readLightState(device)
  }
  if (action === 'ct') {
    const r = await setCt(device, value)
    if (r.error) return r
    return readLightState(device)
  }
  return { error: `unknown action: ${action}` }
}

/** Probe a camera's MIoT service table (best-effort; used by status panel). */
export async function probeCamera(device) {
  const props = []
  for (let siid = 2; siid <= 6; siid++) {
    for (let piid = 1; piid <= 4; piid++) props.push({ did: String(device.did), siid, piid })
  }
  const r = await call(device.ip, device.token, device.did, 'get_properties', props, 6000)
  if (r.error) return { error: r.error }
  const ok = (r.json?.result ?? []).filter((x) => x?.code === 0)
  return { services: ok.length, sample: ok.slice(0, 8).map((x) => ({ siid: x.siid, piid: x.piid, value: x.value })) }
}

/**
 * Generic MIoT capability probe — works for ANY Xiaomi device, no model table.
 * MIoT devices answer get_properties; legacy devices (e.g. bslamp2) time out
 * and fall back to get_prop. A 2.5s pilot decides which protocol applies.
 */
export async function probeAllProps(device, { maxSiid = 8, maxPiid = 8 } = {}) {
  const did = String(device.did)
  const pilot = await call(device.ip, device.token, device.did, 'get_properties', [
    { did, siid: 2, piid: 1 }, { did, siid: 2, piid: 2 },
  ], 2500)
  if (pilot.error) {
    const leg = await call(device.ip, device.token, device.did, 'get_prop', ['power', 'bright', 'ct'], 4000)
    if (leg.error) return { error: leg.error, mode: 'legacy' }
    const [power, bright, ct] = leg.json?.result ?? []
    return {
      did, mode: 'legacy',
      properties: [
        { siid: 2, piid: 1, value: power === 'on' },
        { siid: 2, piid: 2, value: bright },
        { siid: 2, piid: 3, value: ct },
      ].filter((x) => x.value !== undefined),
    }
  }
  const out = []
  for (let siid = 1; siid <= maxSiid; siid++) {
    const props = []
    for (let piid = 1; piid <= maxPiid; piid++) props.push({ did, siid, piid })
    const r = await call(device.ip, device.token, device.did, 'get_properties', props, 3000)
    if (r.error) break // device dropped; keep what we have
    for (const item of r.json?.result ?? []) {
      if (item?.code === 0 && item.value !== undefined) {
        out.push({ siid: item.siid, piid: item.piid, value: item.value })
      }
    }
  }
  return { did, mode: 'miot', properties: out }
}

/** Generic MIoT write: set one property. */
export async function setProp(device, { siid, piid, value }) {
  const s = Number(siid)
  const p = Number(piid)
  if (!Number.isInteger(s) || !Number.isInteger(p) || s < 1 || p < 1) return { error: 'invalid siid/piid' }
  const props = [{ did: String(device.did), siid: s, piid: p, value }]
  const r = await call(device.ip, device.token, device.did, 'set_properties', props, 5000)
  if (r.error) return { error: r.error }
  const item = (r.json?.result ?? [])[0]
  if (item && item.code !== 0) return { error: 'device rejected (code ' + item.code + ')' }
  return { ok: true, siid: s, piid: p, value }
}

/** Generic MIoT action invoke. */
export async function invokeAction(device, { siid, aiid, input }) {
  const s = Number(siid)
  const a = Number(aiid)
  if (!Number.isInteger(s) || !Number.isInteger(a) || s < 1 || a < 1) return { error: 'invalid siid/aiid' }
  const r = await call(device.ip, device.token, device.did, 'action', { siid: s, aiid: a, in: input ?? {} }, 8000)
  if (r.error) return { error: r.error }
  if (r.json?.error) return { error: 'device: ' + JSON.stringify(r.json.error) }
  return { ok: true, result: r.json?.result ?? null }
}