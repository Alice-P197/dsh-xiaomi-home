/**
 * Xiaomi BLE sensor reader — Node side.
 *
 * The measurement itself lives in lib/ble.py because Windows has no dependable
 * pure-Node BLE stack (noble needs a native build; the WinRT objects cannot be
 * cast out of PowerShell reliably). Python + bleak is the path that actually
 * works, so this module stays a thin, optional adapter:
 *
 *   - if Python or bleak is missing, every call resolves to { ok:false, error }
 *     and the rest of the plugin keeps working untouched;
 *   - the interpreter can be pinned with XIAOMI_BLE_PYTHON.
 */
import { spawn } from 'node:child_process'
import path from 'node:path'
import { fileURLToPath } from 'node:url'

const HERE = path.dirname(fileURLToPath(import.meta.url))
const BLE_SCRIPT = path.join(HERE, 'ble.py')

/** Interpreter candidates, most specific first. */
function pythonCandidates(configured) {
  return [
    configured,
    process.env.XIAOMI_BLE_PYTHON,
    process.env.PYTHON,
    'python',
    'python3',
  ].filter(Boolean)
}

function runPython(interpreter, args, timeoutMs) {
  return new Promise((resolve) => {
    let child
    try {
      child = spawn(interpreter, [BLE_SCRIPT, ...args], { windowsHide: true })
    } catch (error) {
      resolve({ ok: false, error: `spawn failed: ${error.message}` })
      return
    }
    let stdout = ''
    let stderr = ''
    const timer = setTimeout(() => {
      try { child.kill() } catch { /* already gone */ }
    }, timeoutMs)
    child.stdout.setEncoding('utf8')
    child.stderr.setEncoding('utf8')
    child.stdout.on('data', (chunk) => { stdout += chunk })
    child.stderr.on('data', (chunk) => { stderr += chunk })
    child.on('error', (error) => {
      clearTimeout(timer)
      resolve({ ok: false, error: `cannot run '${interpreter}': ${error.message}` })
    })
    child.on('close', (code) => {
      clearTimeout(timer)
      try {
        resolve(JSON.parse(stdout))
      } catch {
        resolve({ ok: false, error: `ble.py exited ${code}: ${(stderr || stdout || 'no output').slice(0, 300)}` })
      }
    })
  })
}

/** Try each interpreter until one produces a usable answer. */
async function withFallback(args, { configured, timeoutMs } = {}) {
  let last = { ok: false, error: 'no python interpreter available' }
  for (const interpreter of pythonCandidates(configured)) {
    const result = await runPython(interpreter, args, timeoutMs ?? 120000)
    // A real answer (even "sensor not found") means the interpreter works;
    // only interpreter-level failures should trigger the next candidate.
    if (result && result.ok !== undefined) return { ...result, interpreter }
    last = result
  }
  return { ...last, note: 'set XIAOMI_BLE_PYTHON to a Python 3 with the bleak package' }
}

export async function readSensors(macs, options = {}) {
  if (!Array.isArray(macs) || macs.length === 0) {
    return { ok: false, error: 'no sensor MACs configured' }
  }
  return withFallback(macs, { ...options, timeoutMs: options.timeoutMs ?? 120000 })
}

export async function scanDevices(seconds = 8, options = {}) {
  return withFallback(['--scan', String(seconds)], { ...options, timeoutMs: 60000 })
}
