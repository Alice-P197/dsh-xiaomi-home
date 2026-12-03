/**
 * go2rtc integration: detection, config writing, snapshot, live stream and
 * recording via go2rtc's local HTTP API. go2rtc is the optional camera
 * component; everything else in this plugin works without it.
 *
 * The bridge only ever talks to go2rtc at 127.0.0.1 (or a host the user
 * explicitly configures). Stream secrets (the Xiaomi passToken embedded in
 * the stream URL) never leave this machine.
 */

import fs from 'node:fs'
import path from 'node:path'
import { spawn } from 'node:child_process'

export class Go2rtc {
  constructor({ baseUrl = 'http://127.0.0.1:1984', dataDir = null } = {}) {
    this.baseUrl = baseUrl
    this.dataDir = dataDir
  }

  async ping() {
    try {
      const res = await fetch(this.baseUrl + '/api', { signal: AbortSignal.timeout(2500) })
      if (!res.ok) return { ok: false, error: 'http ' + res.status }
      const info = await res.json()
      return { ok: true, version: info.version, host: info.host }
    } catch (e) {
      return { ok: false, error: e.message }
    }
  }

  /** Single JPEG frame for the named stream (default `camera`). */
  async frame(stream = 'camera') {
    const url = `${this.baseUrl}/api/frame.jpeg?src=${encodeURIComponent(stream)}`
    const res = await fetch(url, { signal: AbortSignal.timeout(8000) })
    if (!res.ok) throw new Error('frame http ' + res.status)
    const buf = Buffer.from(await res.arrayBuffer())
    if (buf.length < 100) throw new Error('frame too small')
    return buf
  }

  /**
   * Record `seconds` of the named stream to dataDir/recordings as mp4.
   * Uses ffmpeg (must be on PATH or passed via ffmpegPath) pulling the TS
   * output of go2rtc; stream copy is used (no transcoding).
   */
  async record({ seconds = 15, stream = 'camera', ffmpegPath = 'ffmpeg', onSegment } = {}) {
    if (!this.dataDir) throw new Error('record: no dataDir')
    const dir = path.join(this.dataDir, 'recordings')
    fs.mkdirSync(dir, { recursive: true })
    const name = `rec-${new Date().toISOString().replace(/[:.]/g, '-')}.mp4`
    const out = path.join(dir, name)
    const tsUrl = `${this.baseUrl}/api/stream.ts?src=${encodeURIComponent(stream)}`
    const args = ['-hide_banner', '-loglevel', 'error', '-y', '-i', tsUrl, '-t', String(seconds),
      '-c', 'copy', '-movflags', '+faststart', out]
    return new Promise((resolve, reject) => {
      const child = spawn(ffmpegPath, args, { windowsHide: true })
      let stderr = ''
      child.stderr.on('data', (d) => { stderr += d.toString() })
      const timer = setTimeout(() => child.kill('SIGKILL'), seconds * 1000 + 15000)
      child.on('error', (e) => { clearTimeout(timer); reject(new Error('ffmpeg: ' + e.message)) })
      child.on('close', (code) => {
        clearTimeout(timer)
        if (code !== 0) reject(new Error('ffmpeg exited ' + code + ': ' + stderr.slice(-400)))
        else {
          const size = fs.statSync(out).size
          resolve({ file: out, name, size, seconds })
        }
      })
    })
  }
}