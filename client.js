/**
 * Xiaomi Home — Client half.
 *
 * Registers the left-sidebar entry (sidebar.panellist, id `xiaomi-home`) and
 * the matching main-column panel (`main` keyed slot). The panel talks ONLY to
 * the local bridge at 127.0.0.1:1985. Browser-origin requests are trusted via
 * the bridge's CORS/Origin allowlist plus a short-lived CSRF token; no secrets
 * ever sit in this module.
 *
 * Privacy: the live camera <img> starts only when the user opens the panel,
 * a snapshot is fetched only on click, recording only on click, and clips have
 * a TTL on the bridge side. Frames are never cached here.
 */
window.__ModuleLoader__.load({
  id: '@local/xiaomi-home',
  factory(require) {
    const React = require('react');
    const { useState, useEffect, useCallback, useRef } = React;
    const h = React.createElement;

    const BASE = 'http://127.0.0.1:1985';
    const NS = 'xiaomiHome';

    const zh = {
      'panel.title': '小米智能家居',
      'login.hint': '用米家 App 扫描二维码登录；登录后本机自动发现并连接你的设备',
      'login.start': '重新生成二维码',
      'login.waiting': '等待扫码确认…（5 分钟内有效）',
      'login.success': '登录成功，正在同步设备…',
      'bridge.down': '本地桥接服务未运行，正在自动重试…',
      'bridge.retry': '立即重试',
      'loading': '加载中…',
      'logout': '退出登录',
      'dev.refresh': '刷新',
      'dev.scan': '自动发现',
      'dev.found': '发现',
      'dev.units': '台设备',
      'dev.syncFailed': '已登录，但还没有拿到设备列表。点「刷新」重试；若仍为空请检查网络或云端权限。',
      'dev.noProps': '没有可读属性',
      'dev.offline': '离线',
      'dev.more': '更多属性',
      'dev.less': '收起属性',
      'kind.light': '灯具', 'kind.camera': '摄像头', 'kind.appliance': '家电',
      'kind.router': '路由器', 'kind.sensor': '传感器', 'kind.other': '设备',
      'lamp.brightness': '亮度',
      'lamp.ct': '色温',
      'camera.title': '摄像头',
      'camera.liveOn': '停止画面', 'camera.liveOff': '实时画面',
      'camera.snapshot': '抓拍一帧',
      'camera.record': '录像', 'camera.recording': '录制中…',
      'camera.done': '录像完成',
      'camera.seconds': '秒',
      'camera.delete': '删除',
      'camera.empty': '暂无录像',
      'camera.offline': '摄像头离线（经 go2rtc 连接）',
    };
    const en = {
      'panel.title': 'Xiaomi Home',
      'login.hint': 'Scan with the Mi Home app; once signed in this machine auto-discovers and connects your devices',
      'login.start': 'Regenerate QR',
      'login.waiting': 'Waiting for scan confirmation… (valid 5 min)',
      'login.success': 'Signed in, syncing devices…',
      'bridge.down': 'Local bridge is not running, retrying automatically…',
      'bridge.retry': 'Retry now',
      'loading': 'Loading…',
      'logout': 'Sign out',
      'dev.refresh': 'Refresh',
      'dev.scan': 'Auto-discover',
      'dev.found': 'Found',
      'dev.units': 'devices',
      'dev.syncFailed': 'Signed in, but no devices yet. Tap Refresh; if it stays empty, check the network or cloud permission.',
      'dev.noProps': 'No readable properties',
      'dev.offline': 'Offline',
      'dev.more': 'More properties',
      'dev.less': 'Hide properties',
      'kind.light': 'Light', 'kind.camera': 'Camera', 'kind.appliance': 'Appliance',
      'kind.router': 'Router', 'kind.sensor': 'Sensor', 'kind.other': 'Device',
      'lamp.brightness': 'Brightness',
      'lamp.ct': 'Color temp',
      'camera.title': 'Camera',
      'camera.liveOn': 'Stop stream', 'camera.liveOff': 'Live view',
      'camera.snapshot': 'Snapshot',
      'camera.record': 'Record', 'camera.recording': 'Recording…',
      'camera.done': 'Recording saved',
      'camera.seconds': 's',
      'camera.delete': 'Del',
      'camera.empty': 'No recordings yet',
      'camera.offline': 'Camera offline (via go2rtc)',
    };

    /* ---------- bridge client (CSRF token for guarded routes) ---------- */

    let csrfToken = null;
    let csrfUntil = 0;
    // The bridge issues this token only to allowed Origins; hostile pages
    // cannot read the response (CORS), so remote CSRF is rejected.
    async function ensureToken() {
      if (csrfToken && Date.now() < csrfUntil) return csrfToken;
      csrfToken = null;
      try {
        const r = await fetch(BASE + '/api/v1/csrf', { method: 'GET' });
        if (r.ok) {
          const j = await r.json();
          csrfToken = j.token;
          csrfUntil = Date.now() + (Math.max(10, j.expiresIn || 60) - 5) * 1000;
        }
      } catch (e) { /* bridge down */ }
      return csrfToken;
    }

    async function bj(path, opt) {
      const tok = await ensureToken();
      // Auth rides in the query string so every request stays a CORS "simple
      // request": no custom headers, no JSON content-type → no preflight.
      const sep = path.includes('?') ? '&' : '?';
      const url = BASE + path + (tok ? sep + 'token=' + encodeURIComponent(tok) : '');
      const method = (opt && opt.method) || 'GET';
      const res = await fetch(url, {
        method,
        body: opt && opt.body,
        headers: method === 'GET' || method === 'HEAD' ? undefined : { 'content-type': 'text/plain;charset=UTF-8' },
      });
      const text = await res.text();
      let j = {};
      try { j = text ? JSON.parse(text) : {}; } catch (e) { j = { raw: text }; }
      if (!res.ok) throw new Error((j.error && j.error.message) || ('bridge http ' + res.status));
      return j;
    }

    /* ---------- panel styles ---------- */

    const CSS = [
      ':root{--xh-accent:#1677ff}',
      '.xh{--xh-bg:transparent;--xh-card:#ffffff;--xh-fg:#1f2329;--xh-muted:#8a919e;--xh-line:rgba(0,0,0,.07);--xh-chip:#f2f4f7;--xh-accent:#1677ff;--xh-ok:#25a96c;--xh-warn:#e6a23c;--xh-danger:#d9534f;',
      'color:var(--xh-fg);font-family:inherit;padding:12px 12px 20px;font-size:13px;height:100%;box-sizing:border-box;overflow-y:auto;overflow-x:hidden}',
      '@media (prefers-color-scheme:dark){.xh{--xh-card:#1e222a;--xh-fg:#e6e8eb;--xh-muted:#9aa3af;--xh-line:rgba(255,255,255,.09);--xh-chip:#2a303a}}',
      '.xh *{box-sizing:border-box}',
      '.xh-hd{display:flex;align-items:center;gap:8px;margin:0 0 12px;position:sticky;top:0;background:var(--xh-card);border:1px solid var(--xh-line);border-radius:12px;padding:6px 10px;z-index:3}',
      '.xh-grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(300px,1fr));gap:10px;align-items:start}',
      '.xh-card.drag-over{outline:2px dashed var(--xh-accent);outline-offset:2px}',
      '.xh-card[draggable]{cursor:grab}',
      '.xh-title{font-size:15px;font-weight:650;margin:0;letter-spacing:.2px}',
      '.xh-sub{font-size:12px;color:var(--xh-muted);margin-left:auto;white-space:nowrap}',
      '.xh-btn{border:1px solid var(--xh-line);background:var(--xh-card);border-radius:9px;padding:5px 11px;font-size:12px;color:var(--xh-fg);cursor:pointer;transition:background .15s,transform .05s;line-height:1.3}',
      '.xh-btn:hover{background:var(--xh-chip)}',
      '.xh-btn:active{transform:scale(.97)}',
      '.xh-btn.primary{background:var(--xh-accent);border-color:var(--xh-accent);color:#fff}',
      '.xh-btn.primary:hover{filter:brightness(1.06)}',
      '.xh-btn.danger{color:var(--xh-danger)}',
      '.xh-btn:disabled{opacity:.45;cursor:default}',
      '.xh-icobtn{border:none;background:transparent;color:var(--xh-muted);cursor:pointer;padding:4px;border-radius:8px;display:flex;align-items:center;justify-content:center}',
      '.xh-icobtn:hover{background:var(--xh-chip);color:var(--xh-fg)}',
      '.xh-card{background:var(--xh-card);border:1px solid var(--xh-line);border-radius:14px;padding:12px 14px;margin-bottom:0;box-shadow:0 1px 2px rgba(0,0,0,.03);transition:box-shadow .2s,border-color .2s}',
      '.xh-card:hover{box-shadow:0 6px 18px rgba(0,0,0,.07)}',
      '.xh-card.off{opacity:.55}',
      '.xh-row{display:flex;align-items:center;gap:9px}',
      '.xh-ico{width:36px;height:36px;border-radius:11px;display:flex;align-items:center;justify-content:center;background:linear-gradient(135deg,rgba(22,119,255,.12),rgba(22,119,255,.03));color:var(--xh-accent);flex:none}',
      '.xh-name{font-size:14px;font-weight:600;line-height:1.3;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}',
      '.xh-kind{font-size:11px;color:var(--xh-muted);line-height:1.4}',
      '.xh-dot{width:7px;height:7px;border-radius:50%;flex:none;background:var(--xh-warn)}',
      '.xh-dot.on{background:var(--xh-ok)}',
      '.xh-dot.off{background:#bcc2cc}',
      '.xh-toggle{width:40px;height:22px;border-radius:11px;border:none;background:var(--xh-chip);position:relative;cursor:pointer;transition:background .2s;flex:none;padding:0}',
      '.xh-toggle.on{background:var(--xh-accent)}',
      '.xh-toggle::after{content:"";position:absolute;top:2px;left:2px;width:18px;height:18px;border-radius:50%;background:#fff;transition:left .2s;box-shadow:0 1px 3px rgba(0,0,0,.25)}',
      '.xh-toggle.on::after{left:20px}',
      '.xh-toggle:disabled{opacity:.45}',
      '.xh-slider{-webkit-appearance:none;appearance:none;width:100%;height:4px;border-radius:2px;outline:none;margin:10px 0 2px;',
      'background:linear-gradient(to right,var(--xh-accent) var(--p,50%),var(--xh-chip) var(--p,50%))}',
      '.xh-slider::-webkit-slider-thumb{-webkit-appearance:none;width:16px;height:16px;border-radius:50%;background:#fff;border:2px solid var(--xh-accent);cursor:pointer;box-shadow:0 1px 3px rgba(0,0,0,.2)}',
      '.xh-slider::-moz-range-thumb{width:14px;height:14px;border-radius:50%;background:#fff;border:2px solid var(--xh-accent);cursor:pointer}',
      '.xh-val{font-size:12px;color:var(--xh-muted);min-width:38px;text-align:right}',
      '.xh-props{margin-top:10px;border-top:1px solid var(--xh-line);padding-top:8px}',
      '.xh-prop{display:flex;align-items:center;gap:6px;font-size:12px;padding:3px 0}',
      '.xh-prop .k{color:var(--xh-muted);min-width:52px;font-variant-numeric:tabular-nums}',
      '.xh-prop input{border:1px solid var(--xh-line);border-radius:7px;padding:3px 7px;font-size:12px;width:110px;background:var(--xh-card);color:var(--xh-fg)}',
      '.xh-prop .v{margin-left:auto;color:var(--xh-muted)}',
      '.xh-badge{display:inline-block;font-size:10px;padding:1px 7px;border-radius:8px;background:rgba(230,162,60,.12);color:var(--xh-warn);margin-left:6px}',
      '.xh-cam{position:relative;border-radius:12px;overflow:hidden;background:#0b0f14;margin-bottom:9px}',
      '.xh-cam img{width:100%;display:block;aspect-ratio:16/9;object-fit:cover;transition:transform .12s;transform-origin:center}',
      '.xh-cam .nolive{width:100%;aspect-ratio:16/9;display:flex;align-items:center;justify-content:center;color:#6b7480;font-size:12px;flex-direction:column;gap:6px}',
      '.xh-live{position:absolute;top:8px;left:8px;background:rgba(0,0,0,.55);color:#fff;font-size:10px;font-weight:700;letter-spacing:1px;padding:2px 8px;border-radius:6px;display:flex;align-items:center;gap:5px}',
      '.xh-live i{width:6px;height:6px;border-radius:50%;background:#ff4d4f;display:inline-block;animation:xhblink 1.2s infinite}',
      '@keyframes xhblink{0%,100%{opacity:1}50%{opacity:.25}}',
      '.xh-actions{display:flex;align-items:center;gap:7px;flex-wrap:wrap}',
      '.xh-recs{margin-top:9px;border-top:1px solid var(--xh-line);padding-top:7px}',
      '.xh-rec{display:flex;align-items:center;gap:8px;font-size:12px;padding:3px 0}',
      '.xh-rec .nm{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;max-width:55%;color:var(--xh-muted)}',
      '.xh-rec .sz{margin-left:auto;color:var(--xh-muted);font-variant-numeric:tabular-nums}',
      '.xh-empty{color:var(--xh-muted);font-size:12px;padding:2px 0}',
      '.xh-warnbox{display:flex;flex-direction:column;align-items:flex-start;gap:10px;padding:14px;border:1px dashed var(--xh-line);border-radius:12px;color:var(--xh-muted);font-size:12px}',
      '.xh-qr{display:flex;flex-direction:column;align-items:center;gap:10px;padding:6px 0 12px}',
      '.xh-qr img{width:210px;height:210px;border-radius:12px;border:1px solid var(--xh-line);background:#fff}',
      '.xh-qr .hint{color:var(--xh-muted);font-size:12px;text-align:center;line-height:1.6;margin:0}',
      '.xh-err{color:var(--xh-danger);font-size:12px}',
      '.xh-foot{text-align:center;color:var(--xh-muted);font-size:11px;margin-top:8px}',
    ].join('');

    /* ---------- icons ---------- */

    function KindIcon({ kind, size }) {
      const s = size || 20;
      const p = { viewBox: '0 0 24 24', width: s, height: s, fill: 'none', stroke: 'currentColor', strokeWidth: 1.7, strokeLinecap: 'round', strokeLinejoin: 'round' };
      if (kind === 'light') return h('svg', p,
        h('path', { d: 'M9 18h6' }), h('path', { d: 'M10 21h4' }),
        h('path', { d: 'M12 3a6 6 0 0 1 3.6 10.8c-.6.5-1 1.2-1.2 2H9.6c-.2-.8-.6-1.5-1.2-2A6 6 0 0 1 12 3Z' }));
      if (kind === 'camera') return h('svg', p,
        h('rect', { x: 3, y: 6, width: 13, height: 11, rx: 2.5 }),
        h('path', { d: 'm16 10 5-2v8l-5-2' }));
      if (kind === 'router') return h('svg', p,
        h('path', { d: 'M5 13a10 10 0 0 1 14 0' }), h('path', { d: 'M8.5 16.5a5 5 0 0 1 7 0' }),
        h('circle', { cx: 12, cy: 19.5, r: 1.1 }));
      if (kind === 'sensor') return h('svg', p,
        h('circle', { cx: 12, cy: 12, r: 2.6 }),
        h('path', { d: 'M12 4.5v2M12 17.5v2M4.5 12h2M17.5 12h2M7 7l1.4 1.4M15.6 15.6 17 17M17 7l-1.4 1.4M8.4 15.6 7 17' }));
      if (kind === 'appliance') return h('svg', p,
        h('rect', { x: 4, y: 3, width: 16, height: 18, rx: 2.5 }),
        h('path', { d: 'M4 8.5h16' }), h('path', { d: 'M8 12.5h3M8 16h5' }));
      return h('svg', p,
        h('rect', { x: 4, y: 4, width: 16, height: 16, rx: 3 }),
        h('path', { d: 'M9 12h6M12 9v6' }));
    }

    /* ---------- small controls ---------- */

    function Toggle({ on, onChange, disabled }) {
      return h('button', {
        type: 'button',
        className: 'xh-toggle' + (on ? ' on' : ''),
        disabled: !!disabled,
        onClick: () => onChange(!on),
      });
    }

    function Slider({ value, min, max, step, onChange }) {
      const pct = Math.round(((value - min) / (max - min)) * 100);
      return h('input', {
        type: 'range', min, max, step: step || 1, value,
        className: 'xh-slider',
        style: { '--p': pct + '%' },
        onChange: (e) => onChange(Number(e.target.value)),
      });
    }

    /* ---------- QR login ---------- */

    function QrFlow({ t, onDone }) {
      const [ticket, setTicket] = useState(null);
      const [phase, setPhase] = useState('idle');
      const [error, setError] = useState(null);

      const begin = async () => {
        setError(null);
        try {
          const r = await bj('/api/v1/auth/qr-begin', { method: 'POST', body: '{}' });
          setTicket(r.ticket);
        } catch (e) { setError(e.message); }
      };

      // Opening the panel while signed out shows the QR immediately.
      useEffect(() => { void begin(); }, []);

      useEffect(() => {
        if (!ticket) return;
        let alive = true;
        setPhase('waiting');
        const poll = async () => {
          try {
            const s = await bj('/api/v1/auth/qr-status?ticket=' + ticket);
            if (s.phase === 'done') { if (alive) { setPhase('done'); onDone(); } return; }
            setTimeout(poll, 2000);
          } catch (e) {
            if (alive) setTimeout(poll, 2000);
          }
        };
        poll();
        return () => { alive = false; };
      }, [ticket]);

      return h('div', { className: 'xh-qr' },
        h('p', { className: 'hint' }, t('login.hint')),
        ticket
          ? h('img', { src: BASE + '/api/v1/auth/qr-image?ticket=' + ticket, alt: 'QR' })
          : h('button', { className: 'xh-btn primary', onClick: begin }, t('login.start')),
        h('p', { className: 'hint' }, phase === 'done' ? t('login.success') : t('login.waiting')),
        error && h('p', { className: 'xh-err' }, error));
    }

    /* ---------- generic property sheet (any device) ---------- */

    function PropSheet({ t, d }) {
      const [props, setProps] = useState(null);
      const [err, setErr] = useState(null);
      const [busy, setBusy] = useState(false);

      const load = useCallback(async () => {
        setErr(null);
        try {
          const r = await bj('/api/v1/devices/props?did=' + d.did);
          if (r.error) { setErr((r.error && (r.error.message || String(r.error))) || 'error'); setProps([]); return; }
          setProps(r.properties || []);
        } catch (e) { setErr(e.message); setProps([]); }
      }, [d.did]);
      useEffect(() => { void load(); }, [load]);

      const write = async (p, value) => {
        setBusy(true);
        try {
          await bj('/api/v1/devices/set', {
            method: 'POST',
            body: JSON.stringify({ did: d.did, siid: p.siid, piid: p.piid, value }),
          });
          await load();
        } catch (e) { alert(e.message); }
        setBusy(false);
      };

      if (!props) return h('div', { className: 'xh-props' }, h('div', { className: 'xh-empty' }, t('loading')));
      if (err) return h('div', { className: 'xh-props' }, h('div', { className: 'xh-err' }, err));
      if (!props.length) return h('div', { className: 'xh-props' }, h('div', { className: 'xh-empty' }, t('dev.noProps')));
      return h('div', { className: 'xh-props' },
        props.map((p) => {
          const key = p.siid + '-' + p.piid;
          const label = p.name || ('s' + p.siid + 'p' + p.piid);
          const enumLabel = p.values
            ? (p.values.find((v) => v.value === p.value)?.description || null)
            : null;
          const shown = enumLabel || (p.value === null || p.value === undefined ? '-' : String(p.value));
          return h('div', { key, className: 'xh-prop', title: p.format ? p.format : '' },
            h('span', { className: 'k', style: { maxWidth: 96, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' } }, label),
            typeof p.value === 'boolean'
              ? h(Toggle, { on: p.value, disabled: busy, onChange: (v) => write(p, v) })
              : h('input', {
                  defaultValue: String(p.value ?? ''),
                  onBlur: (e) => {
                    const raw = e.target.value;
                    const v = raw === 'true' ? true : raw === 'false' ? false : (Number.isNaN(Number(raw)) ? raw : Number(raw));
                    if (raw !== String(p.value)) write(p, v);
                  },
                  onKeyDown: (e) => { if (e.key === 'Enter') e.target.blur(); },
                }),
            h('span', { className: 'v' }, shown));
        }));
    }

    /* ---------- device cards ---------- */

    function LightCard({ t, d, drag }) {
      const [state, setState] = useState(null);
      const [bright, setBright] = useState(50);
      const [ct, setCt] = useState(4000);
      const [hasCt, setHasCt] = useState(false);
      const [busy, setBusy] = useState(false);
      const [open, setOpen] = useState(false);
      const brightTimer = useRef(null);

      const load = useCallback(async () => {
        try {
          const r = await bj('/api/v1/devices/state?did=' + d.did);
          if (r.state && !r.error) {
            setState(r.state);
            if (r.state.brightness !== undefined && r.state.brightness !== null) setBright(Number(r.state.brightness));
            if (r.state.ct !== undefined && r.state.ct !== null) { setCt(Number(r.state.ct)); setHasCt(true); }
          }
        } catch (e) { /* offline */ }
      }, [d.did]);
      useEffect(() => { if (d.online) void load(); }, [d.online, load]);

      const send = async (action, value) => {
        setBusy(true);
        try {
          await bj('/api/v1/devices/action', {
            method: 'POST',
            body: JSON.stringify({ did: d.did, action, value }),
          });
          await load();
        } catch (e) { alert(e.message); }
        setBusy(false);
      };

      const on = state ? Boolean(state.power) : false;
      const onBright = (v) => {
        setBright(v);
        clearTimeout(brightTimer.current);
        brightTimer.current = setTimeout(() => { void send('brightness', v); }, 400);
      };
      const onCt = (v) => {
        setCt(v);
        clearTimeout(brightTimer.current);
        brightTimer.current = setTimeout(() => { void send('ct', v); }, 400);
      };

      return h('div', { className: 'xh-card' + (d.online && !on ? ' off' : ''), ...(drag || {}) },
        h('div', { className: 'xh-row' },
          h('span', { className: 'xh-ico' }, h(KindIcon, { kind: 'light' })),
          h('div', { style: { minWidth: 0, flex: 1 } },
            h('div', { className: 'xh-name' }, d.name),
            h('div', { className: 'xh-kind' },
              d.online ? t('kind.light') : t('dev.offline'),
              on ? ' · ON' : ' · OFF')),
          h(Toggle, { on, disabled: !d.online || busy, onChange: (v) => send('power', v ? 'on' : 'off') })),
        d.online && on && h('div', null,
          h('div', { className: 'xh-row' },
            h('span', { className: 'xh-val', style: { minWidth: 52 } }, t('lamp.brightness')),
            h(Slider, { value: bright, min: 1, max: 100, onChange: onBright })),
          hasCt && h('div', { className: 'xh-row' },
            h('span', { className: 'xh-val', style: { minWidth: 52 } }, t('lamp.ct')),
            h(Slider, { value: ct, min: 1700, max: 6500, step: 100, onChange: onCt })),
          h('div', { className: 'xh-row', style: { marginTop: 2 } },
            h('span', { className: 'xh-muted' }),
            h('span', { className: 'xh-val' }, bright),
            h('button', { className: 'xh-btn', style: { marginLeft: 'auto' }, onClick: () => setOpen(!open) },
              open ? t('dev.less') : t('dev.more')))),
        d.online && !on && h('div', { className: 'xh-row' },
          h('span', { className: 'xh-val' }, t('dev.more')),
          h('button', { className: 'xh-btn', onClick: () => setOpen(!open) }, open ? t('dev.less') : '›')),
        open && h(PropSheet, { t, d }));
    }

    function CameraCard({ t, d, drag }) {
      const [liveOn, setLiveOn] = useState(false);
      const [src, setSrc] = useState(null);
      const [secs, setSecs] = useState(10);
      const [busy, setBusy] = useState(false);
      const [recs, setRecs] = useState(null);
      const [recDir, setRecDir] = useState(null);
      // Digital pan/zoom: physical PTZ is unsupported on this model, so the
      // view crops/zooms the received frames instead.
      const [tx, setTx] = useState(0);
      const [ty, setTy] = useState(0);
      const [sc, setSc] = useState(1);
      const clampPan = (v, m) => Math.max(-m, Math.min(m, v));
      const nudge = (dx, dy) => {
        const lim = (sc - 1) * 50;
        setTx((v) => clampPan(v + dx * 5, lim));
        setTy((v) => clampPan(v + dy * 5, lim));
      };
      const zoom = (d) => {
        const ns = Math.max(1, Math.min(3, sc + d));
        setSc(ns);
        setTx((v) => clampPan(v, (ns - 1) * 50));
        setTy((v) => clampPan(v, (ns - 1) * 50));
      };
      const resetView = () => { setTx(0); setTy(0); setSc(1); };

      const refreshRecs = useCallback(async () => {
        try {
          const r = await bj('/api/v1/recordings');
          setRecs(r.recordings || []);
          if (r.dir) setRecDir(r.dir);
        } catch (e) { setRecs([]); }
      }, []);
      useEffect(() => { void refreshRecs(); }, [refreshRecs]);

      const toggleLive = () => setLiveOn((v) => !v);

      // Live view = direct go2rtc fast frames (no bridge hop, no token), with
      // an offscreen preload buffer so refreshes never flicker.
      const preRef = useRef(null);
      useEffect(() => {
        if (!liveOn) { setSrc(null); return; }
        preRef.current = new Image();
        preRef.current.onload = () => setSrc(preRef.current.src);
        const load = () => {
          if (preRef.current) preRef.current.src = 'http://127.0.0.1:1984/api/frame.jpeg?src=camera&t=' + Date.now();
        };
        load();
        const timer = setInterval(load, 350);
        return () => { clearInterval(timer); preRef.current = null; };
      }, [liveOn]);

      const openRecDir = async () => {
        try { await bj('/api/v1/recordings/open', { method: 'POST', body: '{}' }); }
        catch (e) { alert(e.message); }
      };

      const snapshot = async () => {
        try {
          const tok = await ensureToken();
          const res = await fetch(BASE + '/api/v1/camera/snapshot' + (tok ? '?token=' + encodeURIComponent(tok) : ''));
          if (!res.ok) throw new Error('snapshot http ' + res.status);
          const blob = await res.blob();
          const url = URL.createObjectURL(blob);
          const a = document.createElement('a');
          a.href = url; a.download = 'snap-' + Date.now() + '.jpg';
          document.body.appendChild(a); a.click(); a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 60000);
        } catch (e) { alert(e.message); }
      };

      const record = async () => {
        setBusy(true);
        try {
          await bj('/api/v1/camera/record', { method: 'POST', body: JSON.stringify({ seconds: secs }) });
          await refreshRecs();
        } catch (e) { alert(e.message); }
        setBusy(false);
      };

      const del = async (name) => {
        try {
          await bj('/api/v1/recordings/delete', { method: 'POST', body: JSON.stringify({ name }) });
          await refreshRecs();
        } catch (e) { alert(e.message); }
      };

      return h('div', { className: 'xh-card' + (d.online ? '' : ' off'), ...(drag || {}) },
        h('div', { className: 'xh-row', style: { marginBottom: 9 } },
          h('span', { className: 'xh-ico' }, h(KindIcon, { kind: 'camera' })),
          h('div', { style: { minWidth: 0, flex: 1 } },
            h('div', { className: 'xh-name' }, d.name),
            h('div', { className: 'xh-kind' }, d.online ? t('kind.camera') : t('camera.offline'))),
          d.online && h('button', { className: 'xh-btn primary', onClick: toggleLive },
            liveOn ? t('camera.liveOn') : t('camera.liveOff'))),
        h('div', { className: 'xh-cam' },
          liveOn && src
            ? h('img', {
                src,
                alt: 'live',
                style: { transform: 'translate(' + tx + '%,' + ty + '%) scale(' + sc + ')' },
              })
            : h('div', { className: 'nolive' },
                h(KindIcon, { kind: 'camera', size: 28 }),
                d.online ? t('camera.liveOff') : t('camera.offline'))),
        liveOn && h('div', { className: 'xh-live' }, h('i'), 'LIVE'),
        liveOn && h('div', { className: 'xh-actions', style: { marginTop: 8 } },
          h('button', { className: 'xh-btn', onClick: () => nudge(0, -1) }, '▲'),
          h('button', { className: 'xh-btn', onClick: () => nudge(-1, 0) }, '◀'),
          h('button', { className: 'xh-btn', onClick: () => nudge(1, 0) }, '▶'),
          h('button', { className: 'xh-btn', onClick: () => nudge(0, 1) }, '▼'),
          h('button', { className: 'xh-btn', onClick: () => zoom(0.25) }, '＋'),
          h('button', { className: 'xh-btn', onClick: () => zoom(-0.25) }, '－'),
          h('button', { className: 'xh-btn', onClick: resetView }, '⟲')),
        d.online && h('div', { className: 'xh-actions' },
          h('button', { className: 'xh-btn', onClick: snapshot }, t('camera.snapshot')),
          h('input', {
            type: 'number', min: 1, max: 600, value: secs,
            onChange: (e) => setSecs(Number(e.target.value) || 1),
            style: { width: 52, padding: '4px 6px', border: '1px solid var(--xh-line)', borderRadius: 8, fontSize: 12, background: 'var(--xh-card)', color: 'var(--xh-fg)' },
          }),
          h('span', { className: 'xh-kind' }, t('camera.seconds')),
          h('button', { className: 'xh-btn primary', onClick: record, disabled: busy },
            busy ? t('camera.recording') : t('camera.record'))),
        h('div', { className: 'xh-recs' },
          h('div', { className: 'xh-rec' },
            h('span', { className: 'nm', style: { maxWidth: '70%' } }, '📁 ' + (recDir || 'recordings')),
            h('button', { className: 'xh-btn', style: { padding: '1px 8px', marginLeft: 'auto' }, onClick: openRecDir }, '打开文件夹')),
          recs && recs.length > 0
            ? recs.slice(0, 4).map((r) => h('div', { key: r.name, className: 'xh-rec' },
                h('span', { className: 'nm' }, r.name),
                h('span', { className: 'sz' }, (r.size / 1024 / 1024).toFixed(2) + ' MB'),
                h('button', { className: 'xh-btn danger', style: { padding: '1px 8px' }, onClick: () => del(r.name) }, t('camera.delete'))))
            : h('div', { className: 'xh-empty' }, t('camera.empty'))));
    }

    function GenericCard({ t, d, drag }) {
      const [open, setOpen] = useState(false);
      const kindLabel = t('kind.' + d.kind) || t('kind.other');
      return h('div', { className: 'xh-card' + (d.online ? '' : ' off'), ...(drag || {}) },
        h('div', { className: 'xh-row', onClick: () => setOpen(!open), style: { cursor: 'pointer' } },
          h('span', { className: 'xh-ico' }, h(KindIcon, { kind: d.kind })),
          h('div', { style: { minWidth: 0, flex: 1 } },
            h('div', { className: 'xh-name' }, d.name),
            h('div', { className: 'xh-kind' }, d.online ? kindLabel : t('dev.offline'))),
          h('span', { className: 'xh-kind' }, open ? '▾' : '▸')),
        open && h(PropSheet, { t, d }));
    }

    /* BLE sensors are invisible to the LAN path, so they get their own card with
       an explicit read action: a BLE read costs a scan window plus a connection
       (~15s), which must never run on every panel poll. */
    function SensorCard({ t, d, drag }) {
      const [reading, setReading] = useState(null);
      const [err, setErr] = useState(null);
      const [busy, setBusy] = useState(false);
      const read = async () => {
        if (busy) return;
        setBusy(true);
        setErr(null);
        try {
          const r = await bj('/api/v1/ble/sensors');
          const list = r.sensors || [];
          const hit = list.find((s) => String(s.mac).toUpperCase() === String(d.mac).toUpperCase());
          if (r.ok === false) setErr(r.error || t('sensor.unavailable'));
          else if (!hit) setErr(t('sensor.notFound'));
          else if (hit.ok === false) setErr(hit.error || t('sensor.failed'));
          else setReading(hit);
        } catch (e) {
          setErr((e && e.message) || String(e));
        } finally {
          setBusy(false);
        }
      };
      return h('div', { className: 'xh-card' + (reading ? '' : ' off'), ...(drag || {}) },
        h('div', { className: 'xh-row', onClick: read, style: { cursor: 'pointer' } },
          h('span', { className: 'xh-ico' }, h(KindIcon, { kind: d.kind })),
          h('div', { style: { minWidth: 0, flex: 1 } },
            h('div', { className: 'xh-name' }, d.name),
            h('div', { className: 'xh-kind' },
              reading
                ? reading.temperatureC + ' °C · ' + reading.humidityPct + ' %'
                : busy ? t('sensor.reading') : err ? err : t('sensor.tapHint'))),
          h('span', { className: 'xh-kind' }, reading ? '↻' : busy ? '…' : '▸')),
        reading && h('div', {
          className: 'xh-kind',
          style: { fontSize: 11, opacity: 0.7, marginTop: 2 },
        }, t('sensor.battery') + ' ' + (reading.batteryMv / 1000).toFixed(2) + ' V · ' + (reading.raw || '')));
    }

    /* ---------- root panel ---------- */

    function XiaomiPanel({ t }) {
      const [health, setHealth] = useState(null);
      const [devices, setDevices] = useState(null);
      const [scanInfo, setScanInfo] = useState(null);
      // Card order is user-arranged (drag) and persisted per browser.
      const [cardOrder, setCardOrder] = useState(null);
      const [dragDid, setDragDid] = useState(null);
      useEffect(() => {
        try {
          const raw = localStorage.getItem('xh-card-order');
          if (raw) setCardOrder(JSON.parse(raw));
        } catch (e) { /* ignore */ }
      }, []);
      const moveCard = (fromDid, toDid) => {
        if (!fromDid || fromDid === toDid) return;
        const base = (cardOrder && cardOrder.length ? cardOrder : (devices || []).map((d) => d.did)).slice();
        const from = base.indexOf(fromDid);
        const to = base.indexOf(toDid);
        if (from < 0 || to < 0) return;
        base.splice(from, 1);
        base.splice(to, 0, fromDid);
        setCardOrder(base);
        try { localStorage.setItem('xh-card-order', JSON.stringify(base)); } catch (e) { /* ignore */ }
      };

      const resetLayout = () => {
        try { localStorage.removeItem('xh-card-order'); } catch (e) { /* ignore */ }
        setCardOrder(null);
      };

      const refresh = useCallback(async (withPing) => {
        try {
          const hres = await bj('/api/v1/health');
          setHealth(hres);
          if (hres.signedIn) {
            // ping=1 runs a LAN auto-discovery sweep; skip it on background polls.
            const d = await bj('/api/v1/devices' + (withPing ? '?ping=1' : ''));
            setDevices(d.devices);
          } else {
            setDevices(null);
          }
        } catch (e) {
          setHealth({
            bridgeDown: true,
            err: (e && (e.name || 'Error') + ': ' + (e && e.message ? e.message : String(e))) || String(e),
            origin: (typeof location !== 'undefined' ? location.origin : '?'),
            href: (typeof location !== 'undefined' ? location.href : '?'),
          });
        }
      }, []);

      useEffect(() => { void refresh(true); }, [refresh]);
      useEffect(() => {
        const delay = health && health.signedIn ? 30000 : 5000;
        const timer = setTimeout(() => { void refresh(false); }, delay);
        return () => clearTimeout(timer);
      }, [health, refresh]);

      const scan = async () => {
        try {
          const r = await bj('/api/v1/devices/scan');
          setScanInfo(r.found);
          await refresh(true);
        } catch (e) { alert(e.message); }
      };

      const logout = async () => {
        try { await bj('/api/v1/auth/logout', { method: 'POST', body: '{}' }); } catch (e) { /* ignore */ }
        setHealth({ signedIn: false });
        setDevices(null);
      };

      let body;
      if (health && health.bridgeDown) {
        body = h('div', { className: 'xh-warnbox' },
          h('span', null, t('bridge.down')),
          health.err && h('code', { style: { fontSize: 11, wordBreak: 'break-all', opacity: 0.8 } }, health.err),
          h('code', { style: { fontSize: 10, wordBreak: 'break-all', opacity: 0.6 } }, 'origin=' + health.origin + ' href=' + health.href),
          h('button', { className: 'xh-btn primary', onClick: () => void refresh(true) }, t('bridge.retry')));
      } else if (!health) {
        body = h('div', { className: 'xh-empty' }, t('loading'));
      } else if (!health.signedIn) {
        body = h(QrFlow, { t, onDone: () => void refresh(true) });
      } else if (!devices) {
        body = h('div', { className: 'xh-empty' }, t('loading'));
      } else {
        const kindRank = { light: 0, camera: 1, appliance: 2, router: 3, sensor: 4, other: 5 };
        const sorted = devices.slice().sort((a, b) => {
          const ia = cardOrder ? cardOrder.indexOf(a.did) : -1;
          const ib = cardOrder ? cardOrder.indexOf(b.did) : -1;
          if (ia >= 0 && ib >= 0) return ia - ib;
          if (ia >= 0) return -1;
          if (ib >= 0) return 1;
          return (kindRank[a.kind] ?? 5) - (kindRank[b.kind] ?? 5);
        });
        body = h('div', null,
          h('div', { className: 'xh-grid' },
            sorted.map((d) => {
              const drag = {
                draggable: true,
                onDragStart: (e) => {
                  e.dataTransfer.effectAllowed = 'move';
                  e.dataTransfer.setData('text/plain', d.did);
                  setDragDid(d.did);
                },
                onDragOver: (e) => { e.preventDefault(); e.dataTransfer.dropEffect = 'move'; },
                onDrop: (e) => {
                  e.preventDefault();
                  moveCard(e.dataTransfer.getData('text/plain'), d.did);
                  setDragDid(null);
                },
                onDragEnd: () => setDragDid(null),
              };
              if (d.kind === 'light') return h(LightCard, { key: d.did, t, d, drag });
              if (d.kind === 'camera') return h(CameraCard, { key: d.did, t, d, drag });
              if (d.ble) return h(SensorCard, { key: d.did, t, d, drag });
              return h(GenericCard, { key: d.did, t, d, drag });
            })),
          sorted.length === 0 && h('div', { className: 'xh-warnbox' },
            h('div', null, t('dev.syncFailed')),
            h('button', { className: 'xh-btn primary', onClick: () => void refresh(true) }, t('dev.refresh'))));
      }

      return h('div', { className: 'xh' },
        h('style', null, CSS),
        h('div', { className: 'xh-hd' },
          h('h3', { className: 'xh-title' }, t('panel.title')),
          h('span', { className: 'xh-sub' },
            devices ? devices.length + ' ' + t('dev.units') : ''),
          health && health.signedIn && h('button', { className: 'xh-btn', onClick: scan }, t('dev.scan')),
          health && health.signedIn && h('button', { className: 'xh-btn', onClick: () => void refresh(true) }, t('dev.refresh')),
          health && health.signedIn && h('button', { className: 'xh-btn', onClick: resetLayout }, '重置布局'),
          health && health.signedIn && h('button', { className: 'xh-btn danger', onClick: logout }, t('logout'))),
        body);
    }

    /* ---------- sidebar icon (original SVG) ---------- */

    function PanelIcon({ size, active }) {
      return h('svg', {
        viewBox: '0 0 24 24', width: size || 20, height: size || 20,
        fill: 'none', stroke: active ? '#1677ff' : 'currentColor', strokeWidth: 1.8,
        strokeLinecap: 'round', strokeLinejoin: 'round',
      },
        h('path', { d: 'M4 11a8 8 0 0 1 16 0' }),
        h('path', { d: 'M5 11h14a1 1 0 0 1 1 1v1a6 6 0 0 1-6 6h-4a6 6 0 0 1-6-6v-1a1 1 0 0 1 1-1Z' }),
        h('circle', { cx: '12', cy: '15', r: '1.4', fill: active ? '#1677ff' : 'currentColor', stroke: 'none' }),
        h('path', { d: 'M12 5v-2' }),
        h('path', { d: 'M6 15h.01M18 15h.01' }));
    }

    return {
      inject: ['slots', 'locale'],
      apply(ctx) {
        const PANEL_ID = 'xiaomi-home';
        ctx.effect(() => ctx.locale.register(NS, { zh, en }), 'xiaomi-home: dictionaries');
        const t = ctx.locale.bind(NS);

        ctx.slots.inject('main', () => ctx.slots.register({
          name: 'main',
          key: PANEL_ID,
          order: 5,
        }, (props) => h(XiaomiPanel, { ...props, t })));

        ctx.slots.inject('sidebar.panellist', () => ctx.slots.register({
          name: 'sidebar.panellist',
          id: PANEL_ID,
          order: 5,
          label: () => t('panel.title'),
          locale: NS,
        }, PanelIcon));
      },
    };
  },
});
