/* privscan preload instrumentation.
 * Injected with page.add_init_script() so it runs before any page script in every frame.
 * Wraps privacy-relevant APIs with transparent Proxies and reports invocations (with
 * filtered JS stack traces) to the scanner via the exposed `__privscanReport` binding.
 */
(() => {
  'use strict';
  const MARK = Symbol.for('privscan.installed');
  if (window[MARK]) return;
  try { Object.defineProperty(window, MARK, { value: true }); } catch (e) { return; }

  const REPORT = '__privscanReport';
  const HOOK_FILE = 'privscan-preload.js';
  const MAX_STACK = 8;
  const PER_KEY_LIMIT = 40;
  const SKIP = Symbol('skip');
  const _setTimeout = window.setTimeout.bind(window);
  const _stringify = JSON.stringify;
  const _now = () => performance.timeOrigin + performance.now();
  const queue = [];
  const counts = new Map();
  let timer = null;
  let busy = false;

  function captureStack() {
    const raw = String(new Error().stack || '').split('\n').slice(1);
    const out = [];
    for (const line of raw) {
      const t = line.trim();
      if (!t || t.indexOf(HOOK_FILE) !== -1 || t.indexOf('<anonymous>') !== -1) continue;
      if (!/(https?|file|blob):/.test(t)) continue;
      out.push(t.replace(/^at\s+/, ''));
      if (out.length >= MAX_STACK) break;
    }
    return out;
  }

  function scriptFromStack(stack) {
    for (const frame of stack) {
      const m = frame.match(/((?:blob:)?(?:https?|file):\/\/[^\s()]+?):\d+:\d+\)?$/);
      if (m) return m[1];
    }
    return null;
  }

  function flush() {
    timer = null;
    if (!queue.length) return;
    const fn = window[REPORT];
    if (typeof fn !== 'function') { timer = _setTimeout(flush, 100); return; }
    const batch = queue.splice(0, queue.length);
    try { fn(_stringify(batch)); } catch (e) { /* binding unavailable during teardown */ }
  }

  function record(api, method, detail) {
    const stack = captureStack();
    const script = scriptFromStack(stack);
    const key = api + '|' + method + '|' + (script || '');
    const n = (counts.get(key) || 0) + 1;
    counts.set(key, n);
    if (n > PER_KEY_LIMIT) return;
    queue.push({ api, method, detail: detail || {}, ts: _now(), stack, script, frame: String(location.href) });
    if (queue.length >= 200) flush();
    else if (!timer) timer = _setTimeout(flush, 50);
  }

  try { addEventListener('pagehide', flush, true); } catch (e) {}

  function describeSafely(describe, thisArg, args) {
    if (busy) return SKIP;
    busy = true;
    try { return describe ? describe(thisArg, args) : {}; }
    catch (e) { return {}; }
    finally { busy = false; }
  }

  function hookMethod(proto, name, api, describe) {
    if (!proto) return;
    const desc = Object.getOwnPropertyDescriptor(proto, name);
    if (!desc || typeof desc.value !== 'function') return;
    const proxy = new Proxy(desc.value, {
      apply(target, thisArg, args) {
        const detail = describeSafely(describe, thisArg, args);
        if (detail !== SKIP) record(api, name, detail);
        return Reflect.apply(target, thisArg, args);
      },
    });
    try { Object.defineProperty(proto, name, Object.assign({}, desc, { value: proxy })); } catch (e) {}
  }

  function hookConstructor(owner, name, api, describe) {
    const desc = Object.getOwnPropertyDescriptor(owner, name);
    if (!desc || typeof desc.value !== 'function') return;
    const proxy = new Proxy(desc.value, {
      construct(target, args, newTarget) {
        const detail = describeSafely(describe, null, args);
        if (detail !== SKIP) record(api, name, detail);
        return Reflect.construct(target, args, newTarget === proxy ? target : newTarget);
      },
    });
    try { Object.defineProperty(owner, name, Object.assign({}, desc, { value: proxy })); } catch (e) {}
  }

  function absUrl(u) {
    try { return new URL(String(u && u.url ? u.url : u), location.href).href; } catch (e) { return String(u); }
  }

  function bodyPreview(body) {
    if (body == null) return { type: 'none' };
    if (typeof body === 'string') return { type: 'string', size: body.length, preview: body.slice(0, 1000) };
    if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
      const s = body.toString();
      return { type: 'urlsearchparams', size: s.length, preview: s.slice(0, 1000) };
    }
    if (typeof Blob !== 'undefined' && body instanceof Blob) return { type: 'blob', size: body.size, mime: body.type };
    if (typeof FormData !== 'undefined' && body instanceof FormData) return { type: 'formdata' };
    if (body && typeof body.byteLength === 'number') return { type: 'binary', size: body.byteLength };
    return { type: typeof body };
  }

  // ------------------------------------------------------------------ canvas
  const canvasText = new WeakMap();
  function noteText(ctx, args) {
    try {
      const canvas = ctx && ctx.canvas;
      if (!canvas) return SKIP;
      const t = canvasText.get(canvas) || { count: 0, sample: '' };
      t.count += 1;
      if (t.sample.length < 80) t.sample += String(args[0]).slice(0, 80 - t.sample.length);
      canvasText.set(canvas, t);
    } catch (e) {}
    return SKIP;
  }

  function canvasInfo(canvas) {
    const info = { width: 0, height: 0, attached: false, visible: false, offscreen: false, text_draws: 0, text_sample: '' };
    if (!canvas) return info;
    info.width = canvas.width | 0;
    info.height = canvas.height | 0;
    if (typeof OffscreenCanvas !== 'undefined' && canvas instanceof OffscreenCanvas) {
      info.offscreen = true;
    } else if (typeof canvas.isConnected === 'boolean') {
      info.attached = canvas.isConnected;
      if (info.attached) {
        const r = canvas.getBoundingClientRect();
        const cs = getComputedStyle(canvas);
        info.rendered_width = Math.round(r.width);
        info.rendered_height = Math.round(r.height);
        info.visible = r.width >= 2 && r.height >= 2 && cs.visibility !== 'hidden' &&
          cs.display !== 'none' && parseFloat(cs.opacity || '1') > 0.05;
      }
    }
    const t = canvasText.get(canvas);
    if (t) { info.text_draws = t.count; info.text_sample = t.sample; }
    return info;
  }

  for (const C of [window.CanvasRenderingContext2D, window.OffscreenCanvasRenderingContext2D]) {
    if (!C) continue;
    hookMethod(C.prototype, 'fillText', 'canvas', noteText);
    hookMethod(C.prototype, 'strokeText', 'canvas', noteText);
    hookMethod(C.prototype, 'getImageData', 'canvas', (ctx) => ({ canvas: canvasInfo(ctx.canvas) }));
  }
  if (window.HTMLCanvasElement) {
    hookMethod(HTMLCanvasElement.prototype, 'toDataURL', 'canvas', (c, a) => ({ canvas: canvasInfo(c), mime: a[0] ? String(a[0]) : 'image/png' }));
    hookMethod(HTMLCanvasElement.prototype, 'toBlob', 'canvas', (c, a) => ({ canvas: canvasInfo(c), mime: a[1] ? String(a[1]) : 'image/png' }));
  }
  if (window.OffscreenCanvas) {
    hookMethod(OffscreenCanvas.prototype, 'convertToBlob', 'canvas', (c) => ({ canvas: canvasInfo(c) }));
  }

  // ------------------------------------------------------------------ webgl
  const UNMASKED = { 37445: 'UNMASKED_VENDOR_WEBGL', 37446: 'UNMASKED_RENDERER_WEBGL' };
  for (const C of [window.WebGLRenderingContext, window.WebGL2RenderingContext]) {
    if (!C) continue;
    hookMethod(C.prototype, 'getParameter', 'webgl', (ctx, a) =>
      UNMASKED[a[0]] ? { param: UNMASKED[a[0]], canvas: canvasInfo(ctx.canvas) } : SKIP);
    hookMethod(C.prototype, 'getExtension', 'webgl', (ctx, a) =>
      a[0] === 'WEBGL_debug_renderer_info' ? { extension: String(a[0]) } : SKIP);
  }

  // ------------------------------------------------------------------ audio
  hookConstructor(window, 'OfflineAudioContext', 'audio', (_, a) => {
    const o = a[0] && typeof a[0] === 'object' ? a[0] : { numberOfChannels: a[0], length: a[1], sampleRate: a[2] };
    return { channels: o.numberOfChannels, length: o.length, sample_rate: o.sampleRate };
  });
  hookConstructor(window, 'AudioContext', 'audio', () => ({}));
  if (window.OfflineAudioContext) hookMethod(OfflineAudioContext.prototype, 'startRendering', 'audio', () => ({}));
  if (window.BaseAudioContext) {
    hookMethod(BaseAudioContext.prototype, 'createDynamicsCompressor', 'audio', () => ({}));
    hookMethod(BaseAudioContext.prototype, 'createOscillator', 'audio', () => ({}));
  }
  if (window.AnalyserNode) hookMethod(AnalyserNode.prototype, 'getFloatFrequencyData', 'audio', () => ({}));
  if (window.AudioBuffer) hookMethod(AudioBuffer.prototype, 'getChannelData', 'audio', () => ({}));

  // ------------------------------------------------------------------ client hints / devices
  if (window.NavigatorUAData) {
    hookMethod(NavigatorUAData.prototype, 'getHighEntropyValues', 'ua_ch', (_, a) =>
      ({ hints: Array.isArray(a[0]) ? a[0].slice(0, 20).map(String) : [] }));
  }
  if (window.MediaDevices) {
    hookMethod(MediaDevices.prototype, 'enumerateDevices', 'media_devices', () => ({}));
    hookMethod(MediaDevices.prototype, 'getUserMedia', 'media_devices', () => ({}));
  }

  // ------------------------------------------------------------------ storage / cookies
  if (window.Storage) {
    hookMethod(Storage.prototype, 'setItem', 'storage', (s, a) => {
      let area = 'sessionStorage';
      try { if (s === window.localStorage) area = 'localStorage'; } catch (e) {}
      return { area, key: String(a[0]).slice(0, 200), value: String(a[1]).slice(0, 1000) };
    });
  }
  const cookieDesc = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie');
  if (cookieDesc && cookieDesc.set && cookieDesc.configurable) {
    const setter = new Proxy(cookieDesc.set, {
      apply(target, thisArg, args) {
        if (!busy) record('cookie', 'set', { value: String(args[0]).slice(0, 1000) });
        return Reflect.apply(target, thisArg, args);
      },
    });
    try {
      Object.defineProperty(Document.prototype, 'cookie', {
        configurable: true, enumerable: cookieDesc.enumerable, get: cookieDesc.get, set: setter,
      });
    } catch (e) {}
  }

  // ------------------------------------------------------------------ pending timers (idle back-off)
  // Tracks short-to-medium setTimeout callbacks (50 ms - 15 s) so the scanner only stops
  // waiting early when no delayed analytics flush is still scheduled.
  const pendingTimers = new Map();
  const origSetTimeout = window.setTimeout;
  const origClearTimeout = window.clearTimeout;
  try {
    window.setTimeout = new Proxy(origSetTimeout, {
      apply(target, thisArg, args) {
        const fn = args[0];
        const delay = Number(args[1]) || 0;
        if (typeof fn !== 'function' || delay < 50 || delay > 15000) return Reflect.apply(target, thisArg, args);
        let id = 0;
        const wrapped = function () { pendingTimers.delete(id); return fn.apply(this, arguments); };
        id = Reflect.apply(target, thisArg, [wrapped, delay, ...args.slice(2)]);
        pendingTimers.set(id, _now() + delay);
        return id;
      },
    });
    window.clearTimeout = new Proxy(origClearTimeout, {
      apply(target, thisArg, args) { pendingTimers.delete(args[0]); return Reflect.apply(target, thisArg, args); },
    });
    Object.defineProperty(window, Symbol.for('privscan.pendingTimers'), {
      value: () => { const n = _now(); let c = 0; pendingTimers.forEach((due) => { if (due >= n - 250) c++; }); return c; },
    });
  } catch (e) {}

  // ------------------------------------------------------------------ privacy signals (GPC / DNT)
  const CFG = window[Symbol.for('privscan.config')] || {};
  function signalGetter(name, value) {
    return function () {
      if (!busy) record('privacy_signal', name, { value: value });
      return value;
    };
  }
  try {
    if (CFG.gpc) {
      Object.defineProperty(Navigator.prototype, 'globalPrivacyControl', {
        configurable: true, enumerable: true, get: signalGetter('globalPrivacyControl', true),
      });
    }
    if (CFG.dnt) {
      Object.defineProperty(Navigator.prototype, 'doNotTrack', {
        configurable: true, enumerable: true, get: signalGetter('doNotTrack', '1'),
      });
    }
  } catch (e) {}

  // ------------------------------------------------------------------ session-replay primitives
  function rootName(t) {
    try {
      if (t === window) return 'window';
      if (t === document) return 'document';
      if (t === document.documentElement) return 'html';
      if (t === document.body) return 'body';
    } catch (e) {}
    return null;
  }
  if (window.MutationObserver) {
    hookMethod(MutationObserver.prototype, 'observe', 'dom_observer', (_, a) => {
      const root = rootName(a[0]);
      const o = a[1] || {};
      if (!root || !o.subtree) return SKIP;
      return { target: root, subtree: true, attributes: !!o.attributes, character_data: !!o.characterData, child_list: !!o.childList };
    });
  }
  const REPLAY_EVENTS = new Set(['input', 'keydown', 'keyup', 'keypress', 'change', 'blur', 'focusout', 'focus', 'focusin', 'mousemove', 'pointermove', 'scroll', 'click', 'paste', 'copy']);
  if (window.EventTarget) {
    hookMethod(EventTarget.prototype, 'addEventListener', 'listener', (t, a) => {
      const type = String(a[0]);
      if (!REPLAY_EVENTS.has(type)) return SKIP;
      const root = rootName(t);
      if (!root) return SKIP;
      const opt = a[2];
      const capture = opt === true || !!(opt && typeof opt === 'object' && opt.capture);
      return { type, target: root, capture };
    });
  }

  // ------------------------------------------------------------------ script-initiated resources
  // Deferred image loads (tracking pixels) are attributed to the document by CDP; record the
  // setter call site so the initiator chain points at the script that created the pixel.
  function hookSrcSetter(proto, method) {
    if (!proto) return;
    const d = Object.getOwnPropertyDescriptor(proto, 'src');
    if (!d || !d.set || !d.configurable) return;
    const setter = new Proxy(d.set, {
      apply(target, thisArg, args) {
        if (!busy) record('resource', method, { url: absUrl(args[0]) });
        return Reflect.apply(target, thisArg, args);
      },
    });
    try { Object.defineProperty(proto, 'src', { configurable: true, enumerable: d.enumerable, get: d.get, set: setter }); } catch (e) {}
  }
  hookSrcSetter(window.HTMLImageElement && HTMLImageElement.prototype, 'img.src');
  hookSrcSetter(window.HTMLScriptElement && HTMLScriptElement.prototype, 'script.src');
  hookSrcSetter(window.HTMLIFrameElement && HTMLIFrameElement.prototype, 'iframe.src');

  // ------------------------------------------------------------------ transport
  if (window.Navigator && Navigator.prototype.sendBeacon) {
    hookMethod(Navigator.prototype, 'sendBeacon', 'beacon', (_, a) => ({ url: absUrl(a[0]), body: bodyPreview(a[1]) }));
  }
  hookMethod(window, 'fetch', 'fetch', (_, a) => {
    const init = a[1] || {};
    const req = a[0];
    const method = String(init.method || (req && req.method) || 'GET').toUpperCase();
    return { url: absUrl(req), method, keepalive: !!init.keepalive, body: bodyPreview(init.body) };
  });
  if (window.XMLHttpRequest) {
    const xhrMeta = new WeakMap();
    hookMethod(XMLHttpRequest.prototype, 'open', 'xhr', (x, a) => {
      xhrMeta.set(x, { method: String(a[0] || 'GET').toUpperCase(), url: absUrl(a[1]) });
      return SKIP;
    });
    hookMethod(XMLHttpRequest.prototype, 'send', 'xhr', (x, a) => {
      const m = xhrMeta.get(x) || {};
      return { url: m.url || null, method: m.method || 'GET', body: bodyPreview(a[0]) };
    });
  }
})();
//# sourceURL=privscan-preload.js
