import WebSocket from 'ws';
import type { FingerprintConfig } from '../../src/shared/types.ts';

// ============================================================================
// BrowseNest CDP Protocol-Level Stealth & Domain-Keyed Farbling Controller
//
// Defense-in-Depth Layer:
//   1. Native Blink ICU Timezone & Locale override via CDP `Emulation.*`
//   2. Full Client Hints (`Sec-CH-UA-*`) & Navigator Platform alignment
//   3. Auto-attaches to every Tab, Popup, Out-of-Process Iframe & ServiceWorker
//      with `waitForDebuggerOnStart: true` so ZERO website scripts execute
//      before the deterministic privacy shield is active!
//   4. Domain-Keyed Deterministic Farbling (inspired by Brave Privacy Research):
//      Derives noise from (ProfileSeed + SiteHostname), making fingerprints
//      consistent per site yet un-linkable across different domains!
// ============================================================================

export interface CdpShieldParams {
  fingerprint: FingerprintConfig;
  timezoneId: string;
  languages: string[];
  latitude?: number;
  longitude?: number;
}

/**
 * Generates the self-contained preload script evaluated inside isolated page contexts
 * via `Page.addScriptToEvaluateOnNewDocument`.
 * Preserves native `Function.prototype.toString` signatures via WeakMap cloaking.
 */
export function buildPreDocumentStealthScript(params: CdpShieldParams): string {
  const configJson = JSON.stringify({
    seed: params.fingerprint.seed,
    hwConcurrency: params.fingerprint.hardwareConcurrency,
    deviceMemory: params.fingerprint.deviceMemoryGb,
    platform: params.fingerprint.platform,
    screenWidth: params.fingerprint.screenWidth,
    screenHeight: params.fingerprint.screenHeight,
    dpr: params.fingerprint.deviceScaleFactor,
    webglVendor: params.fingerprint.webglVendor,
    webglRenderer: params.fingerprint.webglRenderer,
    canvasNoise: params.fingerprint.canvasNoise,
    webglNoise: params.fingerprint.webglNoise,
    audioNoise: params.fingerprint.audioNoise,
    clientRectsNoise: params.fingerprint.clientRectsNoise,
    blockDeviceApis: params.fingerprint.blockBatteryAndDeviceApis,
    gpc: params.fingerprint.sendGlobalPrivacyControl,
    languages: params.languages,
  });

  return `(function() {
    'use strict';
    const CFG = ${configJson};

    // Preserve native Function.prototype.toString to defeat prototype tampering checks
    const cloakedFns = new WeakMap();
    const origFnToString = Function.prototype.toString;
    const patchedToString = new Proxy(origFnToString, {
      apply(target, thisArg, args) {
        if (cloakedFns.has(thisArg)) {
          return cloakedFns.get(thisArg);
        }
        return Reflect.apply(target, thisArg, args);
      }
    });
    cloakedFns.set(patchedToString, 'function toString() { [native code] }');
    Object.defineProperty(Function.prototype, 'toString', {
      value: patchedToString,
      writable: true,
      configurable: true
    });

    function cloakMethod(obj, prop, replacementFn) {
      if (!obj) return;
      const desc = Object.getOwnPropertyDescriptor(obj, prop);
      if (!desc || !desc.configurable) return;
      const nativeSig = 'function ' + String(prop) + '() { [native code] }';
      cloakedFns.set(replacementFn, nativeSig);
      Object.defineProperty(obj, prop, {
        ...desc,
        value: replacementFn
      });
    }

    function cloakGetter(obj, prop, getterFn) {
      if (!obj) return;
      const desc = Object.getOwnPropertyDescriptor(obj, prop);
      if (desc && !desc.configurable) return;
      cloakedFns.set(getterFn, 'function get ' + String(prop) + '() { [native code] }');
      Object.defineProperty(obj, prop, {
        get: getterFn,
        enumerable: desc ? desc.enumerable : true,
        configurable: true
      });
    }

    // Domain-Keyed Deterministic Hash (FNV-1a + Mulberry32)
    // Same profile + same domain = 100% stable; different domain or different profile = uncorrelated!
    const domainKey = (location && location.hostname) ? location.hostname.split('.').slice(-2).join('.') : 'local';
    function makePrng(saltTag) {
      const str = CFG.seed + '::' + domainKey + '::' + saltTag;
      let h = 0x811c9dc5;
      for (let i = 0; i < str.length; i++) {
        h ^= str.charCodeAt(i);
        h = Math.imul(h, 0x01000193);
      }
      let state = h >>> 0;
      return function nextUint32() {
        state = (state + 0x6D2B79F5) >>> 0;
        let t = Math.imul(state ^ (state >>> 15), 1 | state);
        t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
        return (t ^ (t >>> 14)) >>> 0;
      };
    }

    // 1. Navigator Hardware, Platform, Languages & Global Privacy Control (Sec-GPC)
    const navProto = Object.getPrototypeOf(navigator);
    cloakGetter(navProto, 'hardwareConcurrency', () => CFG.hwConcurrency);
    cloakGetter(navProto, 'deviceMemory', () => CFG.deviceMemory);
    cloakGetter(navProto, 'platform', () => CFG.platform);
    cloakGetter(navProto, 'languages', () => Object.freeze([...CFG.languages]));
    cloakGetter(navProto, 'language', () => CFG.languages[0] || 'en-US');
    cloakGetter(navProto, 'webdriver', () => false);
    if (CFG.gpc) {
      cloakGetter(navProto, 'globalPrivacyControl', () => true);
      cloakGetter(navProto, 'doNotTrack', () => '1');
    }

    // 2. Screen & Viewport Geometry Isolation
    if (typeof Screen !== 'undefined') {
      cloakGetter(Screen.prototype, 'width', () => CFG.screenWidth);
      cloakGetter(Screen.prototype, 'height', () => CFG.screenHeight);
      cloakGetter(Screen.prototype, 'availWidth', () => CFG.screenWidth);
      cloakGetter(Screen.prototype, 'availHeight', () => Math.max(480, CFG.screenHeight - 40));
      cloakGetter(Screen.prototype, 'colorDepth', () => 24);
      cloakGetter(Screen.prototype, 'pixelDepth', () => 24);
    }

    // 3. Block High-Entropy Device Tracking APIs (Battery, Bluetooth, USB, Serial)
    if (CFG.blockDeviceApis && navProto) {
      if ('getBattery' in navProto) {
        cloakMethod(navProto, 'getBattery', () => Promise.reject(new DOMException('Permission denied', 'NotAllowedError')));
      }
      for (const api of ['bluetooth', 'usb', 'serial', 'hid']) {
        if (api in navProto) {
          cloakGetter(navProto, api, () => undefined);
        }
      }
    }

    // 4. Deterministic Canvas 2D Sub-LSB Pixel Farbling
    if (CFG.canvasNoise && typeof CanvasRenderingContext2D !== 'undefined') {
      const origGetImageData = CanvasRenderingContext2D.prototype.getImageData;
      function applyCanvasNoise(imgData) {
        const rand = makePrng('canvas2d:' + imgData.width + 'x' + imgData.height);
        const data = imgData.data;
        const step = Math.max(4, Math.floor(data.length / 64) & ~3);
        for (let i = 0; i < data.length; i += step) {
          const delta = (rand() % 3) - 1; // -1, 0, or +1 imperceptible LSB shift
          data[i] = Math.max(0, Math.min(255, data[i] + delta));
        }
        return imgData;
      }

      cloakMethod(CanvasRenderingContext2D.prototype, 'getImageData', function(sx, sy, sw, sh, settings) {
        const res = Reflect.apply(origGetImageData, this, arguments);
        return applyCanvasNoise(res);
      });

      const origToDataURL = HTMLCanvasElement.prototype.toDataURL;
      cloakMethod(HTMLCanvasElement.prototype, 'toDataURL', function() {
        const ctx2d = this.getContext && this.getContext('2d');
        if (ctx2d && this.width > 0 && this.height > 0) {
          try {
            const copy = document.createElement('canvas');
            copy.width = this.width;
            copy.height = this.height;
            const cctx = copy.getContext('2d');
            cctx.drawImage(this, 0, 0);
            const img = Reflect.apply(origGetImageData, cctx, [0, 0, copy.width, copy.height]);
            cctx.putImageData(applyCanvasNoise(img), 0, 0);
            return Reflect.apply(origToDataURL, copy, arguments);
          } catch (_) {}
        }
        return Reflect.apply(origToDataURL, this, arguments);
      });
    }

    // 5. WebGL 1 & WebGL 2 Vendor/Renderer & ReadPixels Farbling
    function patchWebGLProto(proto) {
      if (!proto) return;
      const origGetParam = proto.getParameter;
      cloakMethod(proto, 'getParameter', function(pname) {
        if (pname === 37445) return CFG.webglVendor;   // UNMASKED_VENDOR_WEBGL
        if (pname === 37446) return CFG.webglRenderer; // UNMASKED_RENDERER_WEBGL
        return Reflect.apply(origGetParam, this, arguments);
      });
      if (CFG.webglNoise && proto.readPixels) {
        const origReadPixels = proto.readPixels;
        cloakMethod(proto, 'readPixels', function() {
          const res = Reflect.apply(origReadPixels, this, arguments);
          const pixels = arguments[6];
          if (pixels && pixels.length > 16 && (pixels instanceof Uint8Array || pixels instanceof Uint8ClampedArray)) {
            const rand = makePrng('webgl-px');
            pixels[0] = (pixels[0] ^ (rand() & 1));
            pixels[pixels.length >> 1] = (pixels[pixels.length >> 1] ^ (rand() & 1));
          }
          return res;
        });
      }
    }
    if (typeof WebGLRenderingContext !== 'undefined') patchWebGLProto(WebGLRenderingContext.prototype);
    if (typeof WebGL2RenderingContext !== 'undefined') patchWebGLProto(WebGL2RenderingContext.prototype);

    // 6. AudioContext Sample Deterministic Micro-Perturbation
    if (CFG.audioNoise && typeof AudioBuffer !== 'undefined') {
      const origGetChannelData = AudioBuffer.prototype.getChannelData;
      const perturbedBuffers = new WeakSet();
      cloakMethod(AudioBuffer.prototype, 'getChannelData', function(channel) {
        const arr = Reflect.apply(origGetChannelData, this, arguments);
        if (!perturbedBuffers.has(arr) && arr.length > 0) {
          perturbedBuffers.add(arr);
          const rand = makePrng('audio:' + channel + ':' + arr.length);
          const stride = Math.max(1, Math.floor(arr.length / 32));
          for (let i = 0; i < arr.length; i += stride) {
            arr[i] += ((rand() % 200) - 100) * 1e-8;
          }
        }
        return arr;
      });
    }

    // 7. DOMRect / getBoundingClientRect Sub-Pixel Farbling (Anti-Font-Metric Fingerprinting)
    if (CFG.clientRectsNoise && typeof Element !== 'undefined') {
      const origGetBCR = Element.prototype.getBoundingClientRect;
      const rectRand = makePrng('domrect');
      const jitter = ((rectRand() % 19) + 1) * 1e-5;
      cloakMethod(Element.prototype, 'getBoundingClientRect', function() {
        const r = Reflect.apply(origGetBCR, this, arguments);
        if (!r || (r.width === 0 && r.height === 0)) return r;
        return new DOMRect(r.x + jitter, r.y + jitter, r.width + jitter, r.height + jitter);
      });
    }
  })();`;
}

export class CdpStealthController {
  private ws: WebSocket | null = null;
  private msgId = 1;
  private readonly pending = new Map<
    number,
    { resolve: (v: unknown) => void; reject: (e: Error) => void }
  >();
  private readonly stealthScript: string;
  private readonly params: CdpShieldParams;

  constructor(params: CdpShieldParams) {
    this.params = params;
    this.stealthScript = buildPreDocumentStealthScript(params);
  }

  async attachToBrowserPort(
    debugPort: number,
    timeoutMs = 9000,
    shouldAbort?: () => boolean,
  ): Promise<void> {
    const wsUrl = await this.discoverBrowserWsEndpoint(debugPort, timeoutMs, shouldAbort);
    await new Promise<void>((resolve, reject) => {
      const socket = new WebSocket(wsUrl);
      this.ws = socket;

      socket.once('open', () => resolve());
      socket.once('error', (err) => reject(err));
      socket.on('message', (raw) => this.handleMessage(String(raw)));
      socket.on('close', () => {
        for (const p of this.pending.values()) {
          p.reject(new Error('CDP connection closed'));
        }
        this.pending.clear();
      });
    });

    // Discover existing page targets and enable auto-attach for all future tabs/popups/iframes
    await this.sendCommand('Target.setDiscoverTargets', { discover: true });
    await this.sendCommand('Target.setAutoAttach', {
      autoAttach: true,
      waitForDebuggerOnStart: true,
      flatten: true,
    });

    const targetsResp = (await this.sendCommand('Target.getTargets', {})) as {
      targetInfos?: Array<{ targetId: string; type: string }>;
    };
    for (const t of targetsResp.targetInfos ?? []) {
      if (t.type === 'page') {
        const attach = (await this.sendCommand('Target.attachToTarget', {
          targetId: t.targetId,
          flatten: true,
        })) as { sessionId?: string };
        if (attach.sessionId) {
          await this.applyShieldToTargetSession(attach.sessionId).catch(() => {});
        }
      }
    }
  }

  close(): void {
    if (this.ws) {
      try {
        this.ws.close();
      } catch {
        // Ignore
      }
      this.ws = null;
    }
  }

  private async applyShieldToTargetSession(sessionId: string): Promise<void> {
    const fp = this.params.fingerprint;
    const primaryLocale = this.params.languages[0] || 'en-US';
    const acceptLanguage = this.params.languages
      .map((lang, idx) => (idx === 0 ? lang : `${lang};q=${Math.max(0.5, 1 - idx * 0.1).toFixed(1)}`))
      .join(',');

    const platformBrand =
      fp.osPreset === 'macos' ? 'macOS' : fp.osPreset === 'linux' ? 'Linux' : 'Windows';
    const major = String(fp.chromeMajorVersion);

    await this.sendCommand('Page.enable', {}, sessionId);
    await this.sendCommand(
      'Page.addScriptToEvaluateOnNewDocument',
      { source: this.stealthScript },
      sessionId,
    );

    await this.sendCommand(
      'Emulation.setUserAgentOverride',
      {
        userAgent: fp.userAgent,
        acceptLanguage,
        platform: fp.platform,
        userAgentMetadata: {
          brands: [
            { brand: 'Not(A:Brand', version: '99' },
            { brand: 'Chromium', version: major },
            { brand: 'Google Chrome', version: major },
          ],
          fullVersionList: [
            { brand: 'Not(A:Brand', version: '99.0.0.0' },
            { brand: 'Chromium', version: `${major}.0.0.0` },
            { brand: 'Google Chrome', version: `${major}.0.0.0` },
          ],
          platform: platformBrand,
          platformVersion: fp.osPreset === 'win11' ? '15.0.0' : '10.0.0',
          architecture: 'x86',
          model: '',
          mobile: false,
          bitness: '64',
        },
      },
      sessionId,
    ).catch(() => {});

    if (this.params.timezoneId) {
      await this.sendCommand(
        'Emulation.setTimezoneOverride',
        { timezoneId: this.params.timezoneId },
        sessionId,
      ).catch(() => {});
    }

    await this.sendCommand(
      'Emulation.setLocaleOverride',
      { locale: primaryLocale.replace('-', '_') },
      sessionId,
    ).catch(() => {});

    if (
      typeof this.params.latitude === 'number' &&
      typeof this.params.longitude === 'number'
    ) {
      await this.sendCommand(
        'Emulation.setGeolocationOverride',
        {
          latitude: this.params.latitude,
          longitude: this.params.longitude,
          accuracy: 50,
        },
        sessionId,
      ).catch(() => {});
    }

    // Resume target if paused via waitForDebuggerOnStart
    await this.sendCommand('Runtime.runIfWaitingForDebugger', {}, sessionId).catch(() => {});
  }

  private handleMessage(raw: string): void {
    let msg: {
      id?: number;
      method?: string;
      params?: Record<string, unknown>;
      result?: unknown;
      error?: { message?: string };
    };
    try {
      msg = JSON.parse(raw);
    } catch {
      return;
    }

    if (typeof msg.id === 'number') {
      const waiter = this.pending.get(msg.id);
      if (waiter) {
        this.pending.delete(msg.id);
        if (msg.error) {
          waiter.reject(new Error(msg.error.message || 'CDP command error'));
        } else {
          waiter.resolve(msg.result);
        }
      }
      return;
    }

    if (msg.method === 'Target.attachedToTarget' && msg.params) {
      const sessionId = msg.params.sessionId as string | undefined;
      const targetInfo = msg.params.targetInfo as { type?: string } | undefined;
      if (sessionId) {
        if (
          targetInfo?.type === 'page' ||
          targetInfo?.type === 'iframe' ||
          targetInfo?.type === 'worker'
        ) {
          void this.applyShieldToTargetSession(sessionId);
        } else {
          void this.sendCommand('Runtime.runIfWaitingForDebugger', {}, sessionId).catch(
            () => {},
          );
        }
      }
    }
  }

  private sendCommand(
    method: string,
    params: Record<string, unknown>,
    sessionId?: string,
  ): Promise<unknown> {
    if (!this.ws || this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error('CDP WebSocket not open'));
    }
    const id = this.msgId++;
    const payload = JSON.stringify({
      id,
      method,
      params,
      ...(sessionId ? { sessionId } : {}),
    });

    return new Promise((resolve, reject) => {
      this.pending.set(id, { resolve, reject });
      this.ws!.send(payload, (err) => {
        if (err) {
          this.pending.delete(id);
          reject(err);
        }
      });
    });
  }

  private async discoverBrowserWsEndpoint(
    debugPort: number,
    timeoutMs: number,
    shouldAbort?: () => boolean,
  ): Promise<string> {
    const deadline = Date.now() + timeoutMs;
    const url = `http://127.0.0.1:${debugPort}/json/version`;

    while (Date.now() < deadline) {
      if (shouldAbort?.()) {
        throw new Error('Browser process exited before CDP attach');
      }
      try {
        const res = await fetch(url);
        if (res.ok) {
          const data = (await res.json()) as { webSocketDebuggerUrl?: string };
          if (data.webSocketDebuggerUrl) {
            return data.webSocketDebuggerUrl;
          }
        }
      } catch {
        // Kernel still starting up
      }
      await new Promise((r) => setTimeout(r, 80));
    }
    throw new Error('等待隐私内核 CDP 安全控制通道就绪超时');
  }
}
