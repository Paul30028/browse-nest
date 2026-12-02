import { spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import {
  formatFingerprintBadge,
  generateRealisticFingerprint,
} from '../../src/shared/fingerprintPresets.ts';
import type {
  ActiveSessionRuntime,
  KernelMetadata,
  NetworkShieldConfig,
  PrivacyProfile,
  ProxyEndpoint,
  SavedProxyNode,
} from '../../src/shared/types.ts';
import { LocalProxyBridge, probeNetworkEnvironment } from '../network/proxyBridge.ts';
import { SecretKeyBuffer } from '../security/cryptoVault.ts';
import {
  sealProfileDirectoryToVault,
  unsealVaultToProfileDirectory,
} from '../security/profileArchive.ts';
import { secureShredDirectory } from '../security/shredder.ts';
import type { VaultManager } from '../security/vaultManager.ts';
import {
  writeBuiltInTrackerShieldExtension,
  writeOfflineShieldDashboard,
} from '../shield/shieldAssets.ts';
import { CdpStealthController } from './cdpStealth.ts';
import { verifyKernelIntegrity } from './kernelManager.ts';

// ============================================================================
// BrowseNest Session Runner & Sandbox Lifecycle Orchestrator
// Coordinates:
//   Kernel SHA-256 check -> Proxy Bridge + Fail-Closed Geo-Sync ->
//   .bnvault Unsealing -> De-Googled Chromium Launch -> CDP Stealth Attach ->
//   Exit Watch -> Core Session Sealing -> Multi-Pass Secure Shredding
// ============================================================================

interface RunningHandle {
  info: ActiveSessionRuntime;
  runtimeDir: string;
  userDataDir: string;
  proc?: ChildProcess;
  proxyBridge?: LocalProxyBridge;
  cdp?: CdpStealthController;
  closingPromise?: Promise<void>;
}

async function allocateFreeLoopbackPort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const addr = srv.address();
      if (addr && typeof addr === 'object') {
        const port = addr.port;
        srv.close(() => resolve(port));
      } else {
        srv.close(() => reject(new Error('Unable to allocate loopback port')));
      }
    });
  });
}

function seedHexToNumeric32(seedHex: string): string {
  const clean = seedHex.replace(/[^0-9a-f]/gi, '').padEnd(8, '1').slice(0, 8);
  return String(Number.parseInt(clean, 16) >>> 0);
}

export class SessionRunner {
  private readonly sessions = new Map<string, RunningHandle>(); // key = profileId (or burnerId)
  private readonly onStateChange: () => void;
  private readonly vault: VaultManager;

  constructor(vault: VaultManager, onStateChange: () => void) {
    this.vault = vault;
    this.onStateChange = onStateChange;
  }

  listActiveSessions(): ActiveSessionRuntime[] {
    return Array.from(this.sessions.values()).map((h) => ({ ...h.info }));
  }

  getActiveRunIds(): Set<string> {
    return new Set(Array.from(this.sessions.values()).map((h) => h.info.runId));
  }

  isProfileRunning(profileId: string): boolean {
    return this.sessions.has(profileId);
  }

  /**
   * Launches an encrypted persistent PrivacyProfile.
   */
  async launchPersistentProfile(profileId: string): Promise<ActiveSessionRuntime> {
    if (this.sessions.has(profileId)) {
      throw new Error('该隐私分身已在运行或正在封存中，严禁并发双开');
    }

    const state = this.vault.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error('未找到指定的隐私分身');
    }

    const upstreamProxy = this.resolveProfileProxy(profile.network, state.proxies);
    return this.spawnIsolatedSession({
      profile,
      isBurner: false,
      kernel: state.settings.kernel,
      verifyHash: state.settings.verifyKernelHashBeforeLaunch,
      upstreamProxy,
    });
  }

  /**
   * Launches a zero-persistence Disposable Burner Profile.
   * Works EVEN WHEN the Vault is locked (using an explicit kernel metadata snapshot)!
   */
  async launchBurnerSession(options: {
    kernel: KernelMetadata;
    verifyHash: boolean;
    proxy?: ProxyEndpoint;
    dohEndpoint?: string;
  }): Promise<ActiveSessionRuntime> {
    const burnerNum =
      Array.from(this.sessions.values()).filter((s) => s.info.isBurner).length + 1;
    const burnerId = `burner_${crypto.randomBytes(6).toString('hex')}`;
    const fp = generateRealisticFingerprint(process.platform);

    const ephemeralProfile: PrivacyProfile = {
      id: burnerId,
      name: `阅后即焚 #${String(burnerNum).padStart(2, '0')}`,
      icon: 'flame',
      accentColor: 'rose',
      groupId: 'burner',
      encryptedNotes: '',
      startPageMode: 'shield_dashboard',
      customStartUrl: '',
      fingerprint: fp,
      network: {
        mode: options.proxy ? 'custom_proxy' : 'direct',
        customProxy: options.proxy,
        autoGeoSync: true,
        manualTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
        manualLanguages: ['en-US', 'en'],
        failClosedKillSwitch: true,
        webrtcPolicy: 'disable_non_proxied_udp',
        dohEndpoint: options.dohEndpoint || 'https://dns.quad9.net/dns-query',
      },
      profileFekHex: '',
      vaultSizeBytes: 0,
      createdAt: Date.now(),
    };

    return this.spawnIsolatedSession({
      profile: ephemeralProfile,
      isBurner: true,
      kernel: options.kernel,
      verifyHash: options.verifyHash,
      upstreamProxy: options.proxy,
    });
  }

  async terminateSession(profileId: string): Promise<void> {
    const handle = this.sessions.get(profileId);
    if (!handle) return;
    if (handle.closingPromise) {
      await handle.closingPromise;
      return;
    }

    if (handle.proc && !handle.proc.killed) {
      // Request graceful exit first so Chromium flushes SQLite WAL to disk before sealing
      handle.proc.kill('SIGTERM');
      await Promise.race([
        new Promise<void>((resolve) => handle.proc?.once('exit', () => resolve())),
        new Promise<void>((resolve) => setTimeout(resolve, 2500)),
      ]);
      if (handle.proc && handle.proc.exitCode === null) {
        handle.proc.kill('SIGKILL');
      }
    }

    if (handle.closingPromise) {
      await handle.closingPromise;
    }
  }

  async terminateAllSessions(): Promise<void> {
    const ids = Array.from(this.sessions.keys());
    await Promise.all(ids.map((id) => this.terminateSession(id)));
  }

  private resolveProfileProxy(
    netCfg: NetworkShieldConfig,
    savedProxies: SavedProxyNode[],
  ): ProxyEndpoint | undefined {
    if (netCfg.mode === 'direct') return undefined;
    if (netCfg.mode === 'custom_proxy') {
      if (!netCfg.customProxy?.host || !netCfg.customProxy?.port) {
        throw new Error('已启用独立代理模式，但未填写完整的代理服务器地址与端口');
      }
      return netCfg.customProxy;
    }
    if (netCfg.mode === 'saved_proxy') {
      const node = savedProxies.find((n) => n.id === netCfg.savedProxyId);
      if (!node) {
        throw new Error('该分身绑定的代理节点已不存在，请重新选择代理（Fail-Closed 已阻断直连）');
      }
      return node;
    }
    return undefined;
  }

  private async spawnIsolatedSession(params: {
    profile: PrivacyProfile;
    isBurner: boolean;
    kernel: KernelMetadata;
    verifyHash: boolean;
    upstreamProxy?: ProxyEndpoint;
  }): Promise<ActiveSessionRuntime> {
    const { profile, isBurner, kernel, verifyHash, upstreamProxy } = params;

    // Step 1: Supply-Chain Kernel SHA-256 Verification
    if (!kernel.configuredPath) {
      throw new Error('尚未配置隐私浏览器内核，请先在设置中关联或一键下载内核');
    }
    if (verifyHash) {
      await verifyKernelIntegrity(kernel);
    }

    const runId = `run_${Date.now()}_${crypto.randomBytes(5).toString('hex')}`;
    const runtimeDir = path.join(this.vault.runtimeRootDir, runId);
    const userDataDir = path.join(runtimeDir, 'user-data');
    const ephemeralCacheDir = path.join(runtimeDir, '_bn_ephemeral_cache');
    const shieldExtDir = path.join(runtimeDir, '_bn_shield_ext');
    const dashboardHtmlPath = path.join(runtimeDir, 'shield-check.html');

    const info: ActiveSessionRuntime = {
      runId,
      profileId: profile.id,
      profileName: profile.name,
      isBurner,
      state: 'unsealing',
      startedAt: Date.now(),
      fingerprintShortHash: formatFingerprintBadge(profile.fingerprint.seed),
    };

    const handle: RunningHandle = {
      info,
      runtimeDir,
      userDataDir,
    };
    this.sessions.set(profile.id, handle);
    this.onStateChange();

    try {
      // Step 2: Start Local Proxy Bridge & Enforce Fail-Closed Pre-Flight Geo-Sync
      let effectiveTimezone =
        profile.network.manualTimezone ||
        Intl.DateTimeFormat().resolvedOptions().timeZone ||
        'UTC';
      let effectiveLanguages =
        profile.network.manualLanguages.length > 0
          ? profile.network.manualLanguages
          : ['en-US', 'en'];
      let geoLat: number | undefined;
      let geoLon: number | undefined;

      if (upstreamProxy) {
        const bridge = new LocalProxyBridge(upstreamProxy);
        const localPort = await bridge.start();
        handle.proxyBridge = bridge;
        info.localProxyPort = localPort;

        const probe = await probeNetworkEnvironment(upstreamProxy, 11000);
        if (!probe.ok) {
          if (profile.network.failClosedKillSwitch) {
            throw new Error(
              `Fail-Closed 断流熔断保护已拦截启动：无法通过代理建立加密连接 (${probe.error || '连接超时'})，已阻止任何本机真实 IP 泄露`,
            );
          }
        } else {
          info.resolvedExitIp = probe.exitIp;
          info.resolvedCountry = probe.country
            ? `${probe.country}${probe.city ? ` · ${probe.city}` : ''}`
            : probe.countryCode;
          if (profile.network.autoGeoSync) {
            if (probe.timezone) effectiveTimezone = probe.timezone;
            if (probe.languages && probe.languages.length > 0) {
              effectiveLanguages = probe.languages;
            }
            geoLat = probe.latitude;
            geoLon = probe.longitude;
          }
        }
      } else if (profile.network.autoGeoSync) {
        effectiveTimezone = Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC';
      }
      info.resolvedTimezone = effectiveTimezone;

      // Step 3: Create Isolated Sandbox & Unseal .bnvault
      await fs.promises.mkdir(runtimeDir, { recursive: true, mode: 0o700 });
      await fs.promises.mkdir(ephemeralCacheDir, { recursive: true, mode: 0o700 });

      // Write Crash-Guard Marker BEFORE unsealing plaintext files
      await fs.promises.writeFile(
        path.join(runtimeDir, '.bn_marker.json'),
        JSON.stringify({
          runId,
          profileId: profile.id,
          profileName: profile.name,
          isBurner,
          startedAt: info.startedAt,
        }),
        { mode: 0o600 },
      );

      if (!isBurner) {
        const fek = SecretKeyBuffer.fromHex(profile.profileFekHex);
        try {
          await unsealVaultToProfileDirectory(
            this.vault.getProfileVaultPath(profile.id),
            userDataDir,
            fek,
            profile.id,
          );
        } finally {
          fek.zeroize();
        }
      } else {
        await fs.promises.mkdir(userDataDir, { recursive: true, mode: 0o700 });
      }

      // Harden Chromium Default/Preferences (DoH, 3rd-party cookie blocking, WebRTC)
      await this.writeHardenedChromiumPreferences(userDataDir, profile);

      // Step 4: Materialize Built-in Tracker Blocker MV3 Extension & Offline Shield Dashboard
      const loadedExtensions: string[] = [];
      if (
        profile.fingerprint.blockTrackers ||
        profile.fingerprint.sendGlobalPrivacyControl ||
        profile.fingerprint.stripTrackingParams
      ) {
        await writeBuiltInTrackerShieldExtension(shieldExtDir, {
          blockTrackers: profile.fingerprint.blockTrackers,
          sendGpc: profile.fingerprint.sendGlobalPrivacyControl,
          stripTrackingParams: profile.fingerprint.stripTrackingParams,
        });
        loadedExtensions.push(shieldExtDir);
      }

      await writeOfflineShieldDashboard(dashboardHtmlPath, {
        profileName: profile.name,
        isBurner,
        seedBadge: info.fingerprintShortHash,
        connectionSummary: upstreamProxy
          ? `加密代理隧道 (${upstreamProxy.protocol.toUpperCase()}) · ${info.resolvedCountry || '已隔离'}`
          : '本机网络直连（仅启用指纹与追踪器隔离，未隐藏公网 IP）',
        exitIp: info.resolvedExitIp || (upstreamProxy ? '通过代理解析' : '本机直连 IP'),
        expectedTimezone: effectiveTimezone,
        expectedLanguages: effectiveLanguages,
        webrtcPolicy: profile.network.webrtcPolicy,
        trackerShieldActive: profile.fingerprint.blockTrackers,
        gpcActive: profile.fingerprint.sendGlobalPrivacyControl,
      });

      const startUrl =
        profile.startPageMode === 'blank'
          ? 'about:blank'
          : profile.startPageMode === 'custom' && profile.customStartUrl.trim()
            ? profile.customStartUrl.trim()
            : pathToFileURL(dashboardHtmlPath).toString();

      // Step 5: Assemble Hardened Chromium + fingerprint-chromium CLI Flags
      const debugPort = await allocateFreeLoopbackPort();
      const args = this.buildChromiumArgs({
        profile,
        userDataDir,
        ephemeralCacheDir,
        debugPort,
        localProxyUrl: handle.proxyBridge?.proxyServerArg,
        timezone: effectiveTimezone,
        languages: effectiveLanguages,
        extensions: loadedExtensions,
        isFingerprintChromium: kernel.detectedType === 'fingerprint-chromium',
        startUrl,
      });

      const child = spawn(kernel.configuredPath, args, {
        detached: false,
        stdio: 'ignore',
        env: {
          ...process.env,
          TZ: effectiveTimezone, // OS-level ICU timezone alignment
          GOOGLE_API_KEY: 'no',
          GOOGLE_DEFAULT_CLIENT_ID: 'no',
          GOOGLE_DEFAULT_CLIENT_SECRET: 'no',
        },
      });

      handle.proc = child;
      info.pid = child.pid;
      info.state = 'running';
      this.onStateChange();

      // Step 6: Attach CDP Protocol Stealth & Domain-Keyed Farbling Controller
      const cdp = new CdpStealthController({
        fingerprint: profile.fingerprint,
        timezoneId: effectiveTimezone,
        languages: effectiveLanguages,
        latitude: geoLat,
        longitude: geoLon,
      });
      handle.cdp = cdp;
      await cdp.attachToBrowserPort(debugPort, 9000).catch(() => {
        // If user closed window within first 200ms or kernel blocks remote-debugging, continue safely
      });

      child.once('exit', () => {
        handle.closingPromise = this.handleProcessExit(handle, profile, isBurner);
      });

      return { ...info };
    } catch (err) {
      if (handle.cdp) handle.cdp.close();
      if (handle.proxyBridge) await handle.proxyBridge.stop().catch(() => {});
      await secureShredDirectory(runtimeDir).catch(() => {});
      this.sessions.delete(profile.id);
      this.onStateChange();
      throw err;
    }
  }

  private async handleProcessExit(
    handle: RunningHandle,
    profile: PrivacyProfile,
    isBurner: boolean,
  ): Promise<void> {
    handle.info.state = 'sealing';
    this.onStateChange();

    try {
      if (handle.cdp) {
        handle.cdp.close();
      }
      if (handle.proxyBridge) {
        await handle.proxyBridge.stop().catch(() => {});
      }

      // Brief pause on Windows so child renderer/network utility processes release SQLite handles
      await new Promise((r) => setTimeout(r, 250));

      if (!isBurner && this.vault.isUnlocked()) {
        const liveProfile = this.vault
          .getState()
          .profiles.find((p) => p.id === profile.id);
        if (liveProfile) {
          const fek = SecretKeyBuffer.fromHex(liveProfile.profileFekHex);
          try {
            const vaultBytes = await sealProfileDirectoryToVault(
              handle.userDataDir,
              this.vault.getProfileVaultPath(liveProfile.id),
              fek,
              liveProfile.id,
            );
            liveProfile.vaultSizeBytes = vaultBytes;
            liveProfile.lastUsedAt = Date.now();
            await this.vault.persistVaultState();
          } finally {
            fek.zeroize();
          }
        }
      }
    } finally {
      // Unconditionally multi-pass shred the entire temporary runtime directory!
      await secureShredDirectory(handle.runtimeDir).catch(() => {});
      this.sessions.delete(profile.id);
      this.onStateChange();
    }
  }

  private async writeHardenedChromiumPreferences(
    userDataDir: string,
    profile: PrivacyProfile,
  ): Promise<void> {
    const defaultDir = path.join(userDataDir, 'Default');
    await fs.promises.mkdir(defaultDir, { recursive: true, mode: 0o700 });
    const prefFile = path.join(defaultDir, 'Preferences');

    let prefs: Record<string, unknown> = {};
    try {
      if (fs.existsSync(prefFile)) {
        prefs = JSON.parse(await fs.promises.readFile(prefFile, 'utf8'));
      }
    } catch {
      prefs = {};
    }

    // Enforce anti-tracking, WebRTC IP handling, Do-Not-Track, and disable password leak telemetry
    prefs.enable_do_not_track = true;
    prefs.webrtc = {
      ip_handling_policy:
        profile.network.webrtcPolicy === 'disable_completely'
          ? 'disable_non_proxied_udp'
          : 'disable_non_proxied_udp',
      multiple_routes_enabled: false,
      nonproxied_udp_enabled: false,
    };
    prefs.profile = {
      ...(typeof prefs.profile === 'object' && prefs.profile ? prefs.profile : {}),
      cookie_controls_mode: 1, // Block third-party cookies
      block_third_party_cookies: true,
      password_manager_leak_detection: false,
    };
    prefs.safebrowsing = { enabled: false, enhanced: false };
    prefs.dns_over_https = {
      mode: 'automatic',
      templates: profile.network.dohEndpoint || 'https://dns.quad9.net/dns-query',
    };

    await fs.promises.writeFile(prefFile, JSON.stringify(prefs), { mode: 0o600 });
  }

  private buildChromiumArgs(opts: {
    profile: PrivacyProfile;
    userDataDir: string;
    ephemeralCacheDir: string;
    debugPort: number;
    localProxyUrl?: string;
    timezone: string;
    languages: string[];
    extensions: string[];
    isFingerprintChromium: boolean;
    startUrl: string;
  }): string[] {
    const { fp } = { fp: opts.profile.fingerprint };
    const primaryLang = opts.languages[0] || 'en-US';

    const args: string[] = [
      `--user-data-dir=${opts.userDataDir}`,
      `--disk-cache-dir=${opts.ephemeralCacheDir}`,
      `--remote-debugging-port=${opts.debugPort}`,
      '--remote-allow-origins=http://127.0.0.1:' + opts.debugPort,
      `--user-agent=${fp.userAgent}`,
      `--lang=${primaryLang}`,
      `--accept-lang=${opts.languages.join(',')}`,
      `--window-size=${Math.min(fp.screenWidth, 1440)},${Math.min(fp.screenHeight, 920)}`,

      // Strict De-Googling & Silent Telemetry Disabling
      '--no-first-run',
      '--no-default-browser-check',
      '--no-pings', // Blocks <a ping="..."> hyperlink tracking!
      '--disable-sync',
      '--disable-background-networking',
      '--disable-domain-reliability',
      '--disable-client-side-phishing-detection',
      '--disable-component-update',
      '--disable-breakpad',
      '--disable-crash-reporter',
      '--metrics-recording-only',
      '--disable-default-apps',
      '--disable-translate',
      '--password-store=basic', // Do not bind profile cookies/passwords to host machine OS user account!

      // Anti-Fingerprinting & Privacy Sandbox Disabling
      '--disable-blink-features=AutomationControlled',
      '--disable-features=PrivacySandboxSettings4,BrowsingTopics,BrowsingTopicsParameters,InterestGroupStorage,ConversionMeasurement,Fledge,FederatedCredentialManagement,WebRtcHideLocalIpsWithMdns,OptimizationHints,MediaRouter',

      // WebRTC Leak Hardening
      `--force-webrtc-ip-handling-policy=${opts.profile.network.webrtcPolicy === 'disable_completely' ? 'disable_non_proxied_udp' : 'disable_non_proxied_udp'}`,
      '--enforce-webrtc-ip-permission-check',
    ];

    if (opts.localProxyUrl) {
      args.push(`--proxy-server=${opts.localProxyUrl}`);
      // Prevent Chromium from bypassing proxy for anything except localhost CDP
      args.push('--proxy-bypass-list=<-loopback>');
      // Force host resolver rules to route everything through the proxy socket (Zero Local DNS Leak!)
      args.push('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1');
    }

    // Native C++ flags supported by open-source `fingerprint-chromium`
    if (opts.isFingerprintChromium) {
      const numericSeed = seedHexToNumeric32(fp.seed);
      const fpPlatform =
        fp.osPreset === 'macos' ? 'macos' : fp.osPreset === 'linux' ? 'linux' : 'windows';
      args.push(
        `--fingerprint=${numericSeed}`,
        `--fingerprint-platform=${fpPlatform}`,
        `--fingerprint-hardware-concurrency=${fp.hardwareConcurrency}`,
        `--timezone=${opts.timezone}`,
      );
    }

    if (opts.extensions.length > 0) {
      const joined = opts.extensions.join(',');
      args.push(`--disable-extensions-except=${joined}`, `--load-extension=${joined}`);
    }

    args.push(opts.startUrl);
    return args;
  }
}
