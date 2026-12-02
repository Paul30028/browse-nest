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
  BrowserEngineKind,
  KernelMetadata,
  NetworkShieldConfig,
  PrivacyProfile,
  ProxyEndpoint,
  SavedProxyNode,
  SessionFeedbackEvent,
} from '../../src/shared/types.ts';
import { LocalProxyBridge, probeNetworkEnvironment } from '../network/proxyBridge.ts';
import { SecretKeyBuffer } from '../security/cryptoVault.ts';
import {
  sealProfileDirectoryToVault,
  unsealVaultToProfileDirectory,
  type SealFaultInjector,
} from '../security/profileArchive.ts';
import { secureShredDirectory } from '../security/shredder.ts';
import type { RuntimeMarkerDisk, VaultManager } from '../security/vaultManager.ts';
import {
  writeBuiltInTrackerShieldExtension,
  writeOfflineShieldDashboard,
} from '../shield/shieldAssets.ts';
import { CdpStealthController } from './cdpStealth.ts';
import {
  buildFirefoxLaunchSpec,
  writeHardenedFirefoxProfile,
} from './firefoxProfile.ts';
import { verifyKernelIntegrity } from './kernelManager.ts';

// ============================================================================
// BrowseNest Dual-Engine Session Runner (Chromium + Firefox)
// Hardened Guarantees (Addresses All P1 Audit Findings):
//   1. Synchronous `error` & `exit` registration immediately upon `spawn()`
//      BEFORE any async CDP polling -> early browser close never leaks dirs!
//   2. Never deletes `runtimeDir` of a persistent profile unless the new
//      `.bnvault` is completely written, cryptographically verified & saved.
//      If Vault is locked or disk is full (`ENOSPC`), retains `runtimeDir` in
//      `pending_seal` state (`待封存`) for safe unlock/retry!
//   3. Preserves Browser Safe Browsing (phishing/malware hash-prefix checks)
//      and CRL/security component updates by default while disabling telemetry.
//   4. Full Chromium + Firefox (`-profile -no-remote -new-instance`) support.
// ============================================================================

interface RunningHandle {
  info: ActiveSessionRuntime;
  runtimeDir: string;
  userDataDir: string;
  markerPath: string;
  proc?: ChildProcess;
  processExited: boolean;
  proxyBridge?: LocalProxyBridge;
  cdp?: CdpStealthController;
  closingPromise?: Promise<void>;
}

export interface SessionRunnerOptions {
  /** Optional hook for deterministic fault-injection regression tests (e.g. ENOSPC) */
  sealFaultInjector?: SealFaultInjector;
  /** Optional flag to skip CDP WebSocket polling when spawning lightweight mock browser executables in tests */
  skipCdpAttach?: boolean;
  /** Optional test hook to invoke a JS mock browser via `node.exe <script> ...args` without shell:true */
  spawnOverride?: (exePath: string, args: string[]) => { command: string; args: string[] };
  /** Callback invoked when a session finishes closing with explicit user-facing outcome */
  onFeedback?: (ev: SessionFeedbackEvent) => void;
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
  private readonly sessions = new Map<string, RunningHandle>();
  private readonly onStateChange: () => void;
  private readonly vault: VaultManager;
  private options: SessionRunnerOptions;

  constructor(
    vault: VaultManager,
    onStateChange: () => void,
    options: SessionRunnerOptions = {},
  ) {
    this.vault = vault;
    this.onStateChange = onStateChange;
    this.options = options;
  }

  setTestOptions(opts: SessionRunnerOptions): void {
    this.options = { ...this.options, ...opts };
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
   * Waits for an already-triggered exit/seal pipeline on `profileId` (useful for tests & shutdown).
   */
  async waitForSessionSettled(profileId: string): Promise<void> {
    const h = this.sessions.get(profileId);
    if (h?.closingPromise) {
      await h.closingPromise;
    }
  }

  async launchPersistentProfile(profileId: string): Promise<ActiveSessionRuntime> {
    if (this.sessions.has(profileId)) {
      throw new Error('该隐私分身已在运行或正在封存中，严禁并发双开');
    }

    const pendingResidual = this.vault.hasPendingResidualForProfile(profileId);
    if (pendingResidual) {
      throw new Error(
        `该分身存在上次未完成归档的「待封存」数据 (${pendingResidual.runId})，请先在顶部提示栏点击「立即加密封存」以免覆盖您的登录状态！`,
      );
    }

    const state = this.vault.getState();
    const profile = state.profiles.find((p) => p.id === profileId);
    if (!profile) {
      throw new Error('未找到指定的隐私分身');
    }

    const engine: BrowserEngineKind = profile.engine || 'chromium';
    const kernel =
      engine === 'firefox' ? state.settings.firefoxKernel : state.settings.kernel;
    const upstreamProxy = this.resolveProfileProxy(profile.network, state.proxies);

    return this.spawnIsolatedSession({
      profile,
      isBurner: false,
      kernel,
      verifyHash: state.settings.verifyKernelHashBeforeLaunch,
      upstreamProxy,
    });
  }

  async launchBurnerSession(options: {
    kernel: KernelMetadata;
    verifyHash: boolean;
    proxy?: ProxyEndpoint;
    dohEndpoint?: string;
  }): Promise<ActiveSessionRuntime> {
    const engine: BrowserEngineKind = options.kernel.engine || 'chromium';
    const burnerNum =
      Array.from(this.sessions.values()).filter((s) => s.info.isBurner).length + 1;
    const burnerId = `burner_${crypto.randomBytes(6).toString('hex')}`;
    const fp = generateRealisticFingerprint(process.platform, undefined, 134, engine);

    const ephemeralProfile: PrivacyProfile = {
      id: burnerId,
      name: `阅后即焚 #${String(burnerNum).padStart(2, '0')} (${engine === 'firefox' ? 'Firefox' : 'Chromium'})`,
      engine,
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

    if (handle.proc && !handle.processExited) {
      handle.proc.kill('SIGTERM');
      await Promise.race([
        new Promise<void>((resolve) => {
          if (handle.processExited) resolve();
          else handle.proc?.once('exit', () => resolve());
        }),
        new Promise<void>((resolve) => setTimeout(resolve, 2500)),
      ]);
      if (handle.proc && !handle.processExited && handle.proc.exitCode === null) {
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
        throw new Error(
          '该分身绑定的代理节点已不存在，请重新选择代理（Fail-Closed 已阻断直连）',
        );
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
    const engine: BrowserEngineKind = profile.engine || kernel.engine || 'chromium';

    if (!kernel.configuredPath) {
      throw new Error(
        `尚未配置 ${engine === 'firefox' ? 'Firefox / Camoufox' : 'Chromium'} 浏览器内核，请先在「安全与内核设置」中绑定可执行文件`,
      );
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
    const markerPath = path.join(runtimeDir, '.bn_marker.json');

    const info: ActiveSessionRuntime = {
      runId,
      profileId: profile.id,
      profileName: profile.name,
      engine,
      isBurner,
      state: 'unsealing',
      startedAt: Date.now(),
      fingerprintShortHash: formatFingerprintBadge(profile.fingerprint.seed),
    };

    const handle: RunningHandle = {
      info,
      runtimeDir,
      userDataDir,
      markerPath,
      processExited: false,
    };
    this.sessions.set(profile.id, handle);
    this.onStateChange();

    try {
      // Step 1: Start Local Proxy Bridge & Pre-Flight Geo-Sync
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

      // Step 2: Create Sandbox & Unseal .bnvault
      await fs.promises.mkdir(runtimeDir, { recursive: true, mode: 0o700 });
      await fs.promises.mkdir(ephemeralCacheDir, { recursive: true, mode: 0o700 });

      const initialMarker: RuntimeMarkerDisk = {
        runId,
        profileId: profile.id,
        profileName: profile.name,
        engine,
        isBurner,
        startedAt: info.startedAt,
        browserExeName: path.basename(kernel.configuredPath),
        status: 'running',
      };
      await fs.promises.writeFile(markerPath, JSON.stringify(initialMarker, null, 2), {
        mode: 0o600,
      });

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

      // Step 3: Materialize Offline Shield Dashboard
      await writeOfflineShieldDashboard(dashboardHtmlPath, {
        profileName: `${profile.name} (${engine === 'firefox' ? 'Firefox' : 'Chromium'})`,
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

      // Step 4: Engine-Specific Configuration & Process Spawn
      let spawnArgs: string[];
      let spawnEnv: NodeJS.ProcessEnv;
      let debugPort = 0;

      if (engine === 'firefox') {
        await writeHardenedFirefoxProfile({
          profile,
          userDataDir,
          localProxyPort: handle.proxyBridge?.listenPort,
          timezone: effectiveTimezone,
          languages: effectiveLanguages,
          detectedType: kernel.detectedType,
          startUrl,
          latitude: geoLat,
          longitude: geoLon,
        });
        const ffSpec = buildFirefoxLaunchSpec({
          profile,
          userDataDir,
          localProxyPort: handle.proxyBridge?.listenPort,
          timezone: effectiveTimezone,
          languages: effectiveLanguages,
          detectedType: kernel.detectedType,
          startUrl,
          latitude: geoLat,
          longitude: geoLon,
        });
        spawnArgs = ffSpec.args;
        spawnEnv = { ...process.env, ...ffSpec.extraEnv };
      } else {
        await this.writeHardenedChromiumPreferences(userDataDir, profile);

        const isNativePrivacyChromium =
          kernel.detectedType === 'fingerprint-chromium' ||
          kernel.detectedType === 'ungoogled-chromium';
        const useCdpInjection = Boolean(
          profile.fingerprint.enableCdpInjection && !this.options.skipCdpAttach,
        );

        // Only mount unpacked MV3 extension via --load-extension on ungoogled/fingerprint-chromium
        // (branded Chrome/Edge flags --load-extension as developer-automated on Google Sign-In!)
        const loadedExtensions: string[] = [];
        if (
          isNativePrivacyChromium &&
          (profile.fingerprint.blockTrackers ||
            profile.fingerprint.sendGlobalPrivacyControl ||
            profile.fingerprint.stripTrackingParams)
        ) {
          await writeBuiltInTrackerShieldExtension(shieldExtDir, {
            blockTrackers: profile.fingerprint.blockTrackers,
            sendGpc: profile.fingerprint.sendGlobalPrivacyControl,
            stripTrackingParams: profile.fingerprint.stripTrackingParams,
          });
          loadedExtensions.push(shieldExtDir);
        }

        if (useCdpInjection) {
          debugPort = await allocateFreeLoopbackPort();
        }

        spawnArgs = this.buildChromiumArgs({
          profile,
          userDataDir,
          ephemeralCacheDir,
          debugPort: useCdpInjection ? debugPort : 0,
          localProxyUrl: handle.proxyBridge?.proxyServerArg,
          timezone: effectiveTimezone,
          languages: effectiveLanguages,
          extensions: loadedExtensions,
          isFingerprintChromium: kernel.detectedType === 'fingerprint-chromium',
          startUrl,
        });
        spawnEnv = {
          ...process.env,
          TZ: effectiveTimezone,
          ...(isNativePrivacyChromium
            ? {
                GOOGLE_API_KEY: 'no',
                GOOGLE_DEFAULT_CLIENT_ID: 'no',
                GOOGLE_DEFAULT_CLIENT_SECRET: 'no',
              }
            : {}),
        };
      }

      const resolvedSpawn = this.options.spawnOverride
        ? this.options.spawnOverride(kernel.configuredPath, spawnArgs)
        : { command: kernel.configuredPath, args: spawnArgs };

      const child = spawn(resolvedSpawn.command, resolvedSpawn.args, {
        detached: false,
        stdio: 'ignore',
        env: spawnEnv,
      });

      handle.proc = child;
      info.pid = child.pid;
      info.state = 'running';

      // CRITICAL P1 FIX: Register BOTH `error` and `exit` IMMEDIATELY & synchronously
      // in the exact same tick as `spawn()`, BEFORE any `await` (such as CDP attach)!
      const triggerExitOnce = () => {
        if (handle.processExited) return;
        handle.processExited = true;
        handle.closingPromise = this.handleProcessExit(handle, profile, isBurner);
      };
      child.once('error', triggerExitOnce);
      child.once('exit', triggerExitOnce);

      // Persist live PID into marker for Crash Guard ownership verification
      const runningMarker: RuntimeMarkerDisk = {
        ...initialMarker,
        browserPid: child.pid,
      };
      await fs.promises
        .writeFile(markerPath, JSON.stringify(runningMarker, null, 2), { mode: 0o600 })
        .catch(() => {});

      this.onStateChange();

      // Step 5: Attach CDP Stealth ONLY when explicitly enabled by user (avoids Google Sign-In block!)
      if (
        engine === 'chromium' &&
        debugPort > 0 &&
        !this.options.skipCdpAttach &&
        !handle.processExited
      ) {
        const cdp = new CdpStealthController({
          fingerprint: profile.fingerprint,
          timezoneId: effectiveTimezone,
          languages: effectiveLanguages,
          latitude: geoLat,
          longitude: geoLon,
        });
        handle.cdp = cdp;
        await cdp
          .attachToBrowserPort(debugPort, 8500, () => handle.processExited)
          .catch(() => {});
      }

      return { ...info };
    } catch (err) {
      if (!handle.proc) {
        if (handle.cdp) handle.cdp.close();
        if (handle.proxyBridge) await handle.proxyBridge.stop().catch(() => {});
        await secureShredDirectory(runtimeDir).catch(() => {});
        this.sessions.delete(profile.id);
        this.onStateChange();
      }
      throw err;
    }
  }

  /**
   * Unified Exit & Seal Pipeline (Addresses P1 Data-Loss Findings):
   * - For Burner profiles: tears down proxy/CDP and shreds ephemeral runtimeDir.
   * - For Persistent profiles:
   *   1. If Vault was locked while running -> DO NOT SHRED! Marks `pending_seal`!
   *   2. If sealing or state save throws (`ENOSPC` / I/O) -> DO NOT SHRED! Marks `pending_seal`!
   *   3. ONLY deletes `runtimeDir` AFTER new `.bnvault` is 100% written, verified, and saved!
   */
  private async handleProcessExit(
    handle: RunningHandle,
    profile: PrivacyProfile,
    isBurner: boolean,
  ): Promise<void> {
    handle.info.state = 'sealing';
    this.onStateChange();

    if (handle.cdp) {
      handle.cdp.close();
    }
    if (handle.proxyBridge) {
      await handle.proxyBridge.stop().catch(() => {});
    }

    // Brief pause on Windows so child utility processes release SQLite WAL handles cleanly
    await new Promise((r) => setTimeout(r, 200));

    if (isBurner) {
      await secureShredDirectory(handle.runtimeDir).catch(() => {});
      this.sessions.delete(profile.id);
      this.onStateChange();
      this.options.onFeedback?.({
        id: `fb_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        profileId: profile.id,
        profileName: profile.name,
        isBurner: true,
        outcome: 'cleaned',
        message: `已清理：临时浏览「${profile.name}」的独立运行目录已覆写并移除。`,
        downloadsNotice:
          '提示：若期间有文件下载至系统「下载」目录，该文件仍会保留在原地，如需清除请手动删除。',
        timestamp: Date.now(),
      });
      return;
    }

    // Persistent Profile Exit: Check if Vault is currently unlocked!
    if (!this.vault.isUnlocked()) {
      const reason =
        '关闭浏览器时隐私保险库处于锁定状态，本次登录态与网站数据已完整保留在「待封存」安全区，解锁保险库后点击「立即加密封存」即可归档。';
      await this.retainAsPendingSeal(handle, profile, reason);
      return;
    }

    try {
      const liveProfile = this.vault
        .getState()
        .profiles.find((p) => p.id === profile.id);
      if (!liveProfile) {
        // Profile was explicitly deleted by user while running -> shred safely
        await secureShredDirectory(handle.runtimeDir).catch(() => {});
        this.sessions.delete(profile.id);
        this.onStateChange();
        return;
      }

      const fek = SecretKeyBuffer.fromHex(liveProfile.profileFekHex);
      try {
        const vaultBytes = await sealProfileDirectoryToVault(
          handle.userDataDir,
          this.vault.getProfileVaultPath(liveProfile.id),
          fek,
          liveProfile.id,
          this.options.sealFaultInjector,
        );
        liveProfile.vaultSizeBytes = vaultBytes;
        liveProfile.lastUsedAt = Date.now();
        await this.vault.persistVaultState();
      } finally {
        fek.zeroize();
      }

      // ONLY reached when new .bnvault is completely written, verified & vault index saved!
      await secureShredDirectory(handle.runtimeDir);
      this.vault.removeCrashResidual(handle.info.runId);
      this.sessions.delete(profile.id);
      this.onStateChange();
      this.options.onFeedback?.({
        id: `fb_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
        profileId: profile.id,
        profileName: profile.name,
        isBurner: false,
        outcome: 'saved',
        message: `已保存：常用空间「${profile.name}」已完成加密封存与完整性核验，临时运行目录已清理。`,
        downloadsNotice: '提示：浏览器下载到系统「下载」目录的文件会继续保留。',
        timestamp: Date.now(),
      });
    } catch (sealErr) {
      const errMsg = sealErr instanceof Error ? sealErr.message : '磁盘写入异常';
      const reason = `自动加密封存未完成 (${errMsg})；原始运行目录与旧存档均完好保留为「待封存」，清理磁盘空间后可一键重试。`;
      await this.retainAsPendingSeal(handle, profile, reason);
    }
  }

  private async retainAsPendingSeal(
    handle: RunningHandle,
    profile: PrivacyProfile,
    reason: string,
  ): Promise<void> {
    const pendingMarker: RuntimeMarkerDisk = {
      runId: handle.info.runId,
      profileId: profile.id,
      profileName: profile.name,
      engine: profile.engine || 'chromium',
      isBurner: false,
      startedAt: handle.info.startedAt,
      status: 'pending_seal',
      lastError: reason,
    };
    await fs.promises
      .writeFile(handle.markerPath, JSON.stringify(pendingMarker, null, 2), {
        mode: 0o600,
      })
      .catch(() => {});

    this.vault.upsertCrashResidual({
      runId: handle.info.runId,
      profileId: profile.id,
      profileName: profile.name,
      engine: profile.engine || 'chromium',
      isBurner: false,
      status: 'pending_seal',
      lastError: reason,
      detectedAt: Date.now(),
      runtimeDir: handle.runtimeDir,
    });

    this.sessions.delete(profile.id);
    this.onStateChange();
    this.options.onFeedback?.({
      id: `fb_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`,
      profileId: profile.id,
      profileName: profile.name,
      isBurner: false,
      outcome: 'pending_seal',
      message: `待封存：「${profile.name}」未完成加密归档，原始目录已完整保留，解锁后可重试。`,
      downloadsNotice: reason,
      timestamp: Date.now(),
    });
  }

  /**
   * Writes hardened Chromium Preferences while KEEPING Safe Browsing standard
   * local hash-prefix protection ON (Addresses P1 Security Default Finding).
   */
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

    prefs.enable_do_not_track = profile.fingerprint.sendGlobalPrivacyControl;
    prefs.webrtc = {
      ip_handling_policy: 'disable_non_proxied_udp',
      multiple_routes_enabled: false,
      nonproxied_udp_enabled: false,
    };
    prefs.profile = {
      ...(typeof prefs.profile === 'object' && prefs.profile ? prefs.profile : {}),
      cookie_controls_mode: 1, // Block third-party tracking cookies
      block_third_party_cookies: true,
      password_manager_leak_detection: false,
    };
    // KEEP standard Safe Browsing (local prefix DB malware/phishing defense) ENABLED,
    // while keeping `enhanced` (real-time URL/DOM cloud telemetry) DISABLED!
    prefs.safebrowsing = {
      enabled: true,
      enhanced: false,
    };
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
    const fp = opts.profile.fingerprint;
    const primaryLang = opts.languages[0] || 'en-US';
    const hostIsWindows = process.platform === 'win32';
    const hostIsMac = process.platform === 'darwin';
    const matchesHostOs =
      (hostIsWindows && (fp.osPreset === 'win11' || fp.osPreset === 'win10')) ||
      (hostIsMac && fp.osPreset === 'macos') ||
      (!hostIsWindows && !hostIsMac && fp.osPreset === 'linux');

    const args: string[] = [
      `--user-data-dir=${opts.userDataDir}`,
      `--disk-cache-dir=${opts.ephemeralCacheDir}`,
      `--lang=${primaryLang}`,
      `--accept-lang=${opts.languages.join(',')}`,
      `--window-size=${Math.min(fp.screenWidth, 1440)},${Math.min(fp.screenHeight, 920)}`,

      // Telemetry & Tracking Stripping ONLY (Safe Browsing & Google OAuth compatibility intact!)
      '--no-first-run',
      '--no-default-browser-check',
      '--no-pings',
      '--disable-sync',
      '--disable-domain-reliability',
      '--disable-breakpad',
      '--disable-crash-reporter',
      '--metrics-recording-only',
      '--disable-default-apps',
      '--disable-translate',

      // Ad-Tech Privacy Sandbox Disabling (without automation flags!)
      '--disable-features=PrivacySandboxSettings4,BrowsingTopics,BrowsingTopicsParameters,InterestGroupStorage,ConversionMeasurement,Fledge,FederatedCredentialManagement,WebRtcHideLocalIpsWithMdns,OptimizationHints,MediaRouter',

      // WebRTC Leak Hardening
      '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--enforce-webrtc-ip-permission-check',
    ];

    // Only override User-Agent if cross-OS spoofing is requested;
    // otherwise let Chromium emit its authentic native UA & Sec-CH-UA matching its real TLS JA4!
    if (!matchesHostOs) {
      args.push(`--user-agent=${fp.userAgent}`);
    }

    // Only open remote-debugging-port when user explicitly enables CDP JS injection
    if (opts.debugPort > 0) {
      args.push(
        `--remote-debugging-port=${opts.debugPort}`,
        `--remote-allow-origins=http://127.0.0.1:${opts.debugPort}`,
        '--disable-blink-features=AutomationControlled',
      );
    }

    if (opts.localProxyUrl) {
      args.push(`--proxy-server=${opts.localProxyUrl}`);
      args.push('--proxy-bypass-list=<-loopback>');
      args.push('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1');
    }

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
