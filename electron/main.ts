import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { app, BrowserWindow, dialog, ipcMain, safeStorage, session } from 'electron';
import {
  buildUserAgent,
  generateRealisticFingerprint,
} from '../src/shared/fingerprintPresets.ts';
import type {
  BrowserEngineKind,
  KernelMetadata,
  PrivacyProfile,
  ProfileGroup,
  ProxyEndpoint,
  SavedProxyNode,
  SaveProfileInput,
  SecuritySettings,
  VaultAuthMode,
  VaultStatusSnapshot,
} from '../src/shared/types.ts';
import {
  downloadOfficialFingerprintChromium,
  inspectAndRegisterKernel,
  scanLocalBrowserCandidates,
} from './engine/kernelManager.ts';
import { SessionRunner } from './engine/sessionRunner.ts';
import { probeNetworkEnvironment } from './network/proxyBridge.ts';
import type {
  LaunchBurnerRequest,
  ProbeProxyRequest,
  SaveProxyNodeInput,
} from './preload.ts';
import { SecretKeyBuffer } from './security/cryptoVault.ts';
import { KeyedAsyncMutex } from './security/profileMutex.ts';
import {
  mergeNetworkConfigInput,
  mergeProxyEndpointSecret,
  toPublicPrivacyProfile,
  toPublicSavedProxyNode,
  toPublicVaultView,
} from './security/publicDto.ts';
import { secureShredFile } from './security/shredder.ts';
import { VaultManager } from './security/vaultManager.ts';

// ============================================================================
// BrowseNest Hardened Main Process
// - Strict Secret Boundary: `profileFekHex` & proxy `password` never leave Main
// - Dual Engine (Chromium + Firefox/Camoufox) & Pending-Seal Safe Recovery
// ============================================================================

let mainWindow: BrowserWindow | null = null;
let vault: VaultManager;
let runner: SessionRunner;
const profileMutex = new KeyedAsyncMutex();
let lastActivityAt = Date.now();
let autoLockTimer: NodeJS.Timeout | null = null;
let burnerKernelHintPath = '';

interface PublicKernelHints {
  chromium?: KernelMetadata;
  firefox?: KernelMetadata;
}

function readPublicKernelHints(): PublicKernelHints {
  try {
    if (burnerKernelHintPath && fs.existsSync(burnerKernelHintPath)) {
      const raw = JSON.parse(fs.readFileSync(burnerKernelHintPath, 'utf8'));
      if (raw && typeof raw === 'object') {
        if ('configuredPath' in raw) {
          const single = raw as KernelMetadata;
          return single.engine === 'firefox'
            ? { firefox: single }
            : { chromium: single };
        }
        return raw as PublicKernelHints;
      }
    }
  } catch {
    // Ignore
  }
  return {};
}

function savePublicKernelHint(meta: KernelMetadata): void {
  if (!burnerKernelHintPath || !meta.configuredPath) return;
  try {
    const existing = readPublicKernelHints();
    if (meta.engine === 'firefox') {
      existing.firefox = meta;
    } else {
      existing.chromium = meta;
    }
    fs.writeFileSync(burnerKernelHintPath, JSON.stringify(existing, null, 2), {
      mode: 0o600,
    });
  } catch {
    // Ignore
  }
}

function touchUserActivity(): void {
  lastActivityAt = Date.now();
}

function buildStatusSnapshot(): VaultStatusSnapshot {
  const sessions = runner.listActiveSessions();
  const activeBurnerCount = sessions.filter((s) => s.isBurner).length;
  const activePersistentCount = sessions.filter((s) => !s.isBurner).length;
  const residuals = vault.getCrashResiduals();
  const pendingSealCount = residuals.filter((r) => r.status === 'pending_seal').length;

  let chromiumMeta: KernelMetadata | undefined;
  let firefoxMeta: KernelMetadata | undefined;

  if (vault.isUnlocked()) {
    chromiumMeta = vault.getState().settings.kernel;
    firefoxMeta = vault.getState().settings.firefoxKernel;
  } else {
    const hints = readPublicKernelHints();
    chromiumMeta = hints.chromium;
    firefoxMeta = hints.firefox;
  }

  const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
  if (!chromiumMeta?.configuredPath) {
    const c = candidates.find((x) => x.engine === 'chromium');
    if (c) {
      chromiumMeta = {
        configuredPath: c.path,
        engine: 'chromium',
        detectedType: c.type,
        version: 'Auto-Detected',
        sha256: '',
        verifiedAt: 0,
      };
    }
  }
  if (!firefoxMeta?.configuredPath) {
    const f = candidates.find((x) => x.engine === 'firefox');
    if (f) {
      firefoxMeta = {
        configuredPath: f.path,
        engine: 'firefox',
        detectedType: f.type,
        version: 'Auto-Detected',
        sha256: '',
        verifiedAt: 0,
      };
    }
  }

  const kernelReady = Boolean(
    chromiumMeta?.configuredPath && fs.existsSync(chromiumMeta.configuredPath),
  );
  const firefoxReady = Boolean(
    firefoxMeta?.configuredPath && fs.existsSync(firefoxMeta.configuredPath),
  );

  return {
    initialized: vault.isInitialized(),
    unlocked: vault.isUnlocked(),
    authMode: vault.getAuthMode(),
    autoLockMinutes: vault.getAutoLockMinutes(),
    profileCount: vault.isUnlocked() ? vault.getState().profiles.length : undefined,
    activeBurnerCount,
    activePersistentCount,
    pendingSealCount,
    cooldownRemainingMs: vault.getCooldownRemainingMs(),
    hostPlatform: process.platform,
    crashResiduals: residuals,
    kernelReady,
    firefoxReady,
    kernelSummary:
      kernelReady && chromiumMeta
        ? {
            type: chromiumMeta.detectedType,
            version: chromiumMeta.version || 'Chromium',
            path: chromiumMeta.configuredPath,
            sha256Short: chromiumMeta.sha256 ? chromiumMeta.sha256.slice(0, 12) : '即时校验',
          }
        : undefined,
    firefoxSummary:
      firefoxReady && firefoxMeta
        ? {
            type: firefoxMeta.detectedType,
            version: firefoxMeta.version || 'Firefox',
            path: firefoxMeta.configuredPath,
            sha256Short: firefoxMeta.sha256 ? firefoxMeta.sha256.slice(0, 12) : '即时校验',
          }
        : undefined,
  };
}

function broadcastSessions(): void {
  if (mainWindow && !mainWindow.isDestroyed()) {
    mainWindow.webContents.send('event:sessionsChanged', runner.listActiveSessions());
  }
}

async function setupCoreServices(): Promise<void> {
  const dataRoot = path.join(app.getPath('userData'), 'zero-knowledge-vault');
  burnerKernelHintPath = path.join(dataRoot, 'kernel.hint.json');

  vault = new VaultManager(dataRoot, {
    isAvailable: () => safeStorage.isEncryptionAvailable(),
    encryptSecret: (plain) => safeStorage.encryptString(plain.toString('hex')),
    decryptSecret: (cipher) => Buffer.from(safeStorage.decryptString(cipher), 'hex'),
  });

  runner = new SessionRunner(
    vault,
    () => {
      broadcastSessions();
    },
    {
      onFeedback: (ev) => {
        if (mainWindow && !mainWindow.isDestroyed()) {
          mainWindow.webContents.send('event:sessionFeedback', ev);
        }
      },
    },
  );

  await vault.runStartupCrashGuard(runner.getActiveRunIds());

  autoLockTimer = setInterval(() => {
    if (!vault.isUnlocked()) return;
    const mins = vault.getAutoLockMinutes();
    if (mins <= 0) return;
    const idleMs = Date.now() - lastActivityAt;
    const sealingAny = runner
      .listActiveSessions()
      .some((s) => !s.isBurner && (s.state === 'sealing' || s.state === 'unsealing'));
    if (!sealingAny && idleMs >= mins * 60 * 1000) {
      vault.lockVault();
      mainWindow?.webContents.send('event:vaultLocked');
    }
  }, 15000);
}

function registerIpcHandlers(): void {
  ipcMain.handle('vault:status', () => {
    touchUserActivity();
    return buildStatusSnapshot();
  });

  ipcMain.handle(
    'vault:init',
    async (
      _ev,
      payload: {
        authMode: VaultAuthMode;
        masterPassword?: string;
        autoLockMinutes: number;
        kernelPath?: string;
        firefoxKernelPath?: string;
      },
    ) => {
      touchUserActivity();
      const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
      let chromiumMeta: KernelMetadata | undefined;
      let firefoxMeta: KernelMetadata | undefined;

      const chosenChromium =
        payload.kernelPath || candidates.find((c) => c.engine === 'chromium')?.path;
      if (chosenChromium && fs.existsSync(chosenChromium)) {
        const inspected = await inspectAndRegisterKernel(chosenChromium);
        if (inspected.engine === 'firefox') {
          firefoxMeta = inspected;
        } else {
          chromiumMeta = inspected;
        }
        savePublicKernelHint(inspected);
      }

      const chosenFirefox =
        payload.firefoxKernelPath || candidates.find((c) => c.engine === 'firefox')?.path;
      if (chosenFirefox && fs.existsSync(chosenFirefox) && !firefoxMeta) {
        firefoxMeta = await inspectAndRegisterKernel(chosenFirefox, 'firefox');
        savePublicKernelHint(firefoxMeta);
      }

      await vault.initializeVault({
        authMode: payload.authMode,
        masterPassword: payload.masterPassword,
        initialSettings: {
          autoLockMinutes: payload.autoLockMinutes,
          ...(chromiumMeta ? { kernel: chromiumMeta } : {}),
          ...(firefoxMeta ? { firefoxKernel: firefoxMeta } : {}),
        },
      });
      return buildStatusSnapshot();
    },
  );

  ipcMain.handle('vault:unlock', async (_ev, masterPassword?: string) => {
    touchUserActivity();
    await vault.unlockVault(masterPassword);
    const settings = vault.getState().settings;
    const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
    let dirty = false;

    if (!settings.kernel.configuredPath) {
      const c = candidates.find((x) => x.engine === 'chromium');
      if (c) {
        settings.kernel = await inspectAndRegisterKernel(c.path, 'chromium');
        savePublicKernelHint(settings.kernel);
        dirty = true;
      }
    } else {
      savePublicKernelHint(settings.kernel);
    }

    if (!settings.firefoxKernel.configuredPath) {
      const f = candidates.find((x) => x.engine === 'firefox');
      if (f) {
        settings.firefoxKernel = await inspectAndRegisterKernel(f.path, 'firefox');
        savePublicKernelHint(settings.firefoxKernel);
        dirty = true;
      }
    } else {
      savePublicKernelHint(settings.firefoxKernel);
    }

    if (dirty) {
      await vault.persistVaultState();
    }
    return buildStatusSnapshot();
  });

  ipcMain.handle('vault:lock', () => {
    vault.lockVault();
    return buildStatusSnapshot();
  });

  ipcMain.handle(
    'vault:changePassword',
    async (_ev, currentPassword: string | undefined, newPassword: string) => {
      touchUserActivity();
      await vault.changeMasterPassword(currentPassword, newPassword);
    },
  );

  // STRICT SECRET ISOLATION: Never expose raw `vault.getState()` (`profileFekHex` / `password`)!
  ipcMain.handle('vault:getData', () => {
    touchUserActivity();
    return {
      vault: toPublicVaultView(vault.getState()),
      sessions: runner.listActiveSessions(),
    };
  });

  ipcMain.handle('profile:save', async (_ev, input: SaveProfileInput) => {
    touchUserActivity();
    const state = vault.getState();
    const existing = input.id ? state.profiles.find((p) => p.id === input.id) : undefined;

    if (existing) {
      if (runner.isProfileRunning(existing.id)) {
        throw new Error('分身正在运行中，请先安全关闭并封存后再修改配置');
      }
      const nextEngine: BrowserEngineKind = input.engine ?? existing.engine ?? 'chromium';
      const nextFp = input.fingerprint ?? existing.fingerprint;
      // Ensure UA matches chosen engine if user switched engine
      if (
        (nextEngine === 'firefox' && !/Firefox\/\d+/i.test(nextFp.userAgent)) ||
        (nextEngine === 'chromium' && /Firefox\/\d+/i.test(nextFp.userAgent))
      ) {
        const aligned = buildUserAgent(
          nextFp.osPreset,
          nextFp.chromeMajorVersion,
          nextEngine,
        );
        nextFp.userAgent = aligned.userAgent;
        nextFp.platform = aligned.platform;
      }

      Object.assign(existing, {
        name: input.name.trim(),
        engine: nextEngine,
        icon: input.icon ?? existing.icon,
        accentColor: input.accentColor ?? existing.accentColor,
        groupId: input.groupId ?? existing.groupId,
        encryptedNotes: input.encryptedNotes ?? existing.encryptedNotes,
        startPageMode: input.startPageMode ?? existing.startPageMode,
        customStartUrl: input.customStartUrl ?? existing.customStartUrl,
        fingerprint: nextFp,
        network: input.network
          ? mergeNetworkConfigInput(input.network, existing.network)
          : existing.network,
      });
      await vault.persistVaultState();
      return toPublicPrivacyProfile(existing);
    }

    const engine: BrowserEngineKind = input.engine || 'chromium';
    const fek = SecretKeyBuffer.generate256();
    const defaultFp = generateRealisticFingerprint(
      process.platform,
      undefined,
      134,
      engine,
    );
    const chosenFp = input.fingerprint || defaultFp;
    if (
      (engine === 'firefox' && !/Firefox\/\d+/i.test(chosenFp.userAgent)) ||
      (engine === 'chromium' && /Firefox\/\d+/i.test(chosenFp.userAgent))
    ) {
      const aligned = buildUserAgent(
        chosenFp.osPreset,
        chosenFp.chromeMajorVersion,
        engine,
      );
      chosenFp.userAgent = aligned.userAgent;
      chosenFp.platform = aligned.platform;
    }

    const newProfile: PrivacyProfile = {
      id: `prof_${crypto.randomBytes(8).toString('hex')}`,
      name: input.name.trim() || '未命名隐私舱',
      engine,
      icon: input.icon || 'shield',
      accentColor: input.accentColor || 'emerald',
      groupId: input.groupId || 'daily',
      encryptedNotes: input.encryptedNotes || '',
      startPageMode: input.startPageMode || 'shield_dashboard',
      customStartUrl: input.customStartUrl || '',
      fingerprint: chosenFp,
      network: input.network
        ? mergeNetworkConfigInput(input.network)
        : {
            mode: 'direct',
            autoGeoSync: true,
            manualTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
            manualLanguages: ['zh-CN', 'zh', 'en-US'],
            failClosedKillSwitch: true,
            webrtcPolicy: 'disable_non_proxied_udp',
            dohEndpoint: state.settings.defaultDohEndpoint,
          },
      profileFekHex: fek.toHex(),
      vaultSizeBytes: 0,
      createdAt: Date.now(),
    };
    fek.zeroize();

    state.profiles.unshift(newProfile);
    await vault.persistVaultState();
    return toPublicPrivacyProfile(newProfile);
  });

  ipcMain.handle('profile:delete', async (_ev, profileId: string) => {
    touchUserActivity();
    return profileMutex.runExclusive(profileId, async () => {
      if (runner.isProfileRunning(profileId)) {
        await runner.terminateSession(profileId);
      }
      const pending = vault.hasPendingResidualForProfile(profileId);
      if (pending) {
        await vault.resolveCrashResidual(pending.runId, 'shred_discard');
      }
      const state = vault.getState();
      state.profiles = state.profiles.filter((p) => p.id !== profileId);
      await secureShredFile(vault.getProfileVaultPath(profileId));
      await vault.persistVaultState();
    });
  });

  ipcMain.handle('profile:clone', async (_ev, profileId: string) => {
    touchUserActivity();
    const state = vault.getState();
    const src = state.profiles.find((p) => p.id === profileId);
    if (!src) throw new Error('未找到源分身');

    const freshFek = SecretKeyBuffer.generate256();
    const freshFp = generateRealisticFingerprint(
      process.platform,
      undefined,
      src.fingerprint.chromeMajorVersion,
      src.engine || 'chromium',
    );
    const cloned: PrivacyProfile = {
      ...structuredClone(src),
      id: `prof_${crypto.randomBytes(8).toString('hex')}`,
      name: `${src.name} (隔离副本)`,
      fingerprint: {
        ...structuredClone(src.fingerprint),
        seed: freshFp.seed,
      },
      profileFekHex: freshFek.toHex(),
      vaultSizeBytes: 0,
      createdAt: Date.now(),
      lastUsedAt: undefined,
    };
    freshFek.zeroize();

    state.profiles.unshift(cloned);
    await vault.persistVaultState();
    return toPublicPrivacyProfile(cloned);
  });

  ipcMain.handle(
    'profile:rotateFp',
    async (_ev, profileId: string, wipeCookiesAndStorage: boolean) => {
      touchUserActivity();
      if (runner.isProfileRunning(profileId)) {
        throw new Error('请先关闭正在运行的分身窗口后再执行一键换脸');
      }
      if (vault.hasPendingResidualForProfile(profileId)) {
        throw new Error('该分身存在「待封存」数据，请先完成封存或清理后再执行换脸');
      }
      const state = vault.getState();
      const prof = state.profiles.find((p) => p.id === profileId);
      if (!prof) throw new Error('未找到该分身');

      prof.fingerprint = generateRealisticFingerprint(
        process.platform,
        undefined,
        prof.fingerprint.chromeMajorVersion,
        prof.engine || 'chromium',
      );
      if (wipeCookiesAndStorage) {
        await secureShredFile(vault.getProfileVaultPath(profileId));
        const newFek = SecretKeyBuffer.generate256();
        prof.profileFekHex = newFek.toHex();
        prof.vaultSizeBytes = 0;
        newFek.zeroize();
      }
      await vault.persistVaultState();
      return toPublicPrivacyProfile(prof);
    },
  );

  ipcMain.handle('profile:wipeStorage', async (_ev, profileId: string) => {
    touchUserActivity();
    if (runner.isProfileRunning(profileId)) {
      throw new Error('请先关闭运行中的分身窗口后再粉碎本地会话存储');
    }
    const pending = vault.hasPendingResidualForProfile(profileId);
    if (pending) {
      await vault.resolveCrashResidual(pending.runId, 'shred_discard');
    }
    const state = vault.getState();
    const prof = state.profiles.find((p) => p.id === profileId);
    if (!prof) return;
    await secureShredFile(vault.getProfileVaultPath(profileId));
    const newFek = SecretKeyBuffer.generate256();
    prof.profileFekHex = newFek.toHex();
    prof.vaultSizeBytes = 0;
    newFek.zeroize();
    await vault.persistVaultState();
  });

  ipcMain.handle('profile:saveGroups', async (_ev, groups: ProfileGroup[]) => {
    touchUserActivity();
    const state = vault.getState();
    state.groups = groups;
    await vault.persistVaultState();
    return state.groups;
  });

  ipcMain.handle('session:launchProfile', async (_ev, profileId: string) => {
    touchUserActivity();
    return profileMutex.runExclusive(profileId, () =>
      runner.launchPersistentProfile(profileId),
    );
  });

  ipcMain.handle('session:launchBurner', async (_ev, req?: LaunchBurnerRequest) => {
    touchUserActivity();
    const requestedEngine = req?.engine;
    let kernel: KernelMetadata | undefined;
    let verifyHash = true;
    let doh = 'https://dns.quad9.net/dns-query';
    let resolvedProxy: ProxyEndpoint | undefined;

    if (vault.isUnlocked()) {
      const st = vault.getState();
      verifyHash = st.settings.verifyKernelHashBeforeLaunch;
      doh = st.settings.defaultDohEndpoint;

      if (requestedEngine === 'firefox') {
        kernel = st.settings.firefoxKernel;
      } else if (requestedEngine === 'chromium') {
        kernel = st.settings.kernel;
      } else {
        kernel = st.settings.kernel.configuredPath
          ? st.settings.kernel
          : st.settings.firefoxKernel;
      }

      if (req?.savedProxyId) {
        resolvedProxy = st.proxies.find((p) => p.id === req.savedProxyId);
        if (!resolvedProxy) throw new Error('指定的代理节点不存在');
      } else if (req?.customProxy) {
        resolvedProxy = mergeProxyEndpointSecret(req.customProxy);
      }
    } else {
      const hints = readPublicKernelHints();
      kernel =
        requestedEngine === 'firefox'
          ? hints.firefox
          : requestedEngine === 'chromium'
            ? hints.chromium
            : hints.chromium?.configuredPath
              ? hints.chromium
              : hints.firefox;

      if (!kernel?.configuredPath) {
        const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
        const match = requestedEngine
          ? candidates.find((c) => c.engine === requestedEngine)
          : candidates[0];
        if (match) {
          kernel = await inspectAndRegisterKernel(match.path, match.engine);
          savePublicKernelHint(kernel);
        }
      }
      if (req?.customProxy) {
        resolvedProxy = mergeProxyEndpointSecret(req.customProxy);
      }
    }

    if (!kernel || !kernel.configuredPath) {
      throw new Error(
        `未检测到可用的${requestedEngine === 'firefox' ? ' Firefox ' : ' '}隐私浏览器内核，请先在设置中指定或下载内核`,
      );
    }

    return runner.launchBurnerSession({
      kernel,
      verifyHash: Boolean(verifyHash && kernel.sha256),
      proxy: resolvedProxy,
      dohEndpoint: doh,
    });
  });

  ipcMain.handle('session:stop', async (_ev, profileId: string) => {
    touchUserActivity();
    return profileMutex.runExclusive(profileId, () =>
      runner.terminateSession(profileId),
    );
  });

  ipcMain.handle(
    'vault:resolveResidual',
    async (_ev, runId: string, action: 'recover_and_seal' | 'shred_discard') => {
      touchUserActivity();
      const target = vault.getCrashResiduals().find((r) => r.runId === runId);
      const lockKey = target?.profileId || runId;
      return profileMutex.runExclusive(lockKey, async () => {
        await vault.resolveCrashResidual(runId, action);
        return buildStatusSnapshot();
      });
    },
  );

  ipcMain.handle('vault:rescanResiduals', async () => {
    touchUserActivity();
    await vault.runStartupCrashGuard(runner.getActiveRunIds());
    return buildStatusSnapshot();
  });

  ipcMain.handle('proxy:save', async (_ev, node: SaveProxyNodeInput) => {
    touchUserActivity();
    const state = vault.getState();
    if (node.id) {
      const idx = state.proxies.findIndex((p) => p.id === node.id);
      if (idx !== -1) {
        const merged = mergeProxyEndpointSecret(node, state.proxies[idx]);
        state.proxies[idx] = {
          ...state.proxies[idx],
          name: node.name.trim(),
          ...merged,
          id: node.id,
        };
        await vault.persistVaultState();
        return toPublicSavedProxyNode(state.proxies[idx]);
      }
    }

    const merged = mergeProxyEndpointSecret(node);
    const created: SavedProxyNode = {
      id: `px_${crypto.randomBytes(6).toString('hex')}`,
      name: node.name.trim(),
      ...merged,
    };
    state.proxies.unshift(created);
    await vault.persistVaultState();
    return toPublicSavedProxyNode(created);
  });

  ipcMain.handle('proxy:delete', async (_ev, proxyId: string) => {
    touchUserActivity();
    const state = vault.getState();
    state.proxies = state.proxies.filter((p) => p.id !== proxyId);
    await vault.persistVaultState();
  });

  ipcMain.handle('proxy:probe', async (_ev, req?: ProbeProxyRequest) => {
    touchUserActivity();
    let targetProxy: ProxyEndpoint | undefined;
    const state = vault.isUnlocked() ? vault.getState() : null;

    if (req?.savedProxyId && state) {
      targetProxy = state.proxies.find((p) => p.id === req.savedProxyId);
      if (!targetProxy) {
        throw new Error('未找到指定的代理节点');
      }
    } else if (req?.proxyInput) {
      const existingCustom =
        req.profileIdForCustomSecret && state
          ? state.profiles.find((p) => p.id === req.profileIdForCustomSecret)?.network
              .customProxy
          : undefined;
      targetProxy = mergeProxyEndpointSecret(req.proxyInput, existingCustom);
    }

    const res = await probeNetworkEnvironment(targetProxy, 11000);
    if (req?.savedProxyId && req.updateSavedProxyStatus && state) {
      const saved = state.proxies.find((p) => p.id === req.savedProxyId);
      if (saved) {
        saved.lastTestedAt = Date.now();
        saved.healthy = res.ok;
        saved.lastLatencyMs = res.latencyMs;
        if (res.ok) {
          saved.lastExitIp = res.exitIp;
          saved.lastCountry = res.country;
          saved.lastCity = res.city;
          saved.lastTimezone = res.timezone;
          saved.lastLanguage = res.languages?.[0];
        }
        await vault.persistVaultState();
      }
    }
    return res;
  });

  ipcMain.handle('kernel:scan', () => {
    touchUserActivity();
    return scanLocalBrowserCandidates(vault.kernelsDir);
  });

  ipcMain.handle('kernel:pickDialog', async (_ev, engine?: BrowserEngineKind) => {
    touchUserActivity();
    if (!mainWindow) return null;
    const picked = await dialog.showOpenDialog(mainWindow, {
      title:
        engine === 'firefox'
          ? '选择 Firefox / Camoufox / LibreWolf 可执行文件'
          : '选择 fingerprint-chromium 或 Chromium 兼容可执行文件',
      properties: ['openFile'],
      filters:
        process.platform === 'win32'
          ? [{ name: 'Browser Executable', extensions: ['exe'] }]
          : [{ name: 'All Files', extensions: ['*'] }],
    });
    if (picked.canceled || picked.filePaths.length === 0) return null;

    const meta = await inspectAndRegisterKernel(picked.filePaths[0], engine);
    savePublicKernelHint(meta);
    if (vault.isUnlocked()) {
      if (meta.engine === 'firefox') {
        vault.getState().settings.firefoxKernel = meta;
      } else {
        vault.getState().settings.kernel = meta;
      }
      await vault.persistVaultState();
    }
    return meta;
  });

  ipcMain.handle(
    'kernel:setPath',
    async (_ev, exePath: string, engine?: BrowserEngineKind) => {
      touchUserActivity();
      const meta = await inspectAndRegisterKernel(exePath, engine);
      savePublicKernelHint(meta);
      if (vault.isUnlocked()) {
        if (meta.engine === 'firefox') {
          vault.getState().settings.firefoxKernel = meta;
        } else {
          vault.getState().settings.kernel = meta;
        }
        await vault.persistVaultState();
      }
      return meta;
    },
  );

  ipcMain.handle('kernel:downloadOfficial', async () => {
    touchUserActivity();
    const meta = await downloadOfficialFingerprintChromium(vault.kernelsDir, (prog) => {
      mainWindow?.webContents.send('event:kernelProgress', prog);
    });
    savePublicKernelHint(meta);
    if (vault.isUnlocked()) {
      vault.getState().settings.kernel = meta;
      await vault.persistVaultState();
    }
    return meta;
  });

  ipcMain.handle('settings:update', async (_ev, partial: Partial<SecuritySettings>) => {
    touchUserActivity();
    const state = vault.getState();
    state.settings = { ...state.settings, ...partial };
    await vault.persistVaultState();
    return state.settings;
  });

  ipcMain.handle(
    'vault:exportBackup',
    async (_ev, backupPassword: string, includeSessions: boolean) => {
      touchUserActivity();
      if (!mainWindow) return { saved: false };
      const saveRes = await dialog.showSaveDialog(mainWindow, {
        title: '导出零知识加密备份包 (.bnbak)',
        defaultPath: `browsenest-backup-${new Date().toISOString().slice(0, 10)}.bnbak`,
        filters: [{ name: 'BrowseNest Encrypted Backup', extensions: ['bnbak'] }],
      });
      if (saveRes.canceled || !saveRes.filePath) return { saved: false };
      const bytes = await vault.exportEncryptedBackup(
        saveRes.filePath,
        backupPassword,
        includeSessions,
      );
      return { saved: true, bytes };
    },
  );

  ipcMain.handle('vault:importBackup', async (_ev, backupPassword: string) => {
    touchUserActivity();
    if (!mainWindow) return { imported: false };
    const openRes = await dialog.showOpenDialog(mainWindow, {
      title: '选择 BrowseNest 加密备份包 (.bnbak)',
      properties: ['openFile'],
      filters: [{ name: 'BrowseNest Encrypted Backup', extensions: ['bnbak'] }],
    });
    if (openRes.canceled || openRes.filePaths.length === 0) return { imported: false };
    const stats = await vault.importEncryptedBackup(openRes.filePaths[0], backupPassword);
    return {
      imported: true,
      profiles: stats.importedProfiles,
      proxies: stats.importedProxies,
    };
  });

  ipcMain.handle('vault:panicShred', async () => {
    await runner.terminateAllSessions();
    await vault.panicShredEverything();
    if (burnerKernelHintPath) {
      await secureShredFile(burnerKernelHintPath).catch(() => {});
    }
    return buildStatusSnapshot();
  });
}

function createHardenedWindow(): void {
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    const url = details.url;
    const isLocalDev =
      url.startsWith('http://localhost:5173') || url.startsWith('ws://localhost:5173');
    const isSafeLocal =
      url.startsWith('file://') ||
      url.startsWith('devtools://') ||
      url.startsWith('data:') ||
      isLocalDev;
    callback({ cancel: !isSafeLocal });
  });

  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
    callback(false);
  });

  mainWindow = new BrowserWindow({
    width: 1260,
    height: 820,
    minWidth: 1020,
    minHeight: 680,
    backgroundColor: '#090D16',
    title: 'BrowseNest · 零信任隐私分身舱',
    autoHideMenuBar: true,
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      webSecurity: true,
      spellcheck: false,
    },
  });

  mainWindow.on('minimize', () => {
    if (vault?.isUnlocked() && vault.getState().settings.lockOnMinimize) {
      vault.lockVault();
      mainWindow?.webContents.send('event:vaultLocked');
    }
  });

  const devUrl = process.env.VITE_DEV_SERVER_URL;
  if (devUrl) {
    void mainWindow.loadURL(devUrl);
  } else {
    void mainWindow.loadFile(path.join(__dirname, '../dist/index.html'));
  }
}

app.commandLine.appendSwitch('disable-features', 'CalculateNativeWinOcclusion');

app.whenReady().then(async () => {
  await setupCoreServices();
  registerIpcHandlers();
  createHardenedWindow();
});

app.on('before-quit', async (ev) => {
  if (autoLockTimer) {
    clearInterval(autoLockTimer);
    autoLockTimer = null;
  }
  if (runner && runner.listActiveSessions().length > 0) {
    ev.preventDefault();
    await runner.terminateAllSessions();
    vault.lockVault();
    app.exit(0);
  } else if (vault) {
    vault.lockVault();
  }
});

app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') {
    app.quit();
  }
});
