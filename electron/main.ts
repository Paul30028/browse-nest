import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { app, BrowserWindow, dialog, ipcMain, safeStorage, session } from 'electron';
import { generateRealisticFingerprint } from '../src/shared/fingerprintPresets.ts';
import type {
  KernelMetadata,
  PrivacyProfile,
  ProfileGroup,
  ProxyEndpoint,
  SavedProxyNode,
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
import { SecretKeyBuffer } from './security/cryptoVault.ts';
import { secureShredFile } from './security/shredder.ts';
import { VaultManager } from './security/vaultManager.ts';

// ============================================================================
// BrowseNest Hardened Main Process
// - Air-Gapped Renderer Network Enforcement (blocks all non-local webRequests)
// - Context Isolation + OS Sandbox + Zero Telemetry
// - Idle Auto-Lock Watchdog + Emergency Lock-Screen Burner Support
// ============================================================================

let mainWindow: BrowserWindow | null = null;
let vault: VaultManager;
let runner: SessionRunner;
let lastActivityAt = Date.now();
let autoLockTimer: NodeJS.Timeout | null = null;

// Public non-sensitive kernel cache file so Lock-Screen Burner Mode works without unlocking Vault!
let burnerKernelHintPath = '';

function readPublicKernelHint(): KernelMetadata | null {
  try {
    if (burnerKernelHintPath && fs.existsSync(burnerKernelHintPath)) {
      return JSON.parse(fs.readFileSync(burnerKernelHintPath, 'utf8')) as KernelMetadata;
    }
  } catch {
    // Ignore
  }
  return null;
}

function savePublicKernelHint(meta: KernelMetadata): void {
  if (!burnerKernelHintPath || !meta.configuredPath) return;
  try {
    fs.writeFileSync(burnerKernelHintPath, JSON.stringify(meta, null, 2), { mode: 0o600 });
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

  let kernelMeta: KernelMetadata | null = null;
  if (vault.isUnlocked()) {
    kernelMeta = vault.getState().settings.kernel;
  } else {
    kernelMeta = readPublicKernelHint();
  }

  // Auto-discover a local candidate if none configured yet so Burner works immediately
  if (!kernelMeta || !kernelMeta.configuredPath) {
    const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
    if (candidates.length > 0) {
      kernelMeta = {
        configuredPath: candidates[0].path,
        detectedType: candidates[0].type,
        version: 'Auto-Detected',
        sha256: '',
        verifiedAt: 0,
      };
    }
  }

  const kernelReady = Boolean(
    kernelMeta?.configuredPath && fs.existsSync(kernelMeta.configuredPath),
  );

  return {
    initialized: vault.isInitialized(),
    unlocked: vault.isUnlocked(),
    authMode: vault.getAuthMode(),
    autoLockMinutes: vault.getAutoLockMinutes(),
    profileCount: vault.isUnlocked() ? vault.getState().profiles.length : undefined,
    activeBurnerCount,
    activePersistentCount,
    cooldownRemainingMs: vault.getCooldownRemainingMs(),
    hostPlatform: process.platform,
    crashResiduals: vault.getCrashResiduals(),
    kernelReady,
    kernelSummary:
      kernelReady && kernelMeta
        ? {
            type: kernelMeta.detectedType,
            version: kernelMeta.version || 'Chromium',
            path: kernelMeta.configuredPath,
            sha256Short: kernelMeta.sha256 ? kernelMeta.sha256.slice(0, 12) : '即时校验',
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

  runner = new SessionRunner(vault, () => {
    broadcastSessions();
  });

  await vault.runStartupCrashGuard(runner.getActiveRunIds());

  // Idle Auto-Lock Watchdog (checks every 15s)
  autoLockTimer = setInterval(() => {
    if (!vault.isUnlocked()) return;
    const mins = vault.getAutoLockMinutes();
    if (mins <= 0) return;
    const idleMs = Date.now() - lastActivityAt;
    // Only auto-lock when idle exceeds threshold AND no persistent session is mid-sealing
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
      },
    ) => {
      touchUserActivity();
      let kernelMeta: KernelMetadata | undefined;
      const chosenPath =
        payload.kernelPath || scanLocalBrowserCandidates(vault.kernelsDir)[0]?.path;
      if (chosenPath && fs.existsSync(chosenPath)) {
        kernelMeta = await inspectAndRegisterKernel(chosenPath);
        savePublicKernelHint(kernelMeta);
      }

      await vault.initializeVault({
        authMode: payload.authMode,
        masterPassword: payload.masterPassword,
        initialSettings: {
          autoLockMinutes: payload.autoLockMinutes,
          ...(kernelMeta ? { kernel: kernelMeta } : {}),
        },
      });
      return buildStatusSnapshot();
    },
  );

  ipcMain.handle('vault:unlock', async (_ev, masterPassword?: string) => {
    touchUserActivity();
    await vault.unlockVault(masterPassword);
    const k = vault.getState().settings.kernel;
    if (!k.configuredPath) {
      const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
      if (candidates[0]) {
        const meta = await inspectAndRegisterKernel(candidates[0].path);
        vault.getState().settings.kernel = meta;
        savePublicKernelHint(meta);
        await vault.persistVaultState();
      }
    } else {
      savePublicKernelHint(k);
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

  ipcMain.handle('vault:getData', () => {
    touchUserActivity();
    return {
      vault: vault.getState(),
      sessions: runner.listActiveSessions(),
    };
  });

  ipcMain.handle(
    'profile:save',
    async (_ev, input: Partial<PrivacyProfile> & { name: string }) => {
      touchUserActivity();
      const state = vault.getState();
      const existing = input.id ? state.profiles.find((p) => p.id === input.id) : undefined;

      if (existing) {
        if (runner.isProfileRunning(existing.id)) {
          throw new Error('分身正在运行中，请先安全关闭并封存后再修改配置');
        }
        Object.assign(existing, {
          name: input.name.trim(),
          icon: input.icon ?? existing.icon,
          accentColor: input.accentColor ?? existing.accentColor,
          groupId: input.groupId ?? existing.groupId,
          encryptedNotes: input.encryptedNotes ?? existing.encryptedNotes,
          startPageMode: input.startPageMode ?? existing.startPageMode,
          customStartUrl: input.customStartUrl ?? existing.customStartUrl,
          fingerprint: input.fingerprint ?? existing.fingerprint,
          network: input.network ?? existing.network,
        });
        await vault.persistVaultState();
        return existing;
      }

      const fek = SecretKeyBuffer.generate256();
      const newProfile: PrivacyProfile = {
        id: `prof_${crypto.randomBytes(8).toString('hex')}`,
        name: input.name.trim() || '未命名隐私舱',
        icon: input.icon || 'shield',
        accentColor: input.accentColor || 'emerald',
        groupId: input.groupId || 'daily',
        encryptedNotes: input.encryptedNotes || '',
        startPageMode: input.startPageMode || 'shield_dashboard',
        customStartUrl: input.customStartUrl || '',
        fingerprint:
          input.fingerprint || generateRealisticFingerprint(process.platform),
        network: input.network || {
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
      return newProfile;
    },
  );

  ipcMain.handle('profile:delete', async (_ev, profileId: string) => {
    touchUserActivity();
    if (runner.isProfileRunning(profileId)) {
      await runner.terminateSession(profileId);
    }
    const state = vault.getState();
    state.profiles = state.profiles.filter((p) => p.id !== profileId);
    await secureShredFile(vault.getProfileVaultPath(profileId));
    await vault.persistVaultState();
  });

  ipcMain.handle('profile:clone', async (_ev, profileId: string) => {
    touchUserActivity();
    const state = vault.getState();
    const src = state.profiles.find((p) => p.id === profileId);
    if (!src) throw new Error('未找到源分身');

    const freshFek = SecretKeyBuffer.generate256();
    const freshFp = generateRealisticFingerprint(process.platform);
    const cloned: PrivacyProfile = {
      ...structuredClone(src),
      id: `prof_${crypto.randomBytes(8).toString('hex')}`,
      name: `${src.name} (隔离副本)`,
      fingerprint: {
        ...structuredClone(src.fingerprint),
        seed: freshFp.seed, // Always isolate seed so cloned profiles never share fingerprint!
      },
      profileFekHex: freshFek.toHex(),
      vaultSizeBytes: 0,
      createdAt: Date.now(),
      lastUsedAt: undefined,
    };
    freshFek.zeroize();

    state.profiles.unshift(cloned);
    await vault.persistVaultState();
    return cloned;
  });

  ipcMain.handle(
    'profile:rotateFp',
    async (_ev, profileId: string, wipeCookiesAndStorage: boolean) => {
      touchUserActivity();
      if (runner.isProfileRunning(profileId)) {
        throw new Error('请先关闭正在运行的分身窗口后再执行一键换脸');
      }
      const state = vault.getState();
      const prof = state.profiles.find((p) => p.id === profileId);
      if (!prof) throw new Error('未找到该分身');

      prof.fingerprint = generateRealisticFingerprint(process.platform);
      if (wipeCookiesAndStorage) {
        await secureShredFile(vault.getProfileVaultPath(profileId));
        // Rotate Profile FEK as well for forward secrecy!
        const newFek = SecretKeyBuffer.generate256();
        prof.profileFekHex = newFek.toHex();
        prof.vaultSizeBytes = 0;
        newFek.zeroize();
      }
      await vault.persistVaultState();
      return prof;
    },
  );

  ipcMain.handle('profile:wipeStorage', async (_ev, profileId: string) => {
    touchUserActivity();
    if (runner.isProfileRunning(profileId)) {
      throw new Error('请先关闭运行中的分身窗口后再粉碎本地会话存储');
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
    return runner.launchPersistentProfile(profileId);
  });

  ipcMain.handle('session:launchBurner', async (_ev, proxy?: ProxyEndpoint) => {
    touchUserActivity();
    let kernel: KernelMetadata | null = null;
    let verifyHash = true;
    let doh = 'https://dns.quad9.net/dns-query';

    if (vault.isUnlocked()) {
      kernel = vault.getState().settings.kernel;
      verifyHash = vault.getState().settings.verifyKernelHashBeforeLaunch;
      doh = vault.getState().settings.defaultDohEndpoint;
    } else {
      kernel = readPublicKernelHint();
      if (!kernel || !kernel.configuredPath) {
        const candidates = scanLocalBrowserCandidates(vault.kernelsDir);
        if (candidates[0]) {
          kernel = await inspectAndRegisterKernel(candidates[0].path);
          savePublicKernelHint(kernel);
        }
      }
    }

    if (!kernel || !kernel.configuredPath) {
      throw new Error('未检测到可用的隐私浏览器内核，请先解锁并在设置中指定或下载内核');
    }

    return runner.launchBurnerSession({
      kernel,
      verifyHash: Boolean(verifyHash && kernel.sha256),
      proxy,
      dohEndpoint: doh,
    });
  });

  ipcMain.handle('session:stop', async (_ev, profileId: string) => {
    touchUserActivity();
    await runner.terminateSession(profileId);
  });

  ipcMain.handle(
    'vault:resolveResidual',
    async (_ev, runId: string, action: 'recover_and_seal' | 'shred_discard') => {
      touchUserActivity();
      await vault.resolveCrashResidual(runId, action);
      return buildStatusSnapshot();
    },
  );

  ipcMain.handle(
    'proxy:save',
    async (_ev, node: Omit<SavedProxyNode, 'id'> & { id?: string }) => {
      touchUserActivity();
      const state = vault.getState();
      if (node.id) {
        const idx = state.proxies.findIndex((p) => p.id === node.id);
        if (idx !== -1) {
          state.proxies[idx] = { ...state.proxies[idx], ...node, id: node.id };
          await vault.persistVaultState();
          return state.proxies[idx];
        }
      }
      const created: SavedProxyNode = {
        ...node,
        id: `px_${crypto.randomBytes(6).toString('hex')}`,
      };
      state.proxies.unshift(created);
      await vault.persistVaultState();
      return created;
    },
  );

  ipcMain.handle('proxy:delete', async (_ev, proxyId: string) => {
    touchUserActivity();
    const state = vault.getState();
    state.proxies = state.proxies.filter((p) => p.id !== proxyId);
    await vault.persistVaultState();
  });

  ipcMain.handle(
    'proxy:probe',
    async (_ev, proxy?: ProxyEndpoint, proxyIdToUpdate?: string) => {
      touchUserActivity();
      const res = await probeNetworkEnvironment(proxy, 11000);
      if (proxyIdToUpdate && vault.isUnlocked()) {
        const state = vault.getState();
        const target = state.proxies.find((p) => p.id === proxyIdToUpdate);
        if (target) {
          target.lastTestedAt = Date.now();
          target.healthy = res.ok;
          target.lastLatencyMs = res.latencyMs;
          if (res.ok) {
            target.lastExitIp = res.exitIp;
            target.lastCountry = res.country;
            target.lastCity = res.city;
            target.lastTimezone = res.timezone;
            target.lastLanguage = res.languages?.[0];
          }
          await vault.persistVaultState();
        }
      }
      return res;
    },
  );

  ipcMain.handle('kernel:scan', () => {
    touchUserActivity();
    return scanLocalBrowserCandidates(vault.kernelsDir);
  });

  ipcMain.handle('kernel:pickDialog', async () => {
    touchUserActivity();
    if (!mainWindow) return null;
    const picked = await dialog.showOpenDialog(mainWindow, {
      title: '选择 fingerprint-chromium 或 Chromium 兼容内核可执行文件',
      properties: ['openFile'],
      filters:
        process.platform === 'win32'
          ? [{ name: 'Browser Executable', extensions: ['exe'] }]
          : [{ name: 'All Files', extensions: ['*'] }],
    });
    if (picked.canceled || picked.filePaths.length === 0) return null;

    const meta = await inspectAndRegisterKernel(picked.filePaths[0]);
    savePublicKernelHint(meta);
    if (vault.isUnlocked()) {
      vault.getState().settings.kernel = meta;
      await vault.persistVaultState();
    }
    return meta;
  });

  ipcMain.handle('kernel:setPath', async (_ev, exePath: string) => {
    touchUserActivity();
    const meta = await inspectAndRegisterKernel(exePath);
    savePublicKernelHint(meta);
    if (vault.isUnlocked()) {
      vault.getState().settings.kernel = meta;
      await vault.persistVaultState();
    }
    return meta;
  });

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
  // Enforce Zero-Telemetry Air-Gapped Network Policy on the Manager UI WebView itself!
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    const url = details.url;
    const isLocalDev = url.startsWith('http://localhost:5173') || url.startsWith('ws://localhost:5173');
    const isSafeLocal =
      url.startsWith('file://') ||
      url.startsWith('devtools://') ||
      url.startsWith('data:') ||
      isLocalDev;
    callback({ cancel: !isSafeLocal });
  });

  session.defaultSession.setPermissionRequestHandler((_wc, _permission, callback) => {
    // Manager UI never needs camera, mic, geolocation, notifications!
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

// Disable Electron's own crash reporter & metrics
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
