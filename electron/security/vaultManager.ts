import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { generateRealisticFingerprint } from '../../src/shared/fingerprintPresets.ts';
import type {
  BrowserEngineKind,
  CrashResidualItem,
  PrivacyProfile,
  ProfileGroup,
  SavedProxyNode,
  SecuritySettings,
  VaultAuthMode,
} from '../../src/shared/types.ts';
import {
  DEFAULT_ARGON2_PARAMS,
  deriveKekFromPassword,
  openEnvelope,
  padToBlockBoundary,
  sealEnvelope,
  SecretKeyBuffer,
  unpadFromBlockBoundary,
  type Argon2Params,
} from './cryptoVault.ts';
import {
  isProcessAliveMatchingHint,
  isProfileDirectoryActivelyLocked,
} from './processProbe.ts';
import { sealProfileDirectoryToVault, type SealFaultInjector } from './profileArchive.ts';
import { secureShredDirectory, secureShredFile } from './shredder.ts';

// ============================================================================
// BrowseNest Zero-Knowledge Vault State Manager
// Hardened Crash Guard & Pending-Seal Lifecycle:
//   - Live PID + Exclusive Lockfile checks BEFORE any directory cleanup
//   - Missing/corrupted marker -> isolated as `needs_inspection` (NEVER deleted!)
//   - Locked vault or disk-full seal error -> retained as `pending_seal`
// ============================================================================

interface VaultMetaDisk {
  version: 1;
  authMode: VaultAuthMode;
  kdfSaltHex: string;
  argon2: Argon2Params;
  wrappedDekBase64: string;
  autoLockMinutes: number;
  createdAt: number;
}

export interface DecryptedVaultPayload {
  schemaVersion: 1;
  profiles: PrivacyProfile[];
  proxies: SavedProxyNode[];
  groups: ProfileGroup[];
  settings: SecuritySettings;
}

export interface OsCredentialAdapter {
  isAvailable(): boolean;
  encryptSecret(plain: Buffer): Buffer;
  decryptSecret(cipher: Buffer): Buffer;
}

export interface RuntimeMarkerDisk {
  runId: string;
  profileId: string;
  profileName: string;
  engine?: BrowserEngineKind;
  isBurner: boolean;
  startedAt: number;
  browserPid?: number;
  browserExeName?: string;
  status?: 'running' | 'pending_seal';
  lastError?: string;
}

interface EncryptedBackupBundle {
  magic: 'BNBAK1';
  kdfSaltHex: string;
  argon2: Argon2Params;
  envelopeBase64: string;
}

const DEFAULT_GROUPS: ProfileGroup[] = [
  { id: 'daily', name: '日常隔离', icon: 'shield' },
  { id: 'shopping', name: '网购防杀熟', icon: 'shopping-bag' },
  { id: 'finance', name: '敏感与金融', icon: 'lock' },
  { id: 'research', name: '匿名检索', icon: 'compass' },
];

export function createDefaultSecuritySettings(): SecuritySettings {
  return {
    autoLockMinutes: 15,
    lockOnMinimize: false,
    defaultDohEndpoint: 'https://dns.quad9.net/dns-query',
    verifyKernelHashBeforeLaunch: true,
    kernel: {
      configuredPath: '',
      engine: 'chromium',
      detectedType: 'none',
      version: '',
      sha256: '',
      verifiedAt: 0,
    },
    firefoxKernel: {
      configuredPath: '',
      engine: 'firefox',
      detectedType: 'none',
      version: '',
      sha256: '',
      verifiedAt: 0,
    },
  };
}

function isValidRuntimeMarker(m: unknown): m is RuntimeMarkerDisk {
  if (!m || typeof m !== 'object') return false;
  const rec = m as Record<string, unknown>;
  return (
    typeof rec.runId === 'string' &&
    rec.runId.length > 0 &&
    typeof rec.profileId === 'string' &&
    rec.profileId.length > 0 &&
    typeof rec.profileName === 'string' &&
    typeof rec.isBurner === 'boolean'
  );
}

export class VaultManager {
  readonly dataRoot: string;
  readonly profilesVaultDir: string;
  readonly runtimeRootDir: string;
  readonly kernelsDir: string;

  private readonly metaPath: string;
  private readonly vaultEncPath: string;
  private readonly osCred?: OsCredentialAdapter;

  private vaultDek: SecretKeyBuffer | null = null;
  private state: DecryptedVaultPayload | null = null;
  private failedAttempts = 0;
  private cooldownUntil = 0;
  private crashResiduals: CrashResidualItem[] = [];

  constructor(dataRoot: string, osCred?: OsCredentialAdapter) {
    this.dataRoot = dataRoot;
    this.profilesVaultDir = path.join(dataRoot, 'profiles');
    this.runtimeRootDir = path.join(dataRoot, 'runtime');
    this.kernelsDir = path.join(dataRoot, 'kernels');
    this.metaPath = path.join(dataRoot, 'vault.meta');
    this.vaultEncPath = path.join(dataRoot, 'vault.enc');
    this.osCred = osCred;
  }

  async ensureDirectories(): Promise<void> {
    await fs.promises.mkdir(this.dataRoot, { recursive: true, mode: 0o700 });
    await fs.promises.mkdir(this.profilesVaultDir, { recursive: true, mode: 0o700 });
    await fs.promises.mkdir(this.runtimeRootDir, { recursive: true, mode: 0o700 });
    await fs.promises.mkdir(this.kernelsDir, { recursive: true, mode: 0o700 });
  }

  isInitialized(): boolean {
    return fs.existsSync(this.metaPath) && fs.existsSync(this.vaultEncPath);
  }

  isUnlocked(): boolean {
    return this.vaultDek !== null && !this.vaultDek.isDestroyed && this.state !== null;
  }

  getAuthMode(): VaultAuthMode | undefined {
    if (!fs.existsSync(this.metaPath)) return undefined;
    try {
      const meta = JSON.parse(fs.readFileSync(this.metaPath, 'utf8')) as VaultMetaDisk;
      return meta.authMode;
    } catch {
      return undefined;
    }
  }

  getAutoLockMinutes(): number {
    if (this.state) return this.state.settings.autoLockMinutes;
    if (!fs.existsSync(this.metaPath)) return 15;
    try {
      const meta = JSON.parse(fs.readFileSync(this.metaPath, 'utf8')) as VaultMetaDisk;
      return meta.autoLockMinutes ?? 15;
    } catch {
      return 15;
    }
  }

  getCooldownRemainingMs(): number {
    return Math.max(0, this.cooldownUntil - Date.now());
  }

  getCrashResiduals(): CrashResidualItem[] {
    return [...this.crashResiduals];
  }

  hasPendingResidualForProfile(profileId: string): CrashResidualItem | undefined {
    return this.crashResiduals.find((r) => r.profileId === profileId);
  }

  upsertCrashResidual(item: CrashResidualItem): void {
    const idx = this.crashResiduals.findIndex((r) => r.runId === item.runId);
    if (idx >= 0) {
      this.crashResiduals[idx] = item;
    } else {
      this.crashResiduals.unshift(item);
    }
  }

  removeCrashResidual(runId: string): void {
    this.crashResiduals = this.crashResiduals.filter((r) => r.runId !== runId);
  }

  getProfileVaultPath(profileId: string): string {
    const safeId = profileId.replace(/[^a-zA-Z0-9_-]/g, '');
    return path.join(this.profilesVaultDir, `${safeId}.bnvault`);
  }

  /**
   * Hardened Startup & Re-Scan Crash Guard:
   * 1. Verifies whether the browser PID or OS lockfile is STILL active.
   *    Active directories (even Burners!) are NEVER deleted; marked `running_external`.
   * 2. Missing or corrupted `.bn_marker.json` -> marked `needs_inspection` (NEVER deleted!).
   * 3. Exited persistent sessions -> marked `pending_seal` so user data is 100% preserved.
   * 4. Exited verified Burner sessions (unlocked handles, dead PID) -> securely shredded.
   */
  async runStartupCrashGuard(activeRunIds: Set<string> = new Set()): Promise<void> {
    await this.ensureDirectories();
    const detected: CrashResidualItem[] = [];
    let entries: fs.Dirent[] = [];
    try {
      entries = await fs.promises.readdir(this.runtimeRootDir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (!entry.isDirectory() || activeRunIds.has(entry.name)) continue;
      const runDir = path.join(this.runtimeRootDir, entry.name);
      const userDataDir = path.join(runDir, 'user-data');
      const markerFile = path.join(runDir, '.bn_marker.json');

      let parsedMarker: RuntimeMarkerDisk | null = null;
      try {
        if (fs.existsSync(markerFile)) {
          const raw = JSON.parse(await fs.promises.readFile(markerFile, 'utf8'));
          if (isValidRuntimeMarker(raw)) {
            parsedMarker = raw;
          }
        }
      } catch {
        parsedMarker = null;
      }

      const pidAlive = isProcessAliveMatchingHint(
        parsedMarker?.browserPid,
        parsedMarker?.browserExeName,
      );
      const dirLocked = isProfileDirectoryActivelyLocked(userDataDir);
      const activelyInUse = pidAlive || dirLocked;

      if (activelyInUse) {
        // Surviving browser from previous manager crash is STILL RUNNING! Never delete!
        detected.push({
          runId: parsedMarker?.runId || entry.name,
          profileId: parsedMarker?.profileId || `external_${entry.name}`,
          profileName: parsedMarker?.profileName || `外部存活窗口 (${entry.name})`,
          engine: parsedMarker?.engine,
          isBurner: parsedMarker?.isBurner ?? false,
          status: 'running_external',
          browserPid: parsedMarker?.browserPid,
          lastError: '检测到浏览器进程仍在运行并占用该目录，已保护数据不被清理；请先关闭对应浏览器窗口后再封存或清理。',
          detectedAt: Date.now(),
          runtimeDir: runDir,
        });
        continue;
      }

      if (!parsedMarker) {
        // Missing or corrupted marker -> quarantine as `needs_inspection`, NEVER auto-delete!
        detected.push({
          runId: entry.name,
          profileId: `unknown_${entry.name}`,
          profileName: `待核查未标记目录 (${entry.name})`,
          isBurner: false,
          status: 'needs_inspection',
          lastError: '运行标记文件缺失或损坏，系统已保留原始目录为「待核查」，可恢复为新分身或手动确认粉碎。',
          detectedAt: Date.now(),
          runtimeDir: runDir,
        });
        continue;
      }

      if (parsedMarker.isBurner) {
        // Confirmed exited Burner with no active PID and no held lockfile -> safe to shred
        await secureShredDirectory(runDir);
      } else {
        detected.push({
          runId: parsedMarker.runId,
          profileId: parsedMarker.profileId,
          profileName: parsedMarker.profileName,
          engine: parsedMarker.engine,
          isBurner: false,
          status: 'pending_seal',
          lastError:
            parsedMarker.lastError ||
            '上次关闭浏览器时保险库已锁定或未完成归档，目录已完整保留为「待封存」。',
          detectedAt: Date.now(),
          runtimeDir: runDir,
        });
      }
    }

    this.crashResiduals = detected;
  }

  /**
   * Seals or discards a `pending_seal` / `needs_inspection` / exited `running_external` residual.
   * NEVER deletes `runtimeDir` unless sealing + post-write verification + state save succeed!
   */
  async resolveCrashResidual(
    runId: string,
    action: 'recover_and_seal' | 'shred_discard',
    faultInjector?: SealFaultInjector,
  ): Promise<void> {
    this.requireUnlocked();
    const idx = this.crashResiduals.findIndex((r) => r.runId === runId);
    if (idx === -1) return;
    const item = this.crashResiduals[idx];
    const dataSubdir = path.join(item.runtimeDir, 'user-data');

    // Re-check live process & lockfile before touching anything!
    const markerPath = path.join(item.runtimeDir, '.bn_marker.json');
    let marker: RuntimeMarkerDisk | null = null;
    try {
      if (fs.existsSync(markerPath)) {
        const raw = JSON.parse(await fs.promises.readFile(markerPath, 'utf8'));
        if (isValidRuntimeMarker(raw)) marker = raw;
      }
    } catch {
      marker = null;
    }

    const stillRunning =
      isProcessAliveMatchingHint(
        marker?.browserPid ?? item.browserPid,
        marker?.browserExeName,
      ) || isProfileDirectoryActivelyLocked(dataSubdir);

    if (stillRunning) {
      item.status = 'running_external';
      item.lastError = '该分身对应的浏览器窗口仍在运行中，请先关闭浏览器窗口后再执行封存或清理！';
      throw new Error(item.lastError);
    }

    // If a formerly `running_external` Burner has now exited, shred it cleanly
    if (item.isBurner && action === 'recover_and_seal') {
      await secureShredDirectory(item.runtimeDir);
      this.crashResiduals.splice(idx, 1);
      return;
    }

    if (action === 'recover_and_seal') {
      if (!fs.existsSync(dataSubdir)) {
        throw new Error('残留运行目录内缺少 user-data 子目录，无法自动封存，请核查后再操作');
      }

      let profile = this.state!.profiles.find((p) => p.id === item.profileId);

      // If recovering an orphaned `needs_inspection` directory, mint a new persistent profile!
      let createdOrphanProfile = false;
      if (!profile) {
        const freshFek = SecretKeyBuffer.generate256();
        const engineGuess: BrowserEngineKind = fs.existsSync(
          path.join(dataSubdir, 'prefs.js'),
        )
          ? 'firefox'
          : 'chromium';
        profile = {
          id: `prof_rec_${crypto.randomBytes(6).toString('hex')}`,
          name:
            item.status === 'needs_inspection'
              ? `核查恢复环境 (${item.runId.slice(-6)})`
              : item.profileName,
          engine: engineGuess,
          icon: 'shield',
          accentColor: 'amber',
          groupId: this.state!.groups[0]?.id || 'daily',
          encryptedNotes: `从残留目录 ${item.runId} 安全恢复`,
          startPageMode: 'shield_dashboard',
          customStartUrl: '',
          fingerprint: generateRealisticFingerprint(
            process.platform,
            undefined,
            134,
            engineGuess,
          ),
          network: {
            mode: 'direct',
            autoGeoSync: true,
            manualTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC',
            manualLanguages: ['zh-CN', 'zh', 'en-US'],
            failClosedKillSwitch: true,
            webrtcPolicy: 'disable_non_proxied_udp',
            dohEndpoint: this.state!.settings.defaultDohEndpoint,
          },
          profileFekHex: freshFek.toHex(),
          vaultSizeBytes: 0,
          createdAt: Date.now(),
        };
        freshFek.zeroize();
        createdOrphanProfile = true;
      }

      const fek = SecretKeyBuffer.fromHex(profile.profileFekHex);
      try {
        const newSize = await sealProfileDirectoryToVault(
          dataSubdir,
          this.getProfileVaultPath(profile.id),
          fek,
          profile.id,
          faultInjector,
        );
        profile.vaultSizeBytes = newSize;
        profile.lastUsedAt = Date.now();
        if (createdOrphanProfile) {
          this.state!.profiles.unshift(profile);
        }
        await this.persistVaultState();
      } catch (sealErr) {
        // Seal failed (e.g. disk still full!) -> preserve runtimeDir and record error!
        item.status = item.status === 'needs_inspection' ? 'needs_inspection' : 'pending_seal';
        item.lastError = `封存失败（原始数据仍安全保留）: ${sealErr instanceof Error ? sealErr.message : '磁盘写入异常'}`;
        throw sealErr;
      } finally {
        fek.zeroize();
      }
    }

    // ONLY reached after new archive is 100% written, cryptographically verified & persisted (or explicit user discard)
    await secureShredDirectory(item.runtimeDir);
    this.crashResiduals.splice(idx, 1);
  }

  async initializeVault(options: {
    authMode: VaultAuthMode;
    masterPassword?: string;
    initialSettings?: Partial<SecuritySettings>;
  }): Promise<void> {
    await this.ensureDirectories();
    if (this.isInitialized()) {
      throw new Error('保险库已初始化，禁止重复覆盖');
    }

    const dek = SecretKeyBuffer.generate256();
    const kdfSaltHex = crypto.randomBytes(32).toString('hex');
    const argonParams = { ...DEFAULT_ARGON2_PARAMS };
    let wrappedDek: Buffer;

    if (options.authMode === 'master_password') {
      if (!options.masterPassword || options.masterPassword.length < 8) {
        dek.zeroize();
        throw new Error('主密码长度至少需要 8 个字符');
      }
      const kek = deriveKekFromPassword(options.masterPassword, kdfSaltHex, argonParams);
      try {
        wrappedDek = sealEnvelope(kek, dek.bytes, 'vault-dek-v1');
      } finally {
        kek.zeroize();
      }
    } else {
      if (!this.osCred || !this.osCred.isAvailable()) {
        dek.zeroize();
        throw new Error('当前系统环境不支持 OS 凭据加密，请使用主密码模式');
      }
      wrappedDek = this.osCred.encryptSecret(dek.bytes);
    }

    const defaults = createDefaultSecuritySettings();
    const defaultSettings: SecuritySettings = {
      ...defaults,
      ...options.initialSettings,
      kernel: {
        ...defaults.kernel,
        ...(options.initialSettings?.kernel ?? {}),
      },
      firefoxKernel: {
        ...defaults.firefoxKernel,
        ...(options.initialSettings?.firefoxKernel ?? {}),
      },
    };

    const initialPayload: DecryptedVaultPayload = {
      schemaVersion: 1,
      profiles: [],
      proxies: [],
      groups: [...DEFAULT_GROUPS],
      settings: defaultSettings,
    };

    this.vaultDek = dek;
    this.state = initialPayload;

    const meta: VaultMetaDisk = {
      version: 1,
      authMode: options.authMode,
      kdfSaltHex,
      argon2: argonParams,
      wrappedDekBase64: wrappedDek.toString('base64'),
      autoLockMinutes: defaultSettings.autoLockMinutes,
      createdAt: Date.now(),
    };

    await this.persistVaultState();
    await this.atomicWriteFile(
      this.metaPath,
      Buffer.from(JSON.stringify(meta, null, 2), 'utf8'),
    );
  }

  async unlockVault(masterPassword?: string): Promise<void> {
    if (!this.isInitialized()) {
      throw new Error('保险库尚未初始化');
    }
    const waitMs = this.getCooldownRemainingMs();
    if (waitMs > 0) {
      throw new Error(`密码尝试过于频繁，请等待 ${Math.ceil(waitMs / 1000)} 秒后再试`);
    }

    const meta = JSON.parse(
      await fs.promises.readFile(this.metaPath, 'utf8'),
    ) as VaultMetaDisk;
    const wrappedBuf = Buffer.from(meta.wrappedDekBase64, 'base64');

    let dekBytes: Buffer;
    try {
      if (meta.authMode === 'master_password') {
        if (!masterPassword) {
          throw new Error('请输入主密码解锁隐私保险库');
        }
        const kek = deriveKekFromPassword(masterPassword, meta.kdfSaltHex, meta.argon2);
        try {
          dekBytes = openEnvelope(kek, wrappedBuf, 'vault-dek-v1');
        } finally {
          kek.zeroize();
        }
      } else {
        if (!this.osCred || !this.osCred.isAvailable()) {
          throw new Error('系统凭据管理器不可用');
        }
        dekBytes = this.osCred.decryptSecret(wrappedBuf);
      }
    } catch (err) {
      this.failedAttempts += 1;
      const delays = [0, 1000, 2000, 5000, 15000];
      const backoff = delays[Math.min(this.failedAttempts, delays.length - 1)];
      if (backoff > 0) {
        this.cooldownUntil = Date.now() + backoff;
      }
      throw new Error(
        err instanceof Error && err.message.includes('请输入')
          ? err.message
          : '主密码错误或保险库认证签名校验失败',
      );
    }

    const candidateDek = new SecretKeyBuffer(dekBytes);
    dekBytes.fill(0);

    try {
      const encBytes = await fs.promises.readFile(this.vaultEncPath);
      const paddedCompressed = openEnvelope(candidateDek, encBytes, 'vault-index-v1');
      const compressed = unpadFromBlockBoundary(paddedCompressed);
      paddedCompressed.fill(0);
      const plainJson = zlib.brotliDecompressSync(compressed);
      compressed.fill(0);
      const parsed = JSON.parse(plainJson.toString('utf8')) as DecryptedVaultPayload;
      plainJson.fill(0);

      // Migrate v0.1 fields seamlessly
      const defaults = createDefaultSecuritySettings();
      parsed.settings = {
        ...defaults,
        ...parsed.settings,
        kernel: {
          ...defaults.kernel,
          ...(parsed.settings?.kernel ?? {}),
          engine: 'chromium',
        },
        firefoxKernel: {
          ...defaults.firefoxKernel,
          ...(parsed.settings?.firefoxKernel ?? {}),
          engine: 'firefox',
        },
      };
      for (const p of parsed.profiles) {
        if (!p.engine) p.engine = 'chromium';
      }

      this.vaultDek = candidateDek;
      this.state = parsed;
      this.failedAttempts = 0;
      this.cooldownUntil = 0;
    } catch (err) {
      candidateDek.zeroize();
      throw new Error(
        `保险库密文完整性校验未通过: ${err instanceof Error ? err.message : '未知错误'}`,
      );
    }
  }

  lockVault(): void {
    if (this.vaultDek) {
      this.vaultDek.zeroize();
      this.vaultDek = null;
    }
    this.state = null;
  }

  async changeMasterPassword(
    currentPassword: string | undefined,
    newPassword: string,
  ): Promise<void> {
    this.requireUnlocked();
    if (newPassword.length < 8) {
      throw new Error('新主密码长度至少需要 8 个字符');
    }

    const meta = JSON.parse(
      await fs.promises.readFile(this.metaPath, 'utf8'),
    ) as VaultMetaDisk;

    if (meta.authMode === 'master_password') {
      if (!currentPassword) throw new Error('必须验证当前主密码');
      const oldKek = deriveKekFromPassword(currentPassword, meta.kdfSaltHex, meta.argon2);
      try {
        const verify = openEnvelope(
          oldKek,
          Buffer.from(meta.wrappedDekBase64, 'base64'),
          'vault-dek-v1',
        );
        verify.fill(0);
      } catch {
        throw new Error('当前主密码验证失败');
      } finally {
        oldKek.zeroize();
      }
    }

    const newSaltHex = crypto.randomBytes(32).toString('hex');
    const newKek = deriveKekFromPassword(newPassword, newSaltHex, DEFAULT_ARGON2_PARAMS);
    try {
      const wrapped = sealEnvelope(newKek, this.vaultDek!.bytes, 'vault-dek-v1');
      const updatedMeta: VaultMetaDisk = {
        ...meta,
        authMode: 'master_password',
        kdfSaltHex: newSaltHex,
        argon2: { ...DEFAULT_ARGON2_PARAMS },
        wrappedDekBase64: wrapped.toString('base64'),
      };
      await this.atomicWriteFile(
        this.metaPath,
        Buffer.from(JSON.stringify(updatedMeta, null, 2), 'utf8'),
      );
    } finally {
      newKek.zeroize();
    }
  }

  getState(): DecryptedVaultPayload {
    this.requireUnlocked();
    return this.state!;
  }

  async persistVaultState(): Promise<void> {
    this.requireUnlocked();
    const rawJson = Buffer.from(JSON.stringify(this.state), 'utf8');
    const compressed = zlib.brotliCompressSync(rawJson, {
      params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 5 },
    });
    rawJson.fill(0);

    const padded = padToBlockBoundary(compressed);
    compressed.fill(0);

    const ciphertext = sealEnvelope(this.vaultDek!, padded, 'vault-index-v1');
    padded.fill(0);

    await this.atomicWriteFile(this.vaultEncPath, ciphertext);

    if (fs.existsSync(this.metaPath)) {
      try {
        const meta = JSON.parse(
          await fs.promises.readFile(this.metaPath, 'utf8'),
        ) as VaultMetaDisk;
        if (meta.autoLockMinutes !== this.state!.settings.autoLockMinutes) {
          meta.autoLockMinutes = this.state!.settings.autoLockMinutes;
          await this.atomicWriteFile(
            this.metaPath,
            Buffer.from(JSON.stringify(meta, null, 2), 'utf8'),
          );
        }
      } catch {
        // Ignore meta sync error
      }
    }
  }

  async exportEncryptedBackup(
    destFilePath: string,
    backupPassword: string,
    includeSessionVaults: boolean,
  ): Promise<number> {
    this.requireUnlocked();
    if (backupPassword.length < 8) {
      throw new Error('备份加密密码至少需要 8 个字符');
    }

    const sessionBlobs: Record<string, string> = {};
    if (includeSessionVaults) {
      for (const p of this.state!.profiles) {
        const vPath = this.getProfileVaultPath(p.id);
        if (fs.existsSync(vPath)) {
          const buf = await fs.promises.readFile(vPath);
          sessionBlobs[p.id] = buf.toString('base64');
        }
      }
    }

    const innerPayload = Buffer.from(
      JSON.stringify({
        exportedAt: Date.now(),
        vaultState: this.state,
        sessionBlobs,
      }),
      'utf8',
    );
    const compressed = zlib.brotliCompressSync(innerPayload);
    innerPayload.fill(0);

    const saltHex = crypto.randomBytes(32).toString('hex');
    const backupKey = deriveKekFromPassword(backupPassword, saltHex, DEFAULT_ARGON2_PARAMS);
    let envelope: Buffer;
    try {
      envelope = sealEnvelope(backupKey, compressed, 'browsenest-backup-v1');
    } finally {
      compressed.fill(0);
      backupKey.zeroize();
    }

    const bundle: EncryptedBackupBundle = {
      magic: 'BNBAK1',
      kdfSaltHex: saltHex,
      argon2: { ...DEFAULT_ARGON2_PARAMS },
      envelopeBase64: envelope.toString('base64'),
    };

    const finalBytes = Buffer.from(JSON.stringify(bundle), 'utf8');
    await this.atomicWriteFile(destFilePath, finalBytes);
    return finalBytes.length;
  }

  async importEncryptedBackup(
    srcFilePath: string,
    backupPassword: string,
  ): Promise<{ importedProfiles: number; importedProxies: number }> {
    this.requireUnlocked();
    const raw = await fs.promises.readFile(srcFilePath, 'utf8');
    const bundle = JSON.parse(raw) as EncryptedBackupBundle;
    if (bundle.magic !== 'BNBAK1') {
      throw new Error('无效的 BrowseNest 备份包格式');
    }

    const backupKey = deriveKekFromPassword(backupPassword, bundle.kdfSaltHex, bundle.argon2);
    let plainBuf: Buffer;
    try {
      const compressed = openEnvelope(
        backupKey,
        Buffer.from(bundle.envelopeBase64, 'base64'),
        'browsenest-backup-v1',
      );
      plainBuf = zlib.brotliDecompressSync(compressed);
      compressed.fill(0);
    } catch {
      throw new Error('备份密码错误或备份文件已被篡改');
    } finally {
      backupKey.zeroize();
    }

    try {
      const parsed = JSON.parse(plainBuf.toString('utf8')) as {
        vaultState: DecryptedVaultPayload;
        sessionBlobs?: Record<string, string>;
      };

      const existingIds = new Set(this.state!.profiles.map((p) => p.id));
      let importedProfiles = 0;
      for (const prof of parsed.vaultState.profiles) {
        if (!existingIds.has(prof.id)) {
          if (!prof.engine) prof.engine = 'chromium';
          this.state!.profiles.push(prof);
          importedProfiles += 1;
          const b64 = parsed.sessionBlobs?.[prof.id];
          if (b64) {
            await this.atomicWriteFile(
              this.getProfileVaultPath(prof.id),
              Buffer.from(b64, 'base64'),
            );
          }
        }
      }

      const existingProxyIds = new Set(this.state!.proxies.map((px) => px.id));
      let importedProxies = 0;
      for (const px of parsed.vaultState.proxies) {
        if (!existingProxyIds.has(px.id)) {
          this.state!.proxies.push(px);
          importedProxies += 1;
        }
      }

      await this.persistVaultState();
      return { importedProfiles, importedProxies };
    } finally {
      plainBuf.fill(0);
    }
  }

  async panicShredEverything(): Promise<void> {
    this.lockVault();
    await secureShredDirectory(this.runtimeRootDir);
    await secureShredDirectory(this.profilesVaultDir);
    await secureShredFile(this.vaultEncPath);
    await secureShredFile(this.metaPath);
    this.crashResiduals = [];
    await this.ensureDirectories();
  }

  private requireUnlocked(): void {
    if (!this.isUnlocked()) {
      throw new Error('隐私保险库处于锁定状态，拒绝访问敏感数据');
    }
  }

  private async atomicWriteFile(destPath: string, data: Buffer): Promise<void> {
    const tmpPath = `${destPath}.${crypto.randomBytes(6).toString('hex')}.tmp`;
    const fh = await fs.promises.open(tmpPath, 'w', 0o600);
    try {
      await fh.writeFile(data);
      await fh.sync();
    } finally {
      await fh.close();
    }
    await fs.promises.rename(tmpPath, destPath);
  }
}
