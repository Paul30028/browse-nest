import { contextBridge, ipcRenderer } from 'electron';
import type {
  ActiveSessionRuntime,
  BrowserEngineKind,
  DetectedBrowserCandidate,
  KernelDownloadProgress,
  KernelMetadata,
  ProfileGroup,
  ProxyEndpointInput,
  ProxyProbeResult,
  PublicPrivacyProfile,
  PublicSavedProxyNode,
  PublicVaultView,
  SaveProfileInput,
  SecuritySettings,
  SessionFeedbackEvent,
  VaultAuthMode,
  VaultStatusSnapshot,
} from '../src/shared/types.ts';

// ============================================================================
// BrowseNest Hardened Context-Isolated Preload Bridge
// Strict Secret Isolation:
//   - Never receives or returns `profileFekHex`
//   - Never returns plaintext proxy `password` strings
// ============================================================================

export interface SaveProxyNodeInput {
  id?: string;
  name: string;
  protocol: ProxyEndpointInput['protocol'];
  host: string;
  port: number;
  username?: string;
  password?: string;
  keepExistingPassword?: boolean;
}

export interface ProbeProxyRequest {
  proxyInput?: ProxyEndpointInput;
  savedProxyId?: string;
  profileIdForCustomSecret?: string;
  updateSavedProxyStatus?: boolean;
}

export interface LaunchBurnerRequest {
  engine?: BrowserEngineKind;
  savedProxyId?: string;
  customProxy?: ProxyEndpointInput;
}

export interface BrowseNestBridgeApi {
  getVaultStatus(): Promise<VaultStatusSnapshot>;
  initializeVault(payload: {
    authMode: VaultAuthMode;
    masterPassword?: string;
    autoLockMinutes: number;
    kernelPath?: string;
    firefoxKernelPath?: string;
  }): Promise<VaultStatusSnapshot>;
  unlockVault(masterPassword?: string): Promise<VaultStatusSnapshot>;
  lockVault(): Promise<VaultStatusSnapshot>;
  changeMasterPassword(
    currentPassword: string | undefined,
    newPassword: string,
  ): Promise<void>;

  getVaultData(): Promise<{
    vault: PublicVaultView;
    sessions: ActiveSessionRuntime[];
  }>;

  // Profile Management (returns strictly sanitized PublicPrivacyProfile)
  saveProfile(profileInput: SaveProfileInput): Promise<PublicPrivacyProfile>;
  deleteProfile(profileId: string): Promise<void>;
  cloneProfile(profileId: string): Promise<PublicPrivacyProfile>;
  rotateProfileFingerprint(
    profileId: string,
    wipeCookiesAndStorage: boolean,
  ): Promise<PublicPrivacyProfile>;
  wipeProfileCookiesAndStorage(profileId: string): Promise<void>;
  saveGroups(groups: ProfileGroup[]): Promise<ProfileGroup[]>;

  // Session Execution & Burner Mode
  launchProfile(profileId: string): Promise<ActiveSessionRuntime>;
  launchBurner(req?: LaunchBurnerRequest): Promise<ActiveSessionRuntime>;
  stopSession(profileId: string): Promise<void>;

  // Crash Guard & Pending-Seal Recovery
  resolveCrashResidual(
    runId: string,
    action: 'recover_and_seal' | 'shred_discard',
  ): Promise<VaultStatusSnapshot>;
  rescanCrashResiduals(): Promise<VaultStatusSnapshot>;

  // Proxy Vault & Geo Probe (passwords redacted on output)
  saveProxyNode(node: SaveProxyNodeInput): Promise<PublicSavedProxyNode>;
  deleteProxyNode(proxyId: string): Promise<void>;
  probeProxy(req?: ProbeProxyRequest): Promise<ProxyProbeResult>;

  // Dual-Engine Kernel & Security Settings
  scanLocalKernels(): Promise<DetectedBrowserCandidate[]>;
  pickKernelExecutableDialog(engine?: BrowserEngineKind): Promise<KernelMetadata | null>;
  setKernelPath(exePath: string, engine?: BrowserEngineKind): Promise<KernelMetadata>;
  downloadFingerprintChromium(): Promise<KernelMetadata>;
  updateSecuritySettings(partial: Partial<SecuritySettings>): Promise<SecuritySettings>;

  // Encrypted Backup & Panic Shred
  exportBackupDialog(
    backupPassword: string,
    includeSessions: boolean,
  ): Promise<{ saved: boolean; bytes?: number }>;
  importBackupDialog(
    backupPassword: string,
  ): Promise<{ imported: boolean; profiles?: number; proxies?: number }>;
  panicShredAll(): Promise<VaultStatusSnapshot>;

  // Real-time Events
  onSessionsChanged(cb: (sessions: ActiveSessionRuntime[]) => void): () => void;
  onSessionFeedback(cb: (ev: SessionFeedbackEvent) => void): () => void;
  onVaultLocked(cb: () => void): () => void;
  onKernelDownloadProgress(cb: (progress: KernelDownloadProgress) => void): () => void;
}

const api: BrowseNestBridgeApi = {
  getVaultStatus: () => ipcRenderer.invoke('vault:status'),
  initializeVault: (payload) => ipcRenderer.invoke('vault:init', payload),
  unlockVault: (masterPassword) => ipcRenderer.invoke('vault:unlock', masterPassword),
  lockVault: () => ipcRenderer.invoke('vault:lock'),
  changeMasterPassword: (cur, next) =>
    ipcRenderer.invoke('vault:changePassword', cur, next),

  getVaultData: () => ipcRenderer.invoke('vault:getData'),

  saveProfile: (input) => ipcRenderer.invoke('profile:save', input),
  deleteProfile: (id) => ipcRenderer.invoke('profile:delete', id),
  cloneProfile: (id) => ipcRenderer.invoke('profile:clone', id),
  rotateProfileFingerprint: (id, wipe) =>
    ipcRenderer.invoke('profile:rotateFp', id, wipe),
  wipeProfileCookiesAndStorage: (id) => ipcRenderer.invoke('profile:wipeStorage', id),
  saveGroups: (groups) => ipcRenderer.invoke('profile:saveGroups', groups),

  launchProfile: (id) => ipcRenderer.invoke('session:launchProfile', id),
  launchBurner: (req) => ipcRenderer.invoke('session:launchBurner', req),
  stopSession: (id) => ipcRenderer.invoke('session:stop', id),

  resolveCrashResidual: (runId, action) =>
    ipcRenderer.invoke('vault:resolveResidual', runId, action),
  rescanCrashResiduals: () => ipcRenderer.invoke('vault:rescanResiduals'),

  saveProxyNode: (node) => ipcRenderer.invoke('proxy:save', node),
  deleteProxyNode: (id) => ipcRenderer.invoke('proxy:delete', id),
  probeProxy: (req) => ipcRenderer.invoke('proxy:probe', req),

  scanLocalKernels: () => ipcRenderer.invoke('kernel:scan'),
  pickKernelExecutableDialog: (engine) => ipcRenderer.invoke('kernel:pickDialog', engine),
  setKernelPath: (exePath, engine) =>
    ipcRenderer.invoke('kernel:setPath', exePath, engine),
  downloadFingerprintChromium: () => ipcRenderer.invoke('kernel:downloadOfficial'),
  updateSecuritySettings: (partial) => ipcRenderer.invoke('settings:update', partial),

  exportBackupDialog: (pw, inc) => ipcRenderer.invoke('vault:exportBackup', pw, inc),
  importBackupDialog: (pw) => ipcRenderer.invoke('vault:importBackup', pw),
  panicShredAll: () => ipcRenderer.invoke('vault:panicShred'),

  onSessionsChanged: (cb) => {
    const handler = (_ev: unknown, list: ActiveSessionRuntime[]) => cb(list);
    ipcRenderer.on('event:sessionsChanged', handler);
    return () => ipcRenderer.removeListener('event:sessionsChanged', handler);
  },
  onSessionFeedback: (cb) => {
    const handler = (_ev: unknown, ev: SessionFeedbackEvent) => cb(ev);
    ipcRenderer.on('event:sessionFeedback', handler);
    return () => ipcRenderer.removeListener('event:sessionFeedback', handler);
  },
  onVaultLocked: (cb) => {
    const handler = () => cb();
    ipcRenderer.on('event:vaultLocked', handler);
    return () => ipcRenderer.removeListener('event:vaultLocked', handler);
  },
  onKernelDownloadProgress: (cb) => {
    const handler = (_ev: unknown, prog: KernelDownloadProgress) => cb(prog);
    ipcRenderer.on('event:kernelProgress', handler);
    return () => ipcRenderer.removeListener('event:kernelProgress', handler);
  },
};

contextBridge.exposeInMainWorld('browseNest', api);
