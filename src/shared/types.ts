// ============================================================================
// BrowseNest Shared Protocol & Domain Types
// Enforces Strict Secret Isolation:
//   - File Encryption Keys (`profileFekHex`) NEVER cross IPC to Renderer
//   - Proxy passwords NEVER return to Renderer (`hasPassword: boolean` only)
// ============================================================================

export type VaultAuthMode = 'master_password' | 'os_credential';

export type BrowserEngineKind = 'chromium' | 'firefox';

export type ProfileLifecycleState =
  | 'sealed'
  | 'unsealing'
  | 'running'
  | 'sealing'
  | 'pending_seal'
  | 'error';

export type ResidualStatus =
  | 'pending_seal'
  | 'needs_inspection'
  | 'running_external';

export type OSPlatformPreset = 'win11' | 'win10' | 'macos' | 'linux';

export type WebRtcPolicy = 'disable_non_proxied_udp' | 'disable_completely';

export type ConnectionMode = 'direct' | 'saved_proxy' | 'custom_proxy';

export type ProxyProtocol = 'socks5' | 'http' | 'https';

export type StartPageMode = 'shield_dashboard' | 'blank' | 'custom';

/** Internal Main-process full proxy credentials (never serialized directly to UI lists) */
export interface ProxyEndpoint {
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  password?: string;
}

/** Sanitized proxy view safe for Renderer display */
export interface PublicProxyEndpoint {
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  hasPassword: boolean;
}

/** Input payload from Renderer when creating/updating/probing a proxy */
export interface ProxyEndpointInput {
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  /** New password if changed; omit/empty with `keepExistingPassword: true` to retain stored secret */
  password?: string;
  keepExistingPassword?: boolean;
}

/** Internal Main-process stored proxy node */
export interface SavedProxyNode extends ProxyEndpoint {
  id: string;
  name: string;
  lastTestedAt?: number;
  lastExitIp?: string;
  lastCountry?: string;
  lastCity?: string;
  lastTimezone?: string;
  lastLanguage?: string;
  lastLatencyMs?: number;
  healthy?: boolean;
}

/** Sanitized saved proxy node returned to Renderer (password stripped) */
export interface PublicSavedProxyNode extends PublicProxyEndpoint {
  id: string;
  name: string;
  lastTestedAt?: number;
  lastExitIp?: string;
  lastCountry?: string;
  lastCity?: string;
  lastTimezone?: string;
  lastLanguage?: string;
  lastLatencyMs?: number;
  healthy?: boolean;
}

export interface FingerprintConfig {
  /** 64-bit deterministic hex seed (16 hex chars) */
  seed: string;
  osPreset: OSPlatformPreset;
  chromeMajorVersion: number;
  userAgent: string;
  platform: string;
  screenWidth: number;
  screenHeight: number;
  deviceScaleFactor: number;
  hardwareConcurrency: 4 | 6 | 8 | 12 | 16;
  deviceMemoryGb: 4 | 8 | 16;
  webglVendor: string;
  webglRenderer: string;
  canvasNoise: boolean;
  webglNoise: boolean;
  audioNoise: boolean;
  clientRectsNoise: boolean;
  fontProtection: boolean;
  blockBatteryAndDeviceApis: boolean;
  sendGlobalPrivacyControl: boolean;
  stripTrackingParams: boolean;
  blockTrackers: boolean;
  /**
   * Optional CDP remote-debugging JS injection (default: false).
   * Kept OFF by default so Google Accounts / banks / Cloudflare never flag
   * `--remote-debugging-port` or JS prototype proxies as automated/unsafe.
   * When using `fingerprint-chromium`, native C++ flags provide full stealth without CDP.
   */
  enableCdpInjection?: boolean;
}

export interface NetworkShieldConfig {
  mode: ConnectionMode;
  savedProxyId?: string;
  customProxy?: ProxyEndpoint;
  autoGeoSync: boolean;
  manualTimezone: string;
  manualLanguages: string[];
  failClosedKillSwitch: boolean;
  webrtcPolicy: WebRtcPolicy;
  dohEndpoint: string;
}

export interface PublicNetworkShieldConfig {
  mode: ConnectionMode;
  savedProxyId?: string;
  customProxy?: PublicProxyEndpoint;
  autoGeoSync: boolean;
  manualTimezone: string;
  manualLanguages: string[];
  failClosedKillSwitch: boolean;
  webrtcPolicy: WebRtcPolicy;
  dohEndpoint: string;
}

export interface NetworkShieldConfigInput {
  mode: ConnectionMode;
  savedProxyId?: string;
  customProxy?: ProxyEndpointInput;
  autoGeoSync: boolean;
  manualTimezone: string;
  manualLanguages: string[];
  failClosedKillSwitch: boolean;
  webrtcPolicy: WebRtcPolicy;
  dohEndpoint: string;
}

/** Internal Main-process profile record (contains `profileFekHex` — NEVER sent to Renderer) */
export interface PrivacyProfile {
  id: string;
  name: string;
  engine: BrowserEngineKind;
  icon: string;
  accentColor: 'emerald' | 'cyan' | 'indigo' | 'amber' | 'rose';
  groupId: string;
  encryptedNotes: string;
  startPageMode: StartPageMode;
  customStartUrl: string;
  fingerprint: FingerprintConfig;
  network: NetworkShieldConfig;
  /** Hex-encoded 256-bit File Encryption Key — stays strictly in Main process */
  profileFekHex: string;
  vaultSizeBytes: number;
  createdAt: number;
  lastUsedAt?: number;
}

/** Renderer-safe profile DTO (`profileFekHex` & proxy `password` completely absent) */
export interface PublicPrivacyProfile {
  id: string;
  name: string;
  engine: BrowserEngineKind;
  icon: string;
  accentColor: 'emerald' | 'cyan' | 'indigo' | 'amber' | 'rose';
  groupId: string;
  encryptedNotes: string;
  startPageMode: StartPageMode;
  customStartUrl: string;
  fingerprint: FingerprintConfig;
  network: PublicNetworkShieldConfig;
  vaultSizeBytes: number;
  createdAt: number;
  lastUsedAt?: number;
}

export interface SaveProfileInput {
  id?: string;
  name: string;
  engine?: BrowserEngineKind;
  icon?: string;
  accentColor?: PrivacyProfile['accentColor'];
  groupId?: string;
  encryptedNotes?: string;
  startPageMode?: StartPageMode;
  customStartUrl?: string;
  fingerprint?: FingerprintConfig;
  network?: NetworkShieldConfigInput;
}

export interface ProfileGroup {
  id: string;
  name: string;
  icon: string;
}

export type KernelDetectedType =
  | 'fingerprint-chromium'
  | 'ungoogled-chromium'
  | 'chromium-compatible'
  | 'camoufox'
  | 'firefox-compatible'
  | 'none';

export interface KernelMetadata {
  configuredPath: string;
  engine: BrowserEngineKind;
  detectedType: KernelDetectedType;
  version: string;
  sha256: string;
  verifiedAt: number;
}

export interface SecuritySettings {
  autoLockMinutes: number;
  lockOnMinimize: boolean;
  defaultDohEndpoint: string;
  verifyKernelHashBeforeLaunch: boolean;
  /** Chromium engine binary */
  kernel: KernelMetadata;
  /** Firefox / Camoufox engine binary */
  firefoxKernel: KernelMetadata;
}

export interface PublicVaultView {
  schemaVersion: 1;
  profiles: PublicPrivacyProfile[];
  proxies: PublicSavedProxyNode[];
  groups: ProfileGroup[];
  settings: SecuritySettings;
}

export interface CrashResidualItem {
  runId: string;
  profileId: string;
  profileName: string;
  engine?: BrowserEngineKind;
  isBurner: boolean;
  status: ResidualStatus;
  browserPid?: number;
  lastError?: string;
  detectedAt: number;
  runtimeDir: string;
}

export interface ActiveSessionRuntime {
  runId: string;
  profileId: string;
  profileName: string;
  engine: BrowserEngineKind;
  isBurner: boolean;
  state: ProfileLifecycleState;
  pid?: number;
  localProxyPort?: number;
  resolvedExitIp?: string;
  resolvedCountry?: string;
  resolvedTimezone?: string;
  startedAt: number;
  fingerprintShortHash: string;
  errorMessage?: string;
}

export interface ConsistencyIssue {
  level: 'error' | 'warning' | 'info';
  field: string;
  message: string;
}

export interface ProxyProbeResult {
  ok: boolean;
  exitIp?: string;
  country?: string;
  countryCode?: string;
  city?: string;
  isp?: string;
  timezone?: string;
  languages?: string[];
  latitude?: number;
  longitude?: number;
  latencyMs?: number;
  error?: string;
}

export interface VaultStatusSnapshot {
  initialized: boolean;
  unlocked: boolean;
  authMode?: VaultAuthMode;
  autoLockMinutes: number;
  profileCount?: number;
  activeBurnerCount: number;
  activePersistentCount: number;
  pendingSealCount: number;
  cooldownRemainingMs: number;
  hostPlatform: NodeJS.Platform;
  crashResiduals: CrashResidualItem[];
  kernelReady: boolean;
  firefoxReady: boolean;
  kernelSummary?: {
    type: KernelDetectedType;
    version: string;
    path: string;
    sha256Short: string;
  };
  firefoxSummary?: {
    type: KernelDetectedType;
    version: string;
    path: string;
    sha256Short: string;
  };
}

export interface DetectedBrowserCandidate {
  name: string;
  path: string;
  engine: BrowserEngineKind;
  type: KernelDetectedType;
}

export interface KernelDownloadProgress {
  stage: 'resolving' | 'downloading' | 'verifying' | 'extracting' | 'ready' | 'error';
  percent: number;
  downloadedBytes: number;
  totalBytes: number;
  message: string;
}

export interface SessionFeedbackEvent {
  id: string;
  profileId: string;
  profileName: string;
  isBurner: boolean;
  outcome: 'saved' | 'cleaned' | 'pending_seal';
  message: string;
  downloadsNotice: string;
  timestamp: number;
}
