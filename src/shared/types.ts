// ============================================================================
// BrowseNest Shared Protocol & Domain Types (Strict Main <-> Renderer Contract)
// ============================================================================

export type VaultAuthMode = 'master_password' | 'os_credential';

export type ProfileLifecycleState =
  | 'sealed'
  | 'unsealing'
  | 'running'
  | 'sealing'
  | 'error';

export type OSPlatformPreset = 'win11' | 'win10' | 'macos' | 'linux';

export type WebRtcPolicy = 'disable_non_proxied_udp' | 'disable_completely';

export type ConnectionMode = 'direct' | 'saved_proxy' | 'custom_proxy';

export type ProxyProtocol = 'socks5' | 'http' | 'https';

export type StartPageMode = 'shield_dashboard' | 'blank' | 'custom';

export interface ProxyEndpoint {
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  password?: string;
}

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

export interface FingerprintConfig {
  /** 64-bit deterministic hex seed (16 hex chars), e.g. "8f2a99c14b70e31d" */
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
}

export interface NetworkShieldConfig {
  mode: ConnectionMode;
  savedProxyId?: string;
  customProxy?: ProxyEndpoint;
  /** Automatically align browser Timezone, Locale & Accept-Language with exit IP */
  autoGeoSync: boolean;
  manualTimezone: string;
  manualLanguages: string[];
  /** Fail-Closed Kill Switch: refuse launch & drop sockets if proxy fails */
  failClosedKillSwitch: boolean;
  webrtcPolicy: WebRtcPolicy;
  dohEndpoint: string;
}

export interface PrivacyProfile {
  id: string;
  name: string;
  icon: string;
  accentColor: 'emerald' | 'cyan' | 'indigo' | 'amber' | 'rose';
  groupId: string;
  encryptedNotes: string;
  startPageMode: StartPageMode;
  customStartUrl: string;
  fingerprint: FingerprintConfig;
  network: NetworkShieldConfig;
  /** Hex-encoded 256-bit File Encryption Key unique to this profile's .bnvault */
  profileFekHex: string;
  vaultSizeBytes: number;
  createdAt: number;
  lastUsedAt?: number;
}

export interface ProfileGroup {
  id: string;
  name: string;
  icon: string;
}

export interface KernelMetadata {
  configuredPath: string;
  detectedType: 'fingerprint-chromium' | 'ungoogled-chromium' | 'chromium-compatible' | 'none';
  version: string;
  sha256: string;
  verifiedAt: number;
}

export interface SecuritySettings {
  autoLockMinutes: number;
  lockOnMinimize: boolean;
  defaultDohEndpoint: string;
  verifyKernelHashBeforeLaunch: boolean;
  kernel: KernelMetadata;
}

export interface CrashResidualItem {
  runId: string;
  profileId: string;
  profileName: string;
  isBurner: boolean;
  detectedAt: number;
  runtimeDir: string;
}

export interface ActiveSessionRuntime {
  runId: string;
  profileId: string;
  profileName: string;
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
  cooldownRemainingMs: number;
  hostPlatform: NodeJS.Platform;
  crashResiduals: CrashResidualItem[];
  kernelReady: boolean;
  kernelSummary?: {
    type: KernelMetadata['detectedType'];
    version: string;
    path: string;
    sha256Short: string;
  };
}

export interface DetectedBrowserCandidate {
  name: string;
  path: string;
  type: KernelMetadata['detectedType'];
}

export interface KernelDownloadProgress {
  stage: 'resolving' | 'downloading' | 'verifying' | 'extracting' | 'ready' | 'error';
  percent: number;
  downloadedBytes: number;
  totalBytes: number;
  message: string;
}
