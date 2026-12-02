import type {
  NetworkShieldConfig,
  NetworkShieldConfigInput,
  PrivacyProfile,
  ProxyEndpoint,
  ProxyEndpointInput,
  PublicNetworkShieldConfig,
  PublicPrivacyProfile,
  PublicProxyEndpoint,
  PublicSavedProxyNode,
  PublicVaultView,
  SavedProxyNode,
} from '../../src/shared/types.ts';
import type { DecryptedVaultPayload } from './vaultManager.ts';

// ============================================================================
// BrowseNest Strict Main -> Renderer Secret Redaction Boundary (Addresses P1)
// Ensures `profileFekHex` (256-bit File Encryption Keys) and plaintext proxy
// `password` secrets NEVER cross IPC into the Renderer process!
// ============================================================================

export function toPublicProxyEndpoint(ep: ProxyEndpoint): PublicProxyEndpoint {
  return {
    protocol: ep.protocol,
    host: ep.host,
    port: ep.port,
    username: ep.username,
    hasPassword: Boolean(ep.password && ep.password.length > 0),
  };
}

export function toPublicSavedProxyNode(node: SavedProxyNode): PublicSavedProxyNode {
  return {
    id: node.id,
    name: node.name,
    protocol: node.protocol,
    host: node.host,
    port: node.port,
    username: node.username,
    hasPassword: Boolean(node.password && node.password.length > 0),
    lastTestedAt: node.lastTestedAt,
    lastExitIp: node.lastExitIp,
    lastCountry: node.lastCountry,
    lastCity: node.lastCity,
    lastTimezone: node.lastTimezone,
    lastLanguage: node.lastLanguage,
    lastLatencyMs: node.lastLatencyMs,
    healthy: node.healthy,
  };
}

export function toPublicNetworkShieldConfig(
  net: NetworkShieldConfig,
): PublicNetworkShieldConfig {
  return {
    mode: net.mode,
    savedProxyId: net.savedProxyId,
    customProxy: net.customProxy ? toPublicProxyEndpoint(net.customProxy) : undefined,
    autoGeoSync: net.autoGeoSync,
    manualTimezone: net.manualTimezone,
    manualLanguages: [...net.manualLanguages],
    failClosedKillSwitch: net.failClosedKillSwitch,
    webrtcPolicy: net.webrtcPolicy,
    dohEndpoint: net.dohEndpoint,
  };
}

export function toPublicPrivacyProfile(prof: PrivacyProfile): PublicPrivacyProfile {
  return {
    id: prof.id,
    name: prof.name,
    engine: prof.engine || 'chromium',
    icon: prof.icon,
    accentColor: prof.accentColor,
    groupId: prof.groupId,
    encryptedNotes: prof.encryptedNotes,
    startPageMode: prof.startPageMode,
    customStartUrl: prof.customStartUrl,
    fingerprint: structuredClone(prof.fingerprint),
    network: toPublicNetworkShieldConfig(prof.network),
    vaultSizeBytes: prof.vaultSizeBytes,
    createdAt: prof.createdAt,
    lastUsedAt: prof.lastUsedAt,
  };
}

export function toPublicVaultView(vault: DecryptedVaultPayload): PublicVaultView {
  return {
    schemaVersion: 1,
    profiles: vault.profiles.map(toPublicPrivacyProfile),
    proxies: vault.proxies.map(toPublicSavedProxyNode),
    groups: structuredClone(vault.groups),
    settings: structuredClone(vault.settings),
  };
}

/**
 * Merges incoming Renderer proxy input with optional existing secret in Main process
 * so editing a proxy's name/port never requires sending the password to Renderer.
 */
export function mergeProxyEndpointSecret(
  input: ProxyEndpointInput,
  existing?: ProxyEndpoint,
): ProxyEndpoint {
  let resolvedPassword: string | undefined;
  if (typeof input.password === 'string' && input.password.length > 0) {
    resolvedPassword = input.password;
  } else if (input.keepExistingPassword && existing?.password) {
    resolvedPassword = existing.password;
  } else {
    resolvedPassword = undefined;
  }

  return {
    protocol: input.protocol,
    host: input.host.trim(),
    port: input.port,
    username: input.username?.trim() || undefined,
    password: resolvedPassword,
  };
}

export function mergeNetworkConfigInput(
  input: NetworkShieldConfigInput,
  existing?: NetworkShieldConfig,
): NetworkShieldConfig {
  return {
    mode: input.mode,
    savedProxyId: input.savedProxyId,
    customProxy: input.customProxy
      ? mergeProxyEndpointSecret(input.customProxy, existing?.customProxy)
      : undefined,
    autoGeoSync: input.autoGeoSync,
    manualTimezone: input.manualTimezone,
    manualLanguages: [...input.manualLanguages],
    failClosedKillSwitch: input.failClosedKillSwitch,
    webrtcPolicy: input.webrtcPolicy,
    dohEndpoint: input.dohEndpoint,
  };
}
