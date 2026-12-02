import fs from 'node:fs';
import path from 'node:path';
import type {
  KernelDetectedType,
  PrivacyProfile,
} from '../../src/shared/types.ts';

// ============================================================================
// BrowseNest Firefox / Camoufox / LibreWolf Profile Isolation & Hardening Engine
// Implements full Firefox lifecycle:
//   - Hardened `user.js` preferences (Total Cookie Protection dFPI, FPP
//     fingerprinting protection, Sec-GPC, URL tracking parameter stripping,
//     WebRTC non-proxied UDP blocking, Remote DNS over local proxy bridge, DoH)
//   - Preserves Firefox Safe Browsing malware/phishing defenses while disabling
//     all Mozilla background telemetry, studies, and ping uploads
//   - Native Camoufox `CAMOU_CONFIG_1` C++ fingerprint configuration support
//   - Spawns with `-profile <dir> -no-remote -new-instance` for strict PID &
//     storage isolation (`cookies.sqlite`, `webappsstore.sqlite`, `storage/default`)
// ============================================================================

export interface FirefoxLaunchBuildOptions {
  profile: PrivacyProfile;
  userDataDir: string;
  localProxyPort?: number;
  timezone: string;
  languages: string[];
  detectedType: KernelDetectedType;
  startUrl: string;
  latitude?: number;
  longitude?: number;
}

function prefLine(key: string, val: string | number | boolean): string {
  return `user_pref(${JSON.stringify(key)}, ${JSON.stringify(val)});`;
}

export async function writeHardenedFirefoxProfile(
  opts: FirefoxLaunchBuildOptions,
): Promise<void> {
  await fs.promises.mkdir(opts.userDataDir, { recursive: true, mode: 0o700 });
  const fp = opts.profile.fingerprint;
  const netCfg = opts.profile.network;

  // Ensure User-Agent is authentic Gecko/Firefox (if user migrated a profile from Chromium,
  // auto-normalize UA to Gecko so Firefox never leaks a self-contradictory Chrome UA!)
  const effectiveUa = /Firefox\/\d+/i.test(fp.userAgent)
    ? fp.userAgent
    : `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:135.0) Gecko/20100101 Firefox/135.0`;

  const lines: string[] = [
    '// BrowseNest Auto-Generated Hardened Firefox Profile Configuration',
    prefLine('browser.shell.checkDefaultBrowser', false),
    prefLine('browser.startup.homepage_override.mstone', 'ignore'),
    prefLine('browser.aboutwelcome.enabled', false),
    prefLine('datareporting.policy.dataSubmissionEnabled', false),
    prefLine('datareporting.healthreport.uploadEnabled', false),
    prefLine('toolkit.telemetry.enabled', false),
    prefLine('toolkit.telemetry.unified', false),
    prefLine('toolkit.telemetry.archive.enabled', false),
    prefLine('app.shield.optoutstudies.enabled', false),
    prefLine('app.normandy.enabled', false),
    prefLine('browser.ping-centre.telemetry', false),
    prefLine('browser.newtabpage.activity-stream.feeds.telemetry', false),
    prefLine('browser.newtabpage.activity-stream.telemetry', false),
    prefLine('beacon.enabled', false),
    prefLine('dom.battery.enabled', !fp.blockBatteryAndDeviceApis),

    // Preserve Safe Browsing Malware & Phishing Protection (Security by Default!)
    prefLine('browser.safebrowsing.malware.enabled', true),
    prefLine('browser.safebrowsing.phishing.enabled', true),
    // Disable sending binary download URLs/hashes to remote telemetry servers
    prefLine('browser.safebrowsing.downloads.remote.enabled', false),

    // Total Cookie Protection (dFPI = 5) & Enhanced Tracking Protection
    prefLine('network.cookie.cookieBehavior', 5),
    prefLine('privacy.trackingprotection.enabled', fp.blockTrackers),
    prefLine('privacy.trackingprotection.socialtracking.enabled', fp.blockTrackers),
    prefLine('privacy.trackingprotection.cryptomining.enabled', true),
    prefLine('privacy.trackingprotection.fingerprinting.enabled', true),

    // Granular Fingerprinting Protection (FPP)
    prefLine('privacy.fingerprintingProtection', fp.canvasNoise || fp.audioNoise),

    // Statutory Global Privacy Control (Sec-GPC: 1) & Do-Not-Track
    prefLine('privacy.globalprivacycontrol.enabled', fp.sendGlobalPrivacyControl),
    prefLine('privacy.donottrackheader.enabled', fp.sendGlobalPrivacyControl),

    // URL Tracking Query Parameter Stripping
    prefLine('privacy.query_stripping.enabled', fp.stripTrackingParams),
    prefLine('privacy.query_stripping.enabled.pbmode', fp.stripTrackingParams),

    // Hardware, Locale & User-Agent Alignment
    prefLine('dom.maxHardwareConcurrency', fp.hardwareConcurrency),
    prefLine('general.useragent.override', effectiveUa),
    prefLine('intl.accept_languages', opts.languages.join(', ')),

    // WebRTC IP Leak Prevention
    prefLine('media.peerconnection.ice.default_address_only', true),
    prefLine('media.peerconnection.ice.no_host', true),
    prefLine('media.peerconnection.ice.proxy_only_if_behind_proxy', true),
    ...(netCfg.webrtcPolicy === 'disable_completely'
      ? [prefLine('media.peerconnection.enabled', false)]
      : [prefLine('media.peerconnection.enabled', true)]),

    // Encrypted DNS-over-HTTPS (TRR)
    prefLine('network.trr.mode', opts.localProxyPort ? 0 : 2),
    prefLine('network.trr.uri', netCfg.dohEndpoint || 'https://dns.quad9.net/dns-query'),
    prefLine('network.dns.disablePrefetch', true),
    prefLine('network.dns.disablePrefetchFromHTTPS', true),
    prefLine('network.predictor.enabled', false),
  ];

  if (opts.localProxyPort) {
    lines.push(
      prefLine('network.proxy.type', 1),
      prefLine('network.proxy.http', '127.0.0.1'),
      prefLine('network.proxy.http_port', opts.localProxyPort),
      prefLine('network.proxy.ssl', '127.0.0.1'),
      prefLine('network.proxy.ssl_port', opts.localProxyPort),
      prefLine('network.proxy.socks_remote_dns', true),
      prefLine('network.proxy.no_proxies_on', '127.0.0.1, localhost'),
    );
  } else {
    lines.push(prefLine('network.proxy.type', 0));
  }

  await fs.promises.writeFile(
    path.join(opts.userDataDir, 'user.js'),
    `${lines.join('\n')}\n`,
    { mode: 0o600 },
  );
}

export function buildFirefoxLaunchSpec(opts: FirefoxLaunchBuildOptions): {
  args: string[];
  extraEnv: Record<string, string>;
} {
  const fp = opts.profile.fingerprint;
  const args = [
    '-profile',
    opts.userDataDir,
    '-no-remote',
    '-new-instance',
    opts.startUrl,
  ];

  const extraEnv: Record<string, string> = {
    TZ: opts.timezone,
    MOZ_CRASHREPORTER_DISABLE: '1',
    MOZ_DISABLE_AUTO_SAFE_MODE: '1',
    MOZ_NO_REMOTE: '1',
  };

  // Native C++ fingerprint config supported by open-source Camoufox anti-detect engine
  if (opts.detectedType === 'camoufox') {
    const camouConfig: Record<string, unknown> = {
      'navigator.userAgent': fp.userAgent,
      'navigator.platform': fp.platform,
      'navigator.hardwareConcurrency': fp.hardwareConcurrency,
      'screen.width': fp.screenWidth,
      'screen.height': fp.screenHeight,
      'webgl:vendor': fp.webglVendor,
      'webgl:renderer': fp.webglRenderer,
      timezone: opts.timezone,
      'locale:language': opts.languages[0]?.split('-')[0] || 'en',
    };
    if (typeof opts.latitude === 'number' && typeof opts.longitude === 'number') {
      camouConfig['geolocation:latitude'] = opts.latitude;
      camouConfig['geolocation:longitude'] = opts.longitude;
    }
    extraEnv.CAMOU_CONFIG_1 = JSON.stringify(camouConfig);
  }

  return { args, extraEnv };
}
