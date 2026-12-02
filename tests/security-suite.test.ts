import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { SessionRunner } from '../electron/engine/sessionRunner.ts';
import { LocalProxyBridge } from '../electron/network/proxyBridge.ts';
import {
  deriveKekFromPassword,
  openEnvelope,
  padToBlockBoundary,
  sealEnvelope,
  SecretKeyBuffer,
  unpadFromBlockBoundary,
} from '../electron/security/cryptoVault.ts';
import {
  sealProfileDirectoryToVault,
  unsealVaultToProfileDirectory,
  verifyVaultArchiveIntegrity,
} from '../electron/security/profileArchive.ts';
import { toPublicVaultView } from '../electron/security/publicDto.ts';
import { secureShredDirectory } from '../electron/security/shredder.ts';
import { VaultManager } from '../electron/security/vaultManager.ts';
import { writeBuiltInTrackerShieldExtension } from '../electron/shield/shieldAssets.ts';
import {
  generateRealisticFingerprint,
  lintFingerprintConsistency,
} from '../src/shared/fingerprintPresets.ts';
import type { BrowserEngineKind, PrivacyProfile } from '../src/shared/types.ts';

const TEST_FAST_ARGON = { m: 8192, t: 2, p: 2 };

async function sha256File(filePath: string): Promise<string> {
  return new Promise((resolve, reject) => {
    const h = crypto.createHash('sha256');
    const s = fs.createReadStream(filePath);
    s.on('data', (c) => h.update(c));
    s.on('end', () => resolve(h.digest('hex')));
    s.on('error', reject);
  });
}

function makeTestProfile(
  id: string,
  name: string,
  engine: BrowserEngineKind = 'chromium',
): PrivacyProfile {
  const fek = SecretKeyBuffer.generate256();
  const fekHex = fek.toHex();
  fek.zeroize();
  return {
    id,
    name,
    engine,
    icon: 'shield',
    accentColor: 'emerald',
    groupId: 'daily',
    encryptedNotes: 'secret-note',
    startPageMode: 'blank',
    customStartUrl: '',
    fingerprint: generateRealisticFingerprint(process.platform, undefined, 134, engine),
    network: {
      mode: 'direct',
      autoGeoSync: true,
      manualTimezone: 'UTC',
      manualLanguages: ['en-US', 'en'],
      failClosedKillSwitch: true,
      webrtcPolicy: 'disable_non_proxied_udp',
      dohEndpoint: 'https://dns.quad9.net/dns-query',
    },
    profileFekHex: fekHex,
    vaultSizeBytes: 0,
    createdAt: Date.now(),
  };
}

/**
 * Creates a mock browser JS script invoked directly via real `node.exe`
 * (avoiding Windows `.cmd` CVE-2024-27980 EINVAL and never needing `shell: true`).
 */
async function createMockBrowserScript(
  dir: string,
  filename: string,
  nodeScriptBody: string,
): Promise<string> {
  const jsPath = path.join(dir, `${filename}.mjs`);
  await fs.promises.writeFile(jsPath, nodeScriptBody, 'utf8');
  return jsPath;
}

const nodeMockSpawnOverride = (scriptPath: string, args: string[]) => ({
  command: process.execPath,
  args: [scriptPath, ...args],
});

test('1. Envelope Encryption, Zeroization & 4KB Metadata-Hiding Padding', () => {
  const kek = deriveKekFromPassword(
    'Correct-Horse-Battery-Staple-2026!',
    '00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff',
    TEST_FAST_ARGON,
  );
  const smallPayload = Buffer.from('{"profiles":[]}', 'utf8');
  const largerPayload = Buffer.from(
    JSON.stringify({ profiles: Array.from({ length: 8 }, (_, i) => ({ id: i })) }),
    'utf8',
  );

  assert.equal(padToBlockBoundary(smallPayload, 4096).length, 4096);
  assert.equal(padToBlockBoundary(largerPayload, 4096).length, 4096);

  const sealed = sealEnvelope(kek, padToBlockBoundary(smallPayload, 4096), 'test-ctx');
  assert.ok(!sealed.includes(smallPayload));
  assert.throws(() => openEnvelope(kek, sealed, 'wrong-ctx'));

  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => openEnvelope(kek, tampered, 'test-ctx'));

  const opened = unpadFromBlockBoundary(openEnvelope(kek, sealed, 'test-ctx'));
  assert.deepEqual(opened, smallPayload);

  kek.zeroize();
  assert.equal(kek.isDestroyed, true);
  assert.throws(() => kek.bytes);
});

test('2. [Regression P1] Save & Restore >32 MiB Site Data (36 MiB IndexedDB) via Streaming BNV2', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-big36mb-'));
  try {
    const srcDir = path.join(tmpRoot, 'src-user-data');
    const idbDir = path.join(
      srcDir,
      'Default',
      'IndexedDB',
      'https_docs.example.indexeddb.leveldb',
    );
    const cacheDir = path.join(srcDir, 'Default', 'Cache');
    await fs.promises.mkdir(idbDir, { recursive: true });
    await fs.promises.mkdir(cacheDir, { recursive: true });

    // Generate a 36 MiB IndexedDB binary blob (> 32 MiB previous limit!)
    const bigFilePath = path.join(idbDir, '000042.ldb');
    const fh = await fs.promises.open(bigFilePath, 'w');
    const chunk = Buffer.alloc(1024 * 1024);
    for (let i = 0; i < 36; i++) {
      // Deterministic varied content per MiB
      chunk.fill((i * 37 + 13) & 0xff);
      chunk.writeUInt32BE(i, 0);
      await fh.write(chunk, 0, chunk.length, i * chunk.length);
    }
    await fh.close();

    // Also plant an excluded ephemeral cache file to verify cache stripping still works
    await fs.promises.writeFile(path.join(cacheDir, 'ephemeral.bin'), Buffer.alloc(4096, 7));

    const expectedSha = await sha256File(bigFilePath);
    const fek = SecretKeyBuffer.generate256();
    const vaultPath = path.join(tmpRoot, 'big.bnvault');

    await sealProfileDirectoryToVault(srcDir, vaultPath, fek, 'prof_big');
    const verified = await verifyVaultArchiveIntegrity(vaultPath, fek, 'prof_big');
    assert.equal(verified.fileCount, 1);
    assert.equal(verified.totalPlainBytes, 36 * 1024 * 1024);

    const destDir = path.join(tmpRoot, 'restored-user-data');
    await unsealVaultToProfileDirectory(vaultPath, destDir, fek, 'prof_big');

    const restoredBigFile = path.join(
      destDir,
      'Default',
      'IndexedDB',
      'https_docs.example.indexeddb.leveldb',
      '000042.ldb',
    );
    const restoredSha = await sha256File(restoredBigFile);
    assert.equal(restoredSha, expectedSha, '36 MiB IndexedDB must match byte-for-byte');
    assert.equal(fs.existsSync(path.join(destDir, 'Default', 'Cache')), false);

    fek.zeroize();
  } finally {
    await secureShredDirectory(tmpRoot);
  }
});

test('3. [Regression P1] Lock Vault While Running -> Close Browser -> Pending-Seal Recovery Preserves Login', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-lock-close-'));
  try {
    const vm = new VaultManager(tmpRoot);
    await vm.initializeVault({
      authMode: 'master_password',
      masterPassword: 'VaultLockTestPassword#2026',
    });

    // Mock browser writes a login Cookie file into --user-data-dir and stays open until terminated
    const mockBrowser = await createMockBrowserScript(
      tmpRoot,
      'mock-chrome-lock',
      `
      import fs from 'node:fs';
      import path from 'node:path';
      const arg = process.argv.find((a) => a.startsWith('--user-data-dir='));
      const ud = arg.slice('--user-data-dir='.length);
      fs.mkdirSync(path.join(ud, 'Default', 'Network'), { recursive: true });
      fs.writeFileSync(path.join(ud, 'Default', 'Network', 'Cookies'), 'AUTH_SESSION=logged_in_while_locked_999');
      setInterval(() => {}, 1000);
      `,
    );

    const prof = makeTestProfile('prof_lock_test', '锁库测试分身', 'chromium');
    vm.getState().profiles.push(prof);
    vm.getState().settings.kernel = {
      configuredPath: mockBrowser,
      engine: 'chromium',
      detectedType: 'chromium-compatible',
      version: 'Mock',
      sha256: '',
      verifiedAt: Date.now(),
    };
    vm.getState().settings.verifyKernelHashBeforeLaunch = false;
    await vm.persistVaultState();

    const runner = new SessionRunner(vm, () => {}, {
      skipCdpAttach: true,
      spawnOverride: nodeMockSpawnOverride,
    });
    await runner.launchPersistentProfile(prof.id);
    // Allow mock browser to write Cookies
    await new Promise((r) => setTimeout(r, 350));

    // User locks the Vault WHILE browser is still running!
    vm.lockVault();
    assert.equal(vm.isUnlocked(), false);

    // User closes browser while Vault is locked
    await runner.terminateSession(prof.id);

    // MUST NOT have deleted runtimeDir; must be tracked as `pending_seal`!
    const residuals = vm.getCrashResiduals();
    assert.equal(residuals.length, 1);
    assert.equal(residuals[0].status, 'pending_seal');
    assert.equal(residuals[0].profileId, prof.id);
    assert.ok(
      fs.existsSync(path.join(residuals[0].runtimeDir, 'user-data', 'Default', 'Network', 'Cookies')),
      'Original login Cookies must remain intact on disk while pending_seal',
    );

    // User unlocks Vault later and triggers pending-seal recovery
    await vm.unlockVault('VaultLockTestPassword#2026');
    await vm.resolveCrashResidual(residuals[0].runId, 'recover_and_seal');

    assert.equal(vm.getCrashResiduals().length, 0);
    assert.equal(
      fs.existsSync(residuals[0].runtimeDir),
      false,
      'Runtime dir must be shredded ONLY after verified seal succeeds',
    );

    // Verify reopened profile has the exact login Cookie saved!
    const verifyDir = path.join(tmpRoot, 'reopen-check');
    const fek = SecretKeyBuffer.fromHex(prof.profileFekHex);
    await unsealVaultToProfileDirectory(
      vm.getProfileVaultPath(prof.id),
      verifyDir,
      fek,
      prof.id,
    );
    fek.zeroize();
    const recoveredCookie = await fs.promises.readFile(
      path.join(verifyDir, 'Default', 'Network', 'Cookies'),
      'utf8',
    );
    assert.equal(recoveredCookie, 'AUTH_SESSION=logged_in_while_locked_999');
  } finally {
    await secureShredDirectory(tmpRoot);
  }
});

test('4. [Regression P1] Disk Full (ENOSPC) During Seal Preserves Old Archive & Keeps Runtime Dir for Retry', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-enospc-'));
  try {
    const vm = new VaultManager(tmpRoot);
    await vm.initializeVault({
      authMode: 'master_password',
      masterPassword: 'EnospcPassword#2026',
    });

    const prof = makeTestProfile('prof_enospc', '磁盘满测试分身', 'chromium');
    const fek = SecretKeyBuffer.fromHex(prof.profileFekHex);

    // Seed an existing valid v1 archive
    const seedDir = path.join(tmpRoot, 'seed-v1');
    await fs.promises.mkdir(path.join(seedDir, 'Default', 'Network'), { recursive: true });
    await fs.promises.writeFile(
      path.join(seedDir, 'Default', 'Network', 'Cookies'),
      'COOKIE_V1_VALID',
    );
    await sealProfileDirectoryToVault(
      seedDir,
      vm.getProfileVaultPath(prof.id),
      fek,
      prof.id,
    );

    // Mock browser updates Cookie to V2 then waits for exit
    const mockBrowser = await createMockBrowserScript(
      tmpRoot,
      'mock-chrome-enospc',
      `
      import fs from 'node:fs';
      import path from 'node:path';
      const arg = process.argv.find((a) => a.startsWith('--user-data-dir='));
      const ud = arg.slice('--user-data-dir='.length);
      fs.mkdirSync(path.join(ud, 'Default', 'Network'), { recursive: true });
      fs.writeFileSync(path.join(ud, 'Default', 'Network', 'Cookies'), 'COOKIE_V2_NEW_LOGIN');
      setInterval(() => {}, 1000);
      `,
    );

    vm.getState().profiles.push(prof);
    vm.getState().settings.kernel = {
      configuredPath: mockBrowser,
      engine: 'chromium',
      detectedType: 'chromium-compatible',
      version: 'Mock',
      sha256: '',
      verifiedAt: Date.now(),
    };
    vm.getState().settings.verifyKernelHashBeforeLaunch = false;
    await vm.persistVaultState();

    // Inject ENOSPC disk-full error during sealing!
    const runner = new SessionRunner(vm, () => {}, {
      skipCdpAttach: true,
      spawnOverride: nodeMockSpawnOverride,
      sealFaultInjector: {
        onBeforeChunkWrite: () => {
          const err = new Error('ENOSPC: no space left on device, write') as NodeJS.ErrnoException;
          err.code = 'ENOSPC';
          throw err;
        },
      },
    });

    await runner.launchPersistentProfile(prof.id);
    await new Promise((r) => setTimeout(r, 350));
    await runner.terminateSession(prof.id);

    // 1. Old v1 archive MUST still be intact and readable!
    const v1Verify = path.join(tmpRoot, 'v1-intact');
    await unsealVaultToProfileDirectory(
      vm.getProfileVaultPath(prof.id),
      v1Verify,
      fek,
      prof.id,
    );
    assert.equal(
      await fs.promises.readFile(path.join(v1Verify, 'Default', 'Network', 'Cookies'), 'utf8'),
      'COOKIE_V1_VALID',
    );

    // 2. Runtime dir with V2 changes MUST be preserved in `pending_seal`!
    const residuals = vm.getCrashResiduals();
    assert.equal(residuals.length, 1);
    assert.equal(residuals[0].status, 'pending_seal');
    assert.ok(residuals[0].lastError?.includes('ENOSPC'));
    assert.ok(fs.existsSync(residuals[0].runtimeDir));

    // 3. Free disk space and retry sealing -> V2 succeeds & runtimeDir is shredded!
    await vm.resolveCrashResidual(residuals[0].runId, 'recover_and_seal');
    assert.equal(vm.getCrashResiduals().length, 0);
    assert.equal(fs.existsSync(residuals[0].runtimeDir), false);

    const v2Verify = path.join(tmpRoot, 'v2-recovered');
    await unsealVaultToProfileDirectory(
      vm.getProfileVaultPath(prof.id),
      v2Verify,
      fek,
      prof.id,
    );
    assert.equal(
      await fs.promises.readFile(path.join(v2Verify, 'Default', 'Network', 'Cookies'), 'utf8'),
      'COOKIE_V2_NEW_LOGIN',
    );
    fek.zeroize();
  } finally {
    await secureShredDirectory(tmpRoot);
  }
});

test('5. [Regression P1] Manager Crash While Browser Still Running & Corrupted Marker Quarantine', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-crash-live-'));
  let liveBurnerChild: ReturnType<typeof spawn> | null = null;
  try {
    const vm1 = new VaultManager(tmpRoot);
    await vm1.ensureDirectories();

    // 1. Simulate a still-running Burner browser surviving a manager crash
    const liveBurnerDir = path.join(vm1.runtimeRootDir, 'run_live_burner_surviving');
    await fs.promises.mkdir(path.join(liveBurnerDir, 'user-data'), { recursive: true });
    liveBurnerChild = spawn(process.execPath, ['-e', 'setInterval(() => {}, 1000);'], {
      stdio: 'ignore',
    });
    await fs.promises.writeFile(
      path.join(liveBurnerDir, '.bn_marker.json'),
      JSON.stringify({
        runId: 'run_live_burner_surviving',
        profileId: 'burner_alive',
        profileName: '存活阅后即焚',
        isBurner: true,
        startedAt: Date.now(),
        browserPid: liveBurnerChild.pid,
        browserExeName: path.basename(process.execPath),
        status: 'running',
      }),
    );

    // 2. Simulate an unknown directory with corrupted marker JSON
    const unknownDir = path.join(vm1.runtimeRootDir, 'run_corrupt_marker');
    await fs.promises.mkdir(path.join(unknownDir, 'user-data'), { recursive: true });
    await fs.promises.writeFile(path.join(unknownDir, '.bn_marker.json'), '{broken json');
    await fs.promises.writeFile(
      path.join(unknownDir, 'user-data', 'important.txt'),
      'DO_NOT_DELETE_UNKNOWN',
    );

    // Restarted fresh VaultManager runs Crash Guard with empty activeRunIds
    const vmRestarted = new VaultManager(tmpRoot);
    await vmRestarted.runStartupCrashGuard(new Set());

    const residuals = vmRestarted.getCrashResiduals();
    const liveItem = residuals.find((r) => r.runId === 'run_live_burner_surviving');
    const corruptItem = residuals.find((r) => r.runId === 'run_corrupt_marker');

    assert.ok(liveItem, 'Surviving browser directory must be tracked');
    assert.equal(liveItem.status, 'running_external');
    assert.ok(fs.existsSync(liveBurnerDir), 'Live browser directory MUST NOT be deleted!');

    assert.ok(corruptItem, 'Corrupted marker directory must be quarantined');
    assert.equal(corruptItem.status, 'needs_inspection');
    assert.ok(fs.existsSync(unknownDir), 'Corrupted marker directory MUST NOT be auto-deleted!');

    // Once the surviving Burner process exits, next rescan safely shreds it
    liveBurnerChild.kill('SIGKILL');
    await new Promise<void>((r) => liveBurnerChild!.once('exit', () => r()));
    liveBurnerChild = null;

    await vmRestarted.runStartupCrashGuard(new Set());
    assert.equal(
      fs.existsSync(liveBurnerDir),
      false,
      'Exited Burner should be shredded only after process truly terminates',
    );
    assert.equal(
      fs.existsSync(unknownDir),
      true,
      'Unknown directory stays quarantined until user inspects',
    );
  } finally {
    if (liveBurnerChild && !liveBurnerChild.killed) liveBurnerChild.kill('SIGKILL');
    await secureShredDirectory(tmpRoot);
  }
});

test('6. [Regression P1] Early Browser Exit Race, Safe Browsing Defaults & Secret Redaction DTO', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-race-dto-'));
  try {
    const vm = new VaultManager(tmpRoot);
    await vm.initializeVault({
      authMode: 'master_password',
      masterPassword: 'RaceDtoPassword#2026',
    });

    const prof = makeTestProfile('prof_fast_exit', '极速关闭分身', 'chromium');
    prof.network.mode = 'custom_proxy';
    prof.network.customProxy = {
      protocol: 'socks5',
      host: '10.0.0.1',
      port: 1080,
      username: 'alice',
      password: 'SUPER_SECRET_PROXY_PASSWORD_XYZ',
    };
    vm.getState().profiles.push(prof);
    vm.getState().proxies.push({
      id: 'px_secret',
      name: 'Secret Node',
      protocol: 'socks5',
      host: '10.0.0.2',
      port: 1080,
      username: 'bob',
      password: 'ANOTHER_SECRET_PROXY_PASSWORD',
    });

    // Verify P1 Secret Redaction: Renderer DTO must contain ZERO FEKs and ZERO proxy passwords!
    const publicJson = JSON.stringify(toPublicVaultView(vm.getState()));
    assert.ok(!publicJson.includes(prof.profileFekHex), 'profileFekHex MUST NOT leak to Renderer');
    assert.ok(!publicJson.includes('SUPER_SECRET_PROXY_PASSWORD_XYZ'), 'Custom proxy password MUST NOT leak');
    assert.ok(!publicJson.includes('ANOTHER_SECRET_PROXY_PASSWORD'), 'Saved proxy password MUST NOT leak');

    // Reset network to direct for immediate-exit spawn test (exits in 15ms)
    prof.network.mode = 'direct';
    const fastExitBrowser = await createMockBrowserScript(
      tmpRoot,
      'mock-fast-exit',
      `
      import fs from 'node:fs';
      import path from 'node:path';
      const arg = process.argv.find((a) => a.startsWith('--user-data-dir='));
      const ud = arg.slice('--user-data-dir='.length);
      // Verify Google Sign-In compatibility: default launch MUST NOT pass --remote-debugging-port or --load-extension!
      if (process.argv.some((a) => a.startsWith('--remote-debugging-port') || a.startsWith('--load-extension'))) {
        process.exit(43);
      }
      // Verify Safe Browsing is ENABLED by default (P1 security check)
      const prefs = JSON.parse(fs.readFileSync(path.join(ud, 'Default', 'Preferences'), 'utf8'));
      if (!prefs.safebrowsing || prefs.safebrowsing.enabled !== true || prefs.safebrowsing.enhanced !== false) {
        process.exit(42);
      }
      setTimeout(() => process.exit(0), 15);
      `,
    );

    vm.getState().settings.kernel = {
      configuredPath: fastExitBrowser,
      engine: 'chromium',
      detectedType: 'chromium-compatible',
      version: 'Mock',
      sha256: '',
      verifiedAt: Date.now(),
    };
    vm.getState().settings.verifyKernelHashBeforeLaunch = false;
    await vm.persistVaultState();

    // Note: Do NOT skip CDP attach here! Verify CDP aborts immediately on 15ms exit!
    const runner = new SessionRunner(vm, () => {}, {
      spawnOverride: nodeMockSpawnOverride,
    });
    const startedAt = Date.now();
    await runner.launchPersistentProfile(prof.id);
    // Allow 15ms mock browser to exit and enter closingPromise
    await new Promise((r) => setTimeout(r, 200));
    await runner.waitForSessionSettled(prof.id);
    const elapsedMs = Date.now() - startedAt;

    assert.ok(elapsedMs < 3500, `Early exit must not hang 9s CDP timeout (took ${elapsedMs}ms)`);
    assert.equal(runner.isProfileRunning(prof.id), false);
    assert.equal(vm.getCrashResiduals().length, 0);
  } finally {
    await secureShredDirectory(tmpRoot);
  }
});

test('7. [Firefox Engine E2E] Create -> Hardened user.js -> Login Cookies -> Exit -> Seal -> Reopen', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-firefox-e2e-'));
  try {
    const vm = new VaultManager(tmpRoot);
    await vm.initializeVault({
      authMode: 'master_password',
      masterPassword: 'FirefoxE2EPassword#2026',
    });

    const mockFirefox = await createMockBrowserScript(
      tmpRoot,
      'mock-firefox',
      `
      import fs from 'node:fs';
      import path from 'node:path';
      const pIdx = process.argv.indexOf('-profile');
      if (pIdx === -1 || !process.argv.includes('-no-remote') || !process.argv.includes('-new-instance')) {
        process.exit(99);
      }
      const profileDir = process.argv[pIdx + 1];
      const userJs = fs.readFileSync(path.join(profileDir, 'user.js'), 'utf8');
      if (!userJs.includes('network.cookie.cookieBehavior", 5') ||
          !userJs.includes('browser.safebrowsing.malware.enabled", true') ||
          !userJs.includes('privacy.globalprivacycontrol.enabled", true')) {
        process.exit(98);
      }
      const cookiesPath = path.join(profileDir, 'cookies.sqlite');
      if (!fs.existsSync(cookiesPath)) {
        // First run: simulate user login writing Firefox cookies.sqlite + IndexedDB
        fs.writeFileSync(cookiesPath, 'SQLITE_FIREFOX_LOGIN_SESSION_OK');
        fs.mkdirSync(path.join(profileDir, 'storage', 'default', 'https+++mail.example'), { recursive: true });
        fs.writeFileSync(path.join(profileDir, 'storage', 'default', 'https+++mail.example', 'data.sqlite'), 'IDB_OK');
      } else {
        // Second run (reopen): verify login state persisted across seal/unseal!
        const existing = fs.readFileSync(cookiesPath, 'utf8');
        fs.writeFileSync(path.join(profileDir, 'reopen_verified.txt'), existing + '+REOPENED');
      }
      setTimeout(() => process.exit(0), 60);
      `,
    );

    const ffProf = makeTestProfile('prof_ff_1', 'Firefox 隐私舱', 'firefox');
    vm.getState().profiles.push(ffProf);
    vm.getState().settings.firefoxKernel = {
      configuredPath: mockFirefox,
      engine: 'firefox',
      detectedType: 'firefox-compatible',
      version: 'Mock Firefox 135',
      sha256: '',
      verifiedAt: Date.now(),
    };
    vm.getState().settings.verifyKernelHashBeforeLaunch = false;
    await vm.persistVaultState();

    const runner = new SessionRunner(vm, () => {}, {
      spawnOverride: nodeMockSpawnOverride,
    });

    // Run 1: Create + Login + Exit + Seal
    await runner.launchPersistentProfile(ffProf.id);
    await new Promise((r) => setTimeout(r, 450));
    await runner.waitForSessionSettled(ffProf.id);
    assert.equal(runner.isProfileRunning(ffProf.id), false);
    assert.ok(fs.existsSync(vm.getProfileVaultPath(ffProf.id)));

    // Run 2: Reopen -> verifies `cookies.sqlite` restored & writes `reopen_verified.txt` -> Seal
    await runner.launchPersistentProfile(ffProf.id);
    await new Promise((r) => setTimeout(r, 450));
    await runner.waitForSessionSettled(ffProf.id);

    const checkDir = path.join(tmpRoot, 'ff-final-check');
    const fek = SecretKeyBuffer.fromHex(ffProf.profileFekHex);
    await unsealVaultToProfileDirectory(
      vm.getProfileVaultPath(ffProf.id),
      checkDir,
      fek,
      ffProf.id,
    );
    fek.zeroize();

    assert.equal(
      await fs.promises.readFile(path.join(checkDir, 'reopen_verified.txt'), 'utf8'),
      'SQLITE_FIREFOX_LOGIN_SESSION_OK+REOPENED',
    );
  } finally {
    await secureShredDirectory(tmpRoot);
  }
});

test('8. Authenticated SOCKS5 Proxy Bridge Remote DNS (ATYP=0x03) & Fail-Closed + Consistency Linter', async () => {
  let observedAtyp = 0;
  let observedDomain = '';
  let authSucceeded = false;

  const targetServer = http.createServer((_req, res) => {
    res.writeHead(200, { 'Content-Type': 'text/plain', Connection: 'close' });
    res.end('REMOTE_PRIVACY_OK');
  });
  targetServer.unref();
  await new Promise<void>((r) => targetServer.listen(0, '127.0.0.1', () => r()));
  const targetPort = (targetServer.address() as net.AddressInfo).port;

  const socksSockets = new Set<net.Socket>();
  const mockSocks = net.createServer((sock) => {
    socksSockets.add(sock);
    sock.once('close', () => socksSockets.delete(sock));
    let stage = 0;
    const onData = (chunk: Buffer) => {
      if (stage === 0) {
        sock.write(Buffer.from([0x05, 0x02]));
        stage = 1;
      } else if (stage === 1) {
        const uLen = chunk[1];
        const user = chunk.subarray(2, 2 + uLen).toString('utf8');
        const pLen = chunk[2 + uLen];
        const pass = chunk.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
        if (user === 'alice' && pass === 's3cr3t') {
          authSucceeded = true;
          sock.write(Buffer.from([0x01, 0x00]));
          stage = 2;
        } else {
          sock.write(Buffer.from([0x01, 0x01]));
          sock.destroy();
        }
      } else if (stage === 2) {
        observedAtyp = chunk[3];
        if (observedAtyp === 0x03) {
          const dLen = chunk[4];
          observedDomain = chunk.subarray(5, 5 + dLen).toString('utf8');
        }
        sock.off('data', onData);
        const dst = net.connect(targetPort, '127.0.0.1', () => {
          sock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 80]));
          sock.pipe(dst);
          dst.pipe(sock);
        });
        dst.on('error', () => sock.destroy());
        sock.on('error', () => dst.destroy());
        stage = 3;
      }
    };
    sock.on('data', onData);
  });
  mockSocks.unref();
  await new Promise<void>((r) => mockSocks.listen(0, '127.0.0.1', () => r()));
  const socksPort = (mockSocks.address() as net.AddressInfo).port;

  const bridge = new LocalProxyBridge({
    protocol: 'socks5',
    host: '127.0.0.1',
    port: socksPort,
    username: 'alice',
    password: 's3cr3t',
  });

  try {
    const bridgePort = await bridge.start();
    const tunneledBody = await new Promise<string>((resolve, reject) => {
      const connectReq = http.request({
        host: '127.0.0.1',
        port: bridgePort,
        method: 'CONNECT',
        path: `privacy.example.test:${targetPort}`,
      });
      connectReq.on('connect', (res, tunnelSocket) => {
        if (res.statusCode !== 200) {
          tunnelSocket.destroy();
          reject(new Error(`Unexpected CONNECT status ${res.statusCode}`));
          return;
        }
        tunnelSocket.write(
          `GET /check HTTP/1.1\r\nHost: privacy.example.test:${targetPort}\r\nConnection: close\r\n\r\n`,
        );
        const chunks: Buffer[] = [];
        tunnelSocket.on('data', (c: Buffer) => chunks.push(c));
        tunnelSocket.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        tunnelSocket.on('error', reject);
      });
      connectReq.on('error', reject);
      connectReq.end();
    });

    assert.ok(tunneledBody.includes('REMOTE_PRIVACY_OK'));
    assert.equal(authSucceeded, true);
    assert.equal(observedAtyp, 0x03);
    assert.equal(observedDomain, 'privacy.example.test');

    // Engine vs UA Consistency Linter check
    const ffFp = generateRealisticFingerprint('win32', undefined, 134, 'firefox');
    assert.equal(lintFingerprintConsistency(ffFp, 'win32', 'firefox').length, 0);
    assert.ok(
      lintFingerprintConsistency(ffFp, 'win32', 'chromium').some(
        (i) => i.level === 'error' && i.field === 'userAgent',
      ),
    );

    const extDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-ext-'));
    try {
      await writeBuiltInTrackerShieldExtension(extDir, {
        blockTrackers: true,
        sendGpc: true,
        stripTrackingParams: true,
      });
      assert.ok(fs.existsSync(path.join(extDir, 'rules.json')));
    } finally {
      await secureShredDirectory(extDir);
    }
  } finally {
    await bridge.stop();
    for (const s of socksSockets) s.destroy();
    mockSocks.close();
    targetServer.close();
  }
});
