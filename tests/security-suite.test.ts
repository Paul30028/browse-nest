import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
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
} from '../electron/security/profileArchive.ts';
import { secureShredDirectory } from '../electron/security/shredder.ts';
import { VaultManager } from '../electron/security/vaultManager.ts';
import { LocalProxyBridge } from '../electron/network/proxyBridge.ts';
import { writeBuiltInTrackerShieldExtension } from '../electron/shield/shieldAssets.ts';
import {
  generateRealisticFingerprint,
  lintFingerprintConsistency,
} from '../src/shared/fingerprintPresets.ts';

// Use faster Argon2 params in unit tests while testing the exact same code path
const TEST_FAST_ARGON = { m: 8192, t: 2, p: 2 };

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

  const paddedSmall = padToBlockBoundary(smallPayload, 4096);
  const paddedLarge = padToBlockBoundary(largerPayload, 4096);
  // Both align to exact 4096 bytes -> hides profile count on disk!
  assert.equal(paddedSmall.length, 4096);
  assert.equal(paddedLarge.length, 4096);

  const sealed = sealEnvelope(kek, paddedSmall, 'test-context');
  assert.ok(!sealed.includes(smallPayload), 'Ciphertext must never contain plaintext');

  // Wrong AAD context must fail authentication
  assert.throws(() => openEnvelope(kek, sealed, 'wrong-context'));

  // Bit-flip tamper must fail Poly1305 authentication
  const tampered = Buffer.from(sealed);
  tampered[tampered.length - 1] ^= 0xff;
  assert.throws(() => openEnvelope(kek, tampered, 'test-context'));

  const opened = unpadFromBlockBoundary(openEnvelope(kek, sealed, 'test-context'));
  assert.deepEqual(opened, smallPayload);

  kek.zeroize();
  assert.equal(kek.isDestroyed, true);
  assert.throws(() => kek.bytes);
});

test('2. .bnvault Chunked AEAD Sealing, Cache Stripping & Tamper Detection', async () => {
  const tmpRoot = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-vault-test-'));
  try {
    const srcUserData = path.join(tmpRoot, 'src-data');
    const cookiesDir = path.join(srcUserData, 'Default', 'Network');
    const bloatCacheDir = path.join(srcUserData, 'Default', 'Cache');
    await fs.promises.mkdir(cookiesDir, { recursive: true });
    await fs.promises.mkdir(bloatCacheDir, { recursive: true });

    const secretCookie = 'SESSION_TOKEN=top_secret_human_privacy_cookie_998877;';
    // Create > 128KB payload to exercise multi-chunk streaming AEAD
    const bigLocalStorage = Buffer.alloc(150 * 1024, 'A');
    await fs.promises.writeFile(path.join(cookiesDir, 'Cookies'), secretCookie, 'utf8');
    await fs.promises.writeFile(
      path.join(srcUserData, 'Default', 'Preferences'),
      bigLocalStorage,
    );
    await fs.promises.writeFile(
      path.join(bloatCacheDir, 'junk_video.bin'),
      Buffer.alloc(64 * 1024, 'J'),
    );
    await fs.promises.writeFile(path.join(srcUserData, 'SingletonLock'), 'lock');

    const fek = SecretKeyBuffer.generate256();
    const vaultFile = path.join(tmpRoot, 'prof_1.bnvault');
    const size = await sealProfileDirectoryToVault(srcUserData, vaultFile, fek, 'prof_1');
    assert.ok(size > 25);

    const rawVaultDisk = await fs.promises.readFile(vaultFile);
    assert.ok(
      !rawVaultDisk.includes(Buffer.from('top_secret_human_privacy_cookie', 'utf8')),
      '.bnvault on disk must be opaque ciphertext',
    );

    const destUserData = path.join(tmpRoot, 'unsealed-data');
    await unsealVaultToProfileDirectory(vaultFile, destUserData, fek, 'prof_1');

    const restoredCookie = await fs.promises.readFile(
      path.join(destUserData, 'Default', 'Network', 'Cookies'),
      'utf8',
    );
    assert.equal(restoredCookie, secretCookie);
    assert.equal(
      fs.existsSync(path.join(destUserData, 'Default', 'Cache')),
      false,
      'Bloat Cache directory must be automatically stripped',
    );
    assert.equal(
      fs.existsSync(path.join(destUserData, 'SingletonLock')),
      false,
      'SingletonLock must be stripped',
    );

    // Truncation attack test: chop off last 10 bytes -> must reject!
    const truncatedVault = path.join(tmpRoot, 'truncated.bnvault');
    await fs.promises.writeFile(
      truncatedVault,
      rawVaultDisk.subarray(0, rawVaultDisk.length - 10),
    );
    await assert.rejects(() =>
      unsealVaultToProfileDirectory(
        truncatedVault,
        path.join(tmpRoot, 'bad-dest'),
        fek,
        'prof_1',
      ),
    );

    fek.zeroize();
  } finally {
    await secureShredDirectory(tmpRoot);
    assert.equal(fs.existsSync(tmpRoot), false, 'Secure shredder must remove directory');
  }
});

test('3. VaultManager Lifecycle, Password Rotation, Crash Guard & .bnbak Backup', async () => {
  const tmpVaultDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-mgr-test-'));
  try {
    const vm = new VaultManager(tmpVaultDir);
    await vm.initializeVault({
      authMode: 'master_password',
      masterPassword: 'OldMasterPassword#2026',
    });
    assert.equal(vm.isUnlocked(), true);

    // Plant a simulated crashed Burner residual directory
    const burnerResidual = path.join(vm.runtimeRootDir, 'run_crashed_burner');
    await fs.promises.mkdir(burnerResidual, { recursive: true });
    await fs.promises.writeFile(
      path.join(burnerResidual, '.bn_marker.json'),
      JSON.stringify({
        runId: 'run_crashed_burner',
        profileId: 'burner_1',
        profileName: 'Burner',
        isBurner: true,
        startedAt: Date.now(),
      }),
    );

    await vm.runStartupCrashGuard();
    assert.equal(
      fs.existsSync(burnerResidual),
      false,
      'Crash Guard must auto-shred leftover Burner directories immediately',
    );

    // Rotate Master Password via Envelope Re-wrapping
    await vm.changeMasterPassword('OldMasterPassword#2026', 'NewMasterPassword#2099');
    vm.lockVault();
    assert.equal(vm.isUnlocked(), false);

    // Old password must fail and trigger anti-brute-force backoff
    await assert.rejects(() => vm.unlockVault('OldMasterPassword#2026'));

    // Wait out initial 1s backoff and unlock with new password
    await new Promise((r) => setTimeout(r, 1050));
    await vm.unlockVault('NewMasterPassword#2099');
    assert.equal(vm.isUnlocked(), true);

    // Test encrypted .bnbak export
    const bakPath = path.join(tmpVaultDir, 'export.bnbak');
    const bakSize = await vm.exportEncryptedBackup(bakPath, 'BackupSecret#1234', false);
    assert.ok(bakSize > 50);

    await vm.panicShredEverything();
    assert.equal(vm.isInitialized(), false);
  } finally {
    await secureShredDirectory(tmpVaultDir);
  }
});

test('4. Authenticated SOCKS5 Proxy Bridge Enforces Remote DNS (ATYP=0x03) & Fail-Closed', async () => {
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
        assert.equal(chunk[0], 0x05);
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

    // Test HTTP CONNECT tunnel (the exact mechanism Chromium uses for HTTPS sites)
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
    assert.equal(authSucceeded, true, 'SOCKS5 RFC 1929 auth must succeed');
    assert.equal(
      observedAtyp,
      0x03,
      'SOCKS5 must transmit raw domain (ATYP=0x03) to prevent local DNS leak',
    );
    assert.equal(observedDomain, 'privacy.example.test');

    // Kill upstream SOCKS5 server and verify Fail-Closed returns 502 (never leaks direct!)
    for (const s of socksSockets) s.destroy();
    await new Promise<void>((r) => mockSocks.close(() => r()));

    const statusWhenDown = await new Promise<number>((resolve, reject) => {
      const connectReq = http.request({
        host: '127.0.0.1',
        port: bridgePort,
        method: 'CONNECT',
        path: `127.0.0.1:${targetPort}`,
      });
      connectReq.on('connect', (res, sock) => {
        sock.destroy();
        resolve(res.statusCode || 0);
      });
      connectReq.on('response', (res) => {
        res.resume();
        resolve(res.statusCode || 0);
      });
      connectReq.on('error', reject);
      connectReq.end();
    });
    assert.equal(
      statusWhenDown,
      502,
      'Fail-Closed Kill Switch must block traffic when proxy drops',
    );
  } finally {
    await bridge.stop();
    for (const s of socksSockets) s.destroy();
    mockSocks.close();
    targetServer.close();
  }
});

test('5. Fingerprint Consistency Linter & MV3 Tracker Blocker Rules', async () => {
  const validWinFp = generateRealisticFingerprint('win32');
  assert.equal(lintFingerprintConsistency(validWinFp, 'win32').length, 0);

  // Inject self-contradictory macOS + Windows Direct3D11 renderer
  const contradictory = {
    ...validWinFp,
    osPreset: 'macos' as const,
    webglRenderer:
      'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
  };
  const issues = lintFingerprintConsistency(contradictory, 'darwin');
  assert.ok(issues.some((i) => i.level === 'error' && i.field === 'webglRenderer'));

  const extDir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'bn-ext-test-'));
  try {
    await writeBuiltInTrackerShieldExtension(extDir, {
      blockTrackers: true,
      sendGpc: true,
      stripTrackingParams: true,
    });
    const rules = JSON.parse(
      await fs.promises.readFile(path.join(extDir, 'rules.json'), 'utf8'),
    ) as Array<{ action: { type: string } }>;
    assert.ok(rules.some((r) => r.action.type === 'block'));
    assert.ok(rules.some((r) => r.action.type === 'redirect'));
    assert.ok(rules.some((r) => r.action.type === 'modifyHeaders'));
  } finally {
    await secureShredDirectory(extDir);
  }
});
