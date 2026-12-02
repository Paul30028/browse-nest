import { spawnSync } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import https from 'node:https';
import path from 'node:path';
import type {
  DetectedBrowserCandidate,
  KernelDownloadProgress,
  KernelMetadata,
} from '../../src/shared/types.ts';

// ============================================================================
// BrowseNest Kernel Manager & Supply-Chain Integrity Verifier
// - Computes & verifies SHA-256 digest of browser executable before EVERY run
// - Discovers local fingerprint-chromium / ungoogled-chromium / Chromium binaries
// - Supports one-click fetch of official open-source fingerprint-chromium release
// ============================================================================

export async function computeFileSha256(filePath: string): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const hash = crypto.createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('end', () => resolve(hash.digest('hex')));
    stream.on('error', reject);
  });
}

export function classifyBrowserExecutable(exePath: string): KernelMetadata['detectedType'] {
  const lower = exePath.toLowerCase();
  if (lower.includes('fingerprint') || lower.includes('ungoogled')) {
    return lower.includes('fingerprint') ? 'fingerprint-chromium' : 'ungoogled-chromium';
  }
  const dir = path.dirname(exePath);
  // fingerprint-chromium distributions typically ship alongside chrome_100_percent.pak without Google Updater
  if (
    fs.existsSync(path.join(dir, 'chrome_100_percent.pak')) &&
    !lower.includes('google\\chrome') &&
    !lower.includes('microsoft\\edge')
  ) {
    return 'fingerprint-chromium';
  }
  return 'chromium-compatible';
}

export function detectKernelVersion(exePath: string): string {
  const dir = path.dirname(exePath);
  try {
    // Check sibling versioned folder (e.g. 134.0.6998.89/chrome.dll)
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const e of entries) {
      if (e.isDirectory() && /^\d+\.\d+\.\d+\.\d+$/.test(e.name)) {
        return e.name;
      }
    }
  } catch {
    // Ignore
  }

  if (process.platform !== 'win32') {
    const res = spawnSync(exePath, ['--version'], { timeout: 4000, encoding: 'utf8' });
    const match = (res.stdout || '').match(/(\d+\.\d+\.\d+\.\d+)/);
    if (match) return match[1];
  }
  return 'Chromium Core';
}

export async function inspectAndRegisterKernel(exePath: string): Promise<KernelMetadata> {
  if (!exePath || !fs.existsSync(exePath)) {
    throw new Error(`找不到指定的浏览器内核可执行文件: ${exePath}`);
  }
  const stat = await fs.promises.stat(exePath);
  if (!stat.isFile()) {
    throw new Error('所选路径不是有效的可执行文件');
  }

  const sha256 = await computeFileSha256(exePath);
  const detectedType = classifyBrowserExecutable(exePath);
  const version = detectKernelVersion(exePath);

  return {
    configuredPath: exePath,
    detectedType,
    version,
    sha256,
    verifiedAt: Date.now(),
  };
}

export async function verifyKernelIntegrity(meta: KernelMetadata): Promise<void> {
  if (!meta.configuredPath || !fs.existsSync(meta.configuredPath)) {
    throw new Error('隐私浏览器内核未配置或已被移除，请在「安全与内核设置」中重新指定');
  }
  if (!meta.sha256) {
    throw new Error('内核缺少 SHA-256 安全指纹记录');
  }
  const currentHash = await computeFileSha256(meta.configuredPath);
  if (currentHash.toLowerCase() !== meta.sha256.toLowerCase()) {
    throw new Error(
      `安全警报：内核文件 SHA-256 哈希与登记值不匹配（可能被外部程序修改或升级）！已阻断启动，请在设置中重新核验内核。`,
    );
  }
}

export function scanLocalBrowserCandidates(kernelsDir: string): DetectedBrowserCandidate[] {
  const candidates: DetectedBrowserCandidate[] = [];

  // 1. Check BrowseNest managed kernels directory first
  if (fs.existsSync(kernelsDir)) {
    const foundExe = findExecutableRecursively(kernelsDir, 'chrome.exe', 3);
    if (foundExe) {
      candidates.push({
        name: 'BrowseNest 托管开源隐私内核 (fingerprint-chromium)',
        path: foundExe,
        type: 'fingerprint-chromium',
      });
    }
  }

  if (process.platform === 'win32') {
    const localAppData = process.env.LOCALAPPDATA || '';
    const programFiles = process.env.PROGRAMFILES || 'C:\\Program Files';
    const programFilesX86 = process.env['PROGRAMFILES(X86)'] || 'C:\\Program Files (x86)';

    const winPaths: Array<{ name: string; p: string; type: KernelMetadata['detectedType'] }> = [
      {
        name: 'Ungoogled / Fingerprint Chromium (Local)',
        p: path.join(localAppData, 'Chromium', 'Application', 'chrome.exe'),
        type: 'ungoogled-chromium',
      },
      {
        name: 'Brave Browser (隐私增强 Chromium 内核)',
        p: path.join(programFiles, 'BraveSoftware', 'Brave-Browser', 'Application', 'brave.exe'),
        type: 'chromium-compatible',
      },
      {
        name: 'Google Chrome (配合 BrowseNest CDP 护盾隔离运行)',
        p: path.join(programFiles, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        type: 'chromium-compatible',
      },
      {
        name: 'Google Chrome (User Local)',
        p: path.join(localAppData, 'Google', 'Chrome', 'Application', 'chrome.exe'),
        type: 'chromium-compatible',
      },
      {
        name: 'Microsoft Edge (配合 BrowseNest CDP 护盾隔离运行)',
        p: path.join(programFilesX86, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        type: 'chromium-compatible',
      },
      {
        name: 'Microsoft Edge (Program Files)',
        p: path.join(programFiles, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
        type: 'chromium-compatible',
      },
    ];

    for (const item of winPaths) {
      if (fs.existsSync(item.p) && !candidates.some((c) => c.path.toLowerCase() === item.p.toLowerCase())) {
        candidates.push({ name: item.name, path: item.p, type: item.type });
      }
    }
  }

  return candidates;
}

function findExecutableRecursively(
  dir: string,
  targetName: string,
  maxDepth: number,
): string | null {
  if (maxDepth < 0) return null;
  let entries: fs.Dirent[];
  try {
    entries = fs.readdirSync(dir, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const e of entries) {
    const full = path.join(dir, e.name);
    if (e.isFile() && e.name.toLowerCase() === targetName.toLowerCase()) {
      return full;
    }
  }
  for (const e of entries) {
    if (e.isDirectory()) {
      const sub = findExecutableRecursively(path.join(dir, e.name), targetName, maxDepth - 1);
      if (sub) return sub;
    }
  }
  return null;
}

interface GithubReleaseAsset {
  name: string;
  browser_download_url: string;
  size: number;
}

/**
 * Downloads the latest Windows x64 `fingerprint-chromium` ZIP archive from GitHub Releases,
 * extracts it into `kernelsDir`, and computes its SHA-256 integrity hash.
 */
export async function downloadOfficialFingerprintChromium(
  kernelsDir: string,
  onProgress: (p: KernelDownloadProgress) => void,
): Promise<KernelMetadata> {
  onProgress({
    stage: 'resolving',
    percent: 3,
    downloadedBytes: 0,
    totalBytes: 0,
    message: '正在查询开源 fingerprint-chromium 最新构建版本...',
  });

  const releaseJson = await httpsGetText(
    'https://api.github.com/repos/adryfish/fingerprint-chromium/releases/latest',
  );
  const release = JSON.parse(releaseJson) as {
    tag_name?: string;
    assets?: GithubReleaseAsset[];
  };

  const zipAsset = (release.assets ?? []).find(
    (a) =>
      a.name.toLowerCase().endsWith('.zip') &&
      (a.name.toLowerCase().includes('win') || a.name.toLowerCase().includes('windows')),
  );

  if (!zipAsset) {
    throw new Error(
      '未在最新 Release 中找到 Windows ZIP 免安装压缩包（您也可手动下载解压后指定 chrome.exe 路径）',
    );
  }

  await fs.promises.mkdir(kernelsDir, { recursive: true });
  const archivePath = path.join(kernelsDir, zipAsset.name);

  await downloadFileWithRedirects(zipAsset.browser_download_url, archivePath, (dl, total) => {
    const tot = total || zipAsset.size || 1;
    const pct = Math.min(85, Math.round((dl / tot) * 80) + 5);
    onProgress({
      stage: 'downloading',
      percent: pct,
      downloadedBytes: dl,
      totalBytes: tot,
      message: `正在下载 ${zipAsset.name} (${(dl / 1048576).toFixed(1)} / ${(tot / 1048576).toFixed(1)} MB)...`,
    });
  });

  onProgress({
    stage: 'extracting',
    percent: 90,
    downloadedBytes: zipAsset.size,
    totalBytes: zipAsset.size,
    message: '正在解压隔离内核组件...',
  });

  const extractDir = path.join(kernelsDir, `fp-chromium-${release.tag_name || 'latest'}`);
  await fs.promises.mkdir(extractDir, { recursive: true });

  if (process.platform === 'win32') {
    const tarRes = spawnSync('tar.exe', ['-xf', archivePath, '-C', extractDir], {
      timeout: 180000,
    });
    if (tarRes.status !== 0) {
      throw new Error('解压内核压缩包失败');
    }
  }

  await fs.promises.unlink(archivePath).catch(() => {});

  const chromeExe = findExecutableRecursively(extractDir, 'chrome.exe', 3);
  if (!chromeExe) {
    throw new Error('解压完成但未定位到 chrome.exe');
  }

  onProgress({
    stage: 'verifying',
    percent: 96,
    downloadedBytes: zipAsset.size,
    totalBytes: zipAsset.size,
    message: '正在计算并锁定 chrome.exe 的 SHA-256 二进制指纹...',
  });

  const meta = await inspectAndRegisterKernel(chromeExe);
  meta.detectedType = 'fingerprint-chromium';
  if (release.tag_name) {
    meta.version = release.tag_name;
  }

  onProgress({
    stage: 'ready',
    percent: 100,
    downloadedBytes: zipAsset.size,
    totalBytes: zipAsset.size,
    message: `隐私内核 ${meta.version} 已就绪并通过完整性签名锁定`,
  });

  return meta;
}

function httpsGetText(url: string, redirectsLeft = 4): Promise<string> {
  return new Promise((resolve, reject) => {
    https
      .get(
        url,
        {
          headers: {
            'User-Agent': 'BrowseNest-Kernel-Updater/0.1',
            Accept: 'application/vnd.github+json',
          },
        },
        (res) => {
          if (
            res.statusCode &&
            res.statusCode >= 300 &&
            res.statusCode < 400 &&
            res.headers.location &&
            redirectsLeft > 0
          ) {
            res.resume();
            resolve(httpsGetText(res.headers.location, redirectsLeft - 1));
            return;
          }
          if (res.statusCode !== 200) {
            res.resume();
            reject(new Error(`请求失败 (HTTP ${res.statusCode})`));
            return;
          }
          const chunks: Buffer[] = [];
          res.on('data', (c: Buffer) => chunks.push(c));
          res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
        },
      )
      .on('error', reject);
  });
}

function downloadFileWithRedirects(
  url: string,
  destPath: string,
  onChunk: (downloaded: number, total: number) => void,
  redirectsLeft = 5,
): Promise<void> {
  return new Promise((resolve, reject) => {
    https
      .get(url, { headers: { 'User-Agent': 'BrowseNest-Kernel-Updater/0.1' } }, (res) => {
        if (
          res.statusCode &&
          res.statusCode >= 300 &&
          res.statusCode < 400 &&
          res.headers.location &&
          redirectsLeft > 0
        ) {
          res.resume();
          resolve(
            downloadFileWithRedirects(res.headers.location, destPath, onChunk, redirectsLeft - 1),
          );
          return;
        }
        if (res.statusCode !== 200) {
          res.resume();
          reject(new Error(`下载内核失败 (HTTP ${res.statusCode})`));
          return;
        }

        const total = Number.parseInt(res.headers['content-length'] || '0', 10) || 0;
        let downloaded = 0;
        const out = fs.createWriteStream(destPath);

        res.on('data', (chunk: Buffer) => {
          downloaded += chunk.length;
          onChunk(downloaded, total);
        });
        res.pipe(out);
        out.on('finish', () => {
          out.close();
          resolve();
        });
        out.on('error', reject);
      })
      .on('error', reject);
  });
}
