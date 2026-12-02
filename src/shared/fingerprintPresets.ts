import type {
  BrowserEngineKind,
  ConsistencyIssue,
  FingerprintConfig,
  OSPlatformPreset,
} from './types.ts';

export interface GpuPreset {
  label: string;
  vendor: string;
  renderer: string;
  os: OSPlatformPreset[];
}

export const REALISTIC_GPU_PRESETS: GpuPreset[] = [
  {
    label: 'NVIDIA GeForce RTX 4060 (Windows Direct3D11)',
    vendor: 'Google Inc. (NVIDIA)',
    renderer:
      'ANGLE (NVIDIA, NVIDIA GeForce RTX 4060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    os: ['win11', 'win10'],
  },
  {
    label: 'NVIDIA GeForce RTX 3060 (Windows Direct3D11)',
    vendor: 'Google Inc. (NVIDIA)',
    renderer:
      'ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    os: ['win11', 'win10'],
  },
  {
    label: 'Intel Iris Xe Graphics (Windows Direct3D11)',
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Intel(R) Iris(R) Xe Graphics Direct3D11 vs_5_0 ps_5_0, D3D11)',
    os: ['win11', 'win10'],
  },
  {
    label: 'Intel UHD Graphics 630 (Windows Direct3D11)',
    vendor: 'Google Inc. (Intel)',
    renderer:
      'ANGLE (Intel, Intel(R) UHD Graphics 630 Direct3D11 vs_5_0 ps_5_0, D3D11)',
    os: ['win11', 'win10'],
  },
  {
    label: 'AMD Radeon RX 6700 XT (Windows Direct3D11)',
    vendor: 'Google Inc. (AMD)',
    renderer:
      'ANGLE (AMD, AMD Radeon RX 6700 XT Direct3D11 vs_5_0 ps_5_0, D3D11)',
    os: ['win11', 'win10'],
  },
  {
    label: 'Apple M3 GPU (macOS Metal)',
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, Apple M3, OpenGL 4.1)',
    os: ['macos'],
  },
  {
    label: 'Apple M2 GPU (macOS Metal)',
    vendor: 'Google Inc. (Apple)',
    renderer: 'ANGLE (Apple, Apple M2, OpenGL 4.1)',
    os: ['macos'],
  },
  {
    label: 'Mesa Intel Graphics (Linux OpenGL)',
    vendor: 'Google Inc. (Intel Open Source Technology Center)',
    renderer: 'ANGLE (Intel, Mesa Intel(R) Graphics (ADL GT2), OpenGL 4.6)',
    os: ['linux'],
  },
];

export const SCREEN_PRESETS: Array<{
  label: string;
  width: number;
  height: number;
  scale: number;
  os: OSPlatformPreset[];
}> = [
  { label: '1920 × 1080 (FHD 100%)', width: 1920, height: 1080, scale: 1, os: ['win11', 'win10', 'linux'] },
  { label: '1920 × 1080 (FHD 125%)', width: 1536, height: 864, scale: 1.25, os: ['win11', 'win10'] },
  { label: '2560 × 1440 (2K QHD 100%)', width: 2560, height: 1440, scale: 1, os: ['win11', 'win10', 'linux'] },
  { label: '2560 × 1440 (2K QHD 125%)', width: 2048, height: 1152, scale: 1.25, os: ['win11', 'win10'] },
  { label: '1512 × 982 (MacBook Pro 14" Retina)', width: 1512, height: 982, scale: 2, os: ['macos'] },
  { label: '1470 × 956 (MacBook Air 13" Retina)', width: 1470, height: 956, scale: 2, os: ['macos'] },
];

export const HARDWARE_COMBOS: Array<{
  cores: 4 | 6 | 8 | 12 | 16;
  memoryGb: 4 | 8 | 16;
  label: string;
}> = [
  { cores: 4, memoryGb: 8, label: '4 核 CPU · 8 GB RAM（主流轻薄本）' },
  { cores: 6, memoryGb: 8, label: '6 核 CPU · 8 GB RAM（均衡办公机）' },
  { cores: 8, memoryGb: 8, label: '8 核 CPU · 8 GB RAM（隐私上限标准值）' },
  { cores: 8, memoryGb: 16, label: '8 核 CPU · 16 GB RAM（高性能桌面）' },
  { cores: 12, memoryGb: 16, label: '12 核 CPU · 16 GB RAM（工作站级）' },
  { cores: 16, memoryGb: 16, label: '16 核 CPU · 16 GB RAM（旗舰桌面）' },
];

export const DOH_PRESETS: Array<{ label: string; url: string; description: string }> = [
  {
    label: 'Quad9 瑞士隐私基金会 (无日志 + 恶意域名拦截)',
    url: 'https://dns.quad9.net/dns-query',
    description: '总部位于瑞士，受严格隐私法保护，零个人 IP 记录且拦截恶意钓鱼域名',
  },
  {
    label: 'Mullvad Privacy DNS (瑞典零日志隐私标杆)',
    url: 'https://dns.mullvad.net/dns-query',
    description: '专为反审查与最高匿名设计，不记录任何查询元数据',
  },
  {
    label: 'Cloudflare 1.1.1.1 (全球低延迟加密 DNS)',
    url: 'https://cloudflare-dns.com/dns-query',
    description: '连接速度最快，24 小时内清除调试日志',
  },
  {
    label: 'AdGuard DoH (DNS 层广告与追踪器过滤)',
    url: 'https://dns.adguard-dns.com/dns-query',
    description: '在解析层直接拦截广告、遥测与跨站追踪域名',
  },
];

export function buildUserAgent(
  osPreset: OSPlatformPreset,
  majorVersion = 134,
  engine: BrowserEngineKind = 'chromium',
): {
  userAgent: string;
  platform: string;
} {
  if (engine === 'firefox') {
    const ffVer = `${majorVersion}.0`;
    switch (osPreset) {
      case 'win11':
      case 'win10':
        return {
          userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:${ffVer}) Gecko/20100101 Firefox/${ffVer}`,
          platform: 'Win32',
        };
      case 'macos':
        return {
          userAgent: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:${ffVer}) Gecko/20100101 Firefox/${ffVer}`,
          platform: 'MacIntel',
        };
      case 'linux':
        return {
          userAgent: `Mozilla/5.0 (X11; Linux x86_64; rv:${ffVer}) Gecko/20100101 Firefox/${ffVer}`,
          platform: 'Linux x86_64',
        };
    }
  }

  const ver = `${majorVersion}.0.0.0`;
  switch (osPreset) {
    case 'win11':
    case 'win10':
      return {
        userAgent: `Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver} Safari/537.36`,
        platform: 'Win32',
      };
    case 'macos':
      return {
        userAgent: `Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver} Safari/537.36`,
        platform: 'MacIntel',
      };
    case 'linux':
      return {
        userAgent: `Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/${ver} Safari/537.36`,
        platform: 'Linux x86_64',
      };
  }
}

export function generateHexSeed(randomBytesHex?: string): string {
  if (randomBytesHex && /^[0-9a-f]{16}$/i.test(randomBytesHex)) {
    return randomBytesHex.toLowerCase();
  }
  const bytes = new Uint8Array(8);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function formatFingerprintBadge(seed: string): string {
  const clean = seed.replace(/[^0-9a-f]/gi, '').toUpperCase().padEnd(8, '0');
  return `#${clean.slice(0, 4)}-${clean.slice(4, 8)}`;
}

function seededIndex(seed: string, offset: number, length: number): number {
  let h = 2166136261 ^ offset;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0) % length;
}

export function generateRealisticFingerprint(
  hostPlatform: string = 'win32',
  explicitSeed?: string,
  majorVersion = 134,
  engine: BrowserEngineKind = 'chromium',
): FingerprintConfig {
  const seed = generateHexSeed(explicitSeed);
  const osPreset: OSPlatformPreset =
    hostPlatform === 'darwin'
      ? 'macos'
      : hostPlatform === 'linux'
        ? 'linux'
        : 'win11';

  const matchingGpus = REALISTIC_GPU_PRESETS.filter((g) => g.os.includes(osPreset));
  const gpu = matchingGpus[seededIndex(seed, 1, matchingGpus.length)] ?? REALISTIC_GPU_PRESETS[0];

  const matchingScreens = SCREEN_PRESETS.filter((s) => s.os.includes(osPreset));
  const scr =
    matchingScreens[seededIndex(seed, 2, matchingScreens.length)] ?? SCREEN_PRESETS[0];

  const hw = HARDWARE_COMBOS[seededIndex(seed, 3, HARDWARE_COMBOS.length)];
  const { userAgent, platform } = buildUserAgent(osPreset, majorVersion, engine);

  return {
    seed,
    osPreset,
    chromeMajorVersion: majorVersion,
    userAgent,
    platform,
    screenWidth: scr.width,
    screenHeight: scr.height,
    deviceScaleFactor: scr.scale,
    hardwareConcurrency: hw.cores,
    deviceMemoryGb: hw.memoryGb,
    webglVendor: gpu.vendor,
    webglRenderer: gpu.renderer,
    canvasNoise: true,
    webglNoise: true,
    audioNoise: true,
    clientRectsNoise: true,
    fontProtection: true,
    blockBatteryAndDeviceApis: true,
    sendGlobalPrivacyControl: true,
    stripTrackingParams: true,
    blockTrackers: true,
  };
}

export function lintFingerprintConsistency(
  fp: FingerprintConfig,
  hostPlatform: string = 'win32',
  engine: BrowserEngineKind = 'chromium',
): ConsistencyIssue[] {
  const issues: ConsistencyIssue[] = [];

  const expectedHostOs: OSPlatformPreset[] =
    hostPlatform === 'darwin'
      ? ['macos']
      : hostPlatform === 'linux'
        ? ['linux']
        : ['win11', 'win10'];

  if (!expectedHostOs.includes(fp.osPreset)) {
    issues.push({
      level: 'warning',
      field: 'osPreset',
      message:
        '跨操作系统伪装警告：当前宿主机系统与伪装 OS 不同，高级风控可通过底层 TCP/IP 窗口大小与系统字体栅格化亚像素特征察觉差异，建议保持同大类 OS。',
    });
  }

  // Engine vs User-Agent check (prevents sending Chrome UA over Firefox TLS/SpiderMonkey or vice versa!)
  if (engine === 'firefox' && !/Firefox\/\d+/i.test(fp.userAgent)) {
    issues.push({
      level: 'error',
      field: 'userAgent',
      message:
        '致命引擎特征冲突：当前选择 Firefox 内核，但 User-Agent 却声明为 Chrome/Safari，TLS 指纹与 JS 引擎特征会瞬间暴露！',
    });
  }
  if (engine === 'chromium' && /Firefox\/\d+/i.test(fp.userAgent)) {
    issues.push({
      level: 'error',
      field: 'userAgent',
      message:
        '致命引擎特征冲突：当前选择 Chromium 内核，但 User-Agent 却声明为 Firefox！',
    });
  }

  const isD3D11 = /Direct3D11|D3D11/i.test(fp.webglRenderer);
  const isAppleGpu = /Apple M[1-9]/i.test(fp.webglRenderer);
  const isMesa = /Mesa/i.test(fp.webglRenderer);

  if ((fp.osPreset === 'macos' || fp.osPreset === 'linux') && isD3D11) {
    issues.push({
      level: 'error',
      field: 'webglRenderer',
      message:
        '致命指纹穿帮：伪装系统为 macOS/Linux，但 WebGL 渲染器包含 Windows 独占的 Direct3D11 驱动特征！',
    });
  }

  if (fp.osPreset !== 'macos' && isAppleGpu) {
    issues.push({
      level: 'error',
      field: 'webglRenderer',
      message: '致命指纹穿帮：伪装系统为非 macOS，但 WebGL 渲染器声明为 Apple Silicon GPU！',
    });
  }

  if (fp.osPreset !== 'linux' && isMesa) {
    issues.push({
      level: 'error',
      field: 'webglRenderer',
      message: '致命指纹穿帮：Mesa OpenGL 驱动仅存在于 Linux 环境，与当前伪装系统矛盾！',
    });
  }

  if (
    (fp.osPreset === 'win11' || fp.osPreset === 'win10') &&
    (!fp.userAgent.includes('Windows NT') || fp.platform !== 'Win32')
  ) {
    issues.push({
      level: 'error',
      field: 'userAgent',
      message: 'User-Agent 或 navigator.platform 与 Windows 系统特征不一致。',
    });
  }

  if (
    fp.osPreset === 'macos' &&
    (!fp.userAgent.includes('Macintosh') || fp.platform !== 'MacIntel')
  ) {
    issues.push({
      level: 'error',
      field: 'userAgent',
      message: 'User-Agent 或 navigator.platform 与 macOS 系统特征不一致。',
    });
  }

  if (!fp.canvasNoise || !fp.audioNoise || !fp.webglNoise) {
    issues.push({
      level: 'warning',
      field: 'canvasNoise',
      message: '部分硬件渲染加噪护盾已关闭，跨网站脚本可能关联此分身。',
    });
  }

  return issues;
}
