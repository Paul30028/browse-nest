import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Dices,
  Fingerprint,
  Globe,
  ShieldAlert,
  UserCheck,
  X,
  Zap,
} from 'lucide-react';
import {
  buildUserAgent,
  DOH_PRESETS,
  formatFingerprintBadge,
  generateHexSeed,
  generateRealisticFingerprint,
  HARDWARE_COMBOS,
  lintFingerprintConsistency,
  REALISTIC_GPU_PRESETS,
  SCREEN_PRESETS,
} from '../shared/fingerprintPresets.ts';
import type {
  BrowserEngineKind,
  ConnectionMode,
  FingerprintConfig,
  NetworkShieldConfigInput,
  OSPlatformPreset,
  ProfileGroup,
  ProxyProbeResult,
  ProxyProtocol,
  PublicPrivacyProfile,
  PublicSavedProxyNode,
  StartPageMode,
} from '../shared/types.ts';

interface Props {
  initialProfile?: PublicPrivacyProfile | null;
  groups: ProfileGroup[];
  proxies: PublicSavedProxyNode[];
  defaultDoh: string;
  hostPlatform: string;
  firefoxReady: boolean;
  onClose: () => void;
  onSaved: () => void;
}

export const ProfileDrawer: React.FC<Props> = ({
  initialProfile,
  groups,
  proxies,
  defaultDoh,
  hostPlatform,
  firefoxReady,
  onClose,
  onSaved,
}) => {
  const [activeTab, setActiveTab] = useState<'identity' | 'fingerprint' | 'network'>(
    'identity',
  );
  const [expertMode, setExpertMode] = useState(false);

  const [name, setName] = useState(initialProfile?.name ?? '');
  const [engine, setEngine] = useState<BrowserEngineKind>(
    initialProfile?.engine ?? 'chromium',
  );
  const [accentColor, setAccentColor] = useState<PublicPrivacyProfile['accentColor']>(
    initialProfile?.accentColor ?? 'emerald',
  );
  const [groupId, setGroupId] = useState(
    initialProfile?.groupId ?? (groups[0]?.id || 'daily'),
  );
  const [notes, setNotes] = useState(initialProfile?.encryptedNotes ?? '');
  const [startPageMode, setStartPageMode] = useState<StartPageMode>(
    initialProfile?.startPageMode ?? 'shield_dashboard',
  );
  const [customStartUrl, setCustomStartUrl] = useState(
    initialProfile?.customStartUrl ?? '',
  );

  const [fp, setFp] = useState<FingerprintConfig>(
    () =>
      initialProfile?.fingerprint ??
      generateRealisticFingerprint(hostPlatform, undefined, 134, 'chromium'),
  );

  const hadExistingCustomPassword = Boolean(
    initialProfile?.network?.customProxy?.hasPassword,
  );
  const [customPasswordInput, setCustomPasswordInput] = useState('');
  const [clearStoredPassword, setClearStoredPassword] = useState(false);

  const [netCfg, setNetCfg] = useState<NetworkShieldConfigInput>(() => {
    if (initialProfile?.network) {
      return {
        mode: initialProfile.network.mode,
        savedProxyId: initialProfile.network.savedProxyId,
        customProxy: initialProfile.network.customProxy
          ? {
              protocol: initialProfile.network.customProxy.protocol,
              host: initialProfile.network.customProxy.host,
              port: initialProfile.network.customProxy.port,
              username: initialProfile.network.customProxy.username,
              keepExistingPassword: initialProfile.network.customProxy.hasPassword,
            }
          : { protocol: 'socks5', host: '', port: 1080, username: '' },
        autoGeoSync: initialProfile.network.autoGeoSync,
        manualTimezone: initialProfile.network.manualTimezone,
        manualLanguages: [...initialProfile.network.manualLanguages],
        failClosedKillSwitch: initialProfile.network.failClosedKillSwitch,
        webrtcPolicy: initialProfile.network.webrtcPolicy,
        dohEndpoint: initialProfile.network.dohEndpoint,
      };
    }
    return {
      mode: 'direct',
      savedProxyId: proxies[0]?.id,
      customProxy: { protocol: 'socks5', host: '', port: 1080, username: '' },
      autoGeoSync: true,
      manualTimezone: Intl.DateTimeFormat().resolvedOptions().timeZone || 'Asia/Shanghai',
      manualLanguages: ['zh-CN', 'zh', 'en-US'],
      failClosedKillSwitch: true,
      webrtcPolicy: 'disable_non_proxied_udp',
      dohEndpoint: defaultDoh,
    };
  });

  const [probing, setProbing] = useState(false);
  const [probeResult, setProbeResult] = useState<ProxyProbeResult | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');

  const consistencyIssues = useMemo(
    () => lintFingerprintConsistency(fp, hostPlatform, engine),
    [fp, hostPlatform, engine],
  );

  const handleEngineSwitch = (nextEngine: BrowserEngineKind) => {
    setEngine(nextEngine);
    const { userAgent, platform } = buildUserAgent(
      fp.osPreset,
      fp.chromeMajorVersion,
      nextEngine,
    );
    setFp((prev) => ({ ...prev, userAgent, platform }));
  };

  const handleRerollTemplate = () => {
    setFp(generateRealisticFingerprint(hostPlatform, undefined, 134, engine));
  };

  const handleChangeOsPreset = (osPreset: OSPlatformPreset) => {
    const { userAgent, platform } = buildUserAgent(
      osPreset,
      fp.chromeMajorVersion,
      engine,
    );
    const matchingGpu =
      REALISTIC_GPU_PRESETS.find((g) => g.os.includes(osPreset)) ??
      REALISTIC_GPU_PRESETS[0];
    const matchingScreen =
      SCREEN_PRESETS.find((s) => s.os.includes(osPreset)) ?? SCREEN_PRESETS[0];
    setFp({
      ...fp,
      osPreset,
      userAgent,
      platform,
      webglVendor: matchingGpu.vendor,
      webglRenderer: matchingGpu.renderer,
      screenWidth: matchingScreen.width,
      screenHeight: matchingScreen.height,
      deviceScaleFactor: matchingScreen.scale,
    });
  };

  const buildCustomProxyPayload = () => {
    if (!netCfg.customProxy) return undefined;
    if (customPasswordInput.length > 0) {
      return {
        ...netCfg.customProxy,
        password: customPasswordInput,
        keepExistingPassword: false,
      };
    }
    return {
      ...netCfg.customProxy,
      password: undefined,
      keepExistingPassword: hadExistingCustomPassword && !clearStoredPassword,
    };
  };

  const handleTestNetwork = async () => {
    setError('');
    setProbing(true);
    setProbeResult(null);
    try {
      let res: ProxyProbeResult;
      if (netCfg.mode === 'saved_proxy') {
        if (!netCfg.savedProxyId) throw new Error('请先选择一个已保存的代理节点');
        res = await window.browseNest.probeProxy({
          savedProxyId: netCfg.savedProxyId,
        });
      } else if (netCfg.mode === 'custom_proxy') {
        const cp = buildCustomProxyPayload();
        if (!cp?.host || !cp?.port) {
          throw new Error('请填写代理主机地址与端口');
        }
        res = await window.browseNest.probeProxy({
          proxyInput: cp,
          profileIdForCustomSecret: initialProfile?.id,
        });
      } else {
        res = await window.browseNest.probeProxy();
      }
      setProbeResult(res);
      if (res.ok && netCfg.autoGeoSync && res.timezone) {
        setNetCfg((prev) => ({
          ...prev,
          manualTimezone: res.timezone || prev.manualTimezone,
          manualLanguages: res.languages || prev.manualLanguages,
        }));
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : '网络探测失败');
    } finally {
      setProbing(false);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!name.trim()) {
      setError('请输入隐私分身名称');
      setActiveTab('identity');
      return;
    }
    const fatalIssue = consistencyIssues.find((i) => i.level === 'error');
    if (fatalIssue) {
      setError(`已拦截保存：${fatalIssue.message}`);
      setActiveTab('fingerprint');
      return;
    }

    setSaving(true);
    try {
      await window.browseNest.saveProfile({
        id: initialProfile?.id,
        name: name.trim(),
        engine,
        accentColor,
        groupId,
        encryptedNotes: notes,
        startPageMode,
        customStartUrl,
        fingerprint: fp,
        network: {
          ...netCfg,
          customProxy: buildCustomProxyPayload(),
        },
      });
      onSaved();
    } catch (err) {
      setError(err instanceof Error ? err.message : '保存分身失败');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex justify-end bg-black/65 backdrop-blur-xs">
      <div className="w-full max-w-xl h-full bg-[#0C1220] border-l border-white/10 flex flex-col shadow-2xl">
        {/* Header */}
        <div className="px-6 py-4 border-b border-white/10 flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold text-white">
              {initialProfile ? '编辑隐私分身配置' : '新建零知识加密隐私分身'}
            </h2>
            <p className="text-xs text-slate-400">
              256-bit 文件密钥驻留安全主进程 · 支持 Chromium 与 Firefox 双引擎隔离
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/5 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Live Consistency Linter Banner */}
        <div className="px-6 py-2.5 bg-slate-950/80 border-b border-white/5">
          {consistencyIssues.length === 0 ? (
            <div className="flex items-center justify-between text-xs text-emerald-300">
              <span className="flex items-center gap-1.5 font-medium">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                自洽性审计通过：{engine.toUpperCase()} / OS / GPU / UA 逻辑 100% 一致
              </span>
              <span className="font-mono text-emerald-400/90">
                {formatFingerprintBadge(fp.seed)}
              </span>
            </div>
          ) : (
            <div className="space-y-1">
              {consistencyIssues.map((iss, idx) => (
                <div
                  key={idx}
                  className={`flex items-start gap-2 text-xs ${
                    iss.level === 'error' ? 'text-rose-300' : 'text-amber-300'
                  }`}
                >
                  {iss.level === 'error' ? (
                    <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
                  )}
                  <span>{iss.message}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Tabs */}
        <div className="px-6 pt-3 flex gap-2 border-b border-white/10 bg-slate-900/40">
          {[
            { id: 'identity', label: '1. 基础身份与引擎', icon: UserCheck },
            { id: 'fingerprint', label: '2. 指纹与反追踪护盾', icon: Fingerprint },
            { id: 'network', label: '3. 网络出口与防泄露', icon: Globe },
          ].map((tab) => {
            const Icon = tab.icon;
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id as typeof activeTab)}
                className={`flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold border-b-2 transition cursor-pointer ${
                  active
                    ? 'border-emerald-400 text-emerald-300'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5" />
                {tab.label}
              </button>
            );
          })}
        </div>

        {/* Body */}
        <form onSubmit={handleSubmit} className="flex-1 overflow-y-auto p-6 space-y-5">
          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}

          {activeTab === 'identity' && (
            <div className="space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  分身名称 *
                </label>
                <input
                  type="text"
                  autoFocus
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="例如：网购比价防杀熟 / 医疗健康检索 / Firefox 独立研究舱"
                  className="w-full rounded-xl bg-slate-950 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-400"
                />
              </div>

              {/* Dual Browser Engine Selector */}
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  隔离浏览器引擎（Chromium / Firefox 双栈原生支持）
                </label>
                <div className="grid grid-cols-2 gap-3">
                  <button
                    type="button"
                    onClick={() => handleEngineSwitch('chromium')}
                    className={`text-left p-3 rounded-xl border transition cursor-pointer ${
                      engine === 'chromium'
                        ? 'border-emerald-500/60 bg-emerald-500/10'
                        : 'border-white/10 bg-slate-950/60 hover:border-white/20'
                    }`}
                  >
                    <div className="text-xs font-bold text-white">
                      Chromium 反指纹引擎
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      支持 fingerprint-chromium C++ 补丁 + CDP 分域加噪 + MV3 护盾
                    </div>
                  </button>

                  <button
                    type="button"
                    onClick={() => handleEngineSwitch('firefox')}
                    className={`text-left p-3 rounded-xl border transition cursor-pointer ${
                      engine === 'firefox'
                        ? 'border-orange-500/60 bg-orange-500/10'
                        : 'border-white/10 bg-slate-950/60 hover:border-white/20'
                    }`}
                  >
                    <div className="text-xs font-bold text-white flex items-center justify-between">
                      <span>Firefox / Camoufox 引擎</span>
                      {!firefoxReady && (
                        <span className="text-[10px] text-amber-300">需先绑定内核</span>
                      )}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      Gecko dFPI 全量分区 Cookie + FPP 指纹保护 + Camoufox 原生参数
                    </div>
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    所属隔离分组
                  </label>
                  <select
                    value={groupId}
                    onChange={(e) => setGroupId(e.target.value)}
                    className="w-full rounded-xl bg-slate-950 border border-white/15 px-3 py-2.5 text-sm text-white"
                  >
                    {groups.map((g) => (
                      <option key={g.id} value={g.id}>
                        {g.name}
                      </option>
                    ))}
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    状态标识主题色
                  </label>
                  <div className="flex items-center gap-2.5 pt-1.5">
                    {(
                      [
                        ['emerald', 'bg-emerald-500'],
                        ['cyan', 'bg-cyan-500'],
                        ['indigo', 'bg-indigo-500'],
                        ['amber', 'bg-amber-500'],
                        ['rose', 'bg-rose-500'],
                      ] as const
                    ).map(([colorKey, bgCls]) => (
                      <button
                        key={colorKey}
                        type="button"
                        onClick={() => setAccentColor(colorKey)}
                        className={`w-7 h-7 rounded-full ${bgCls} transition cursor-pointer ${
                          accentColor === colorKey
                            ? 'ring-2 ring-white ring-offset-2 ring-offset-slate-900 scale-110'
                            : 'opacity-55 hover:opacity-90'
                        }`}
                      />
                    ))}
                  </div>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  启动默认页面
                </label>
                <select
                  value={startPageMode}
                  onChange={(e) => setStartPageMode(e.target.value as StartPageMode)}
                  className="w-full rounded-xl bg-slate-950 border border-white/15 px-3 py-2.5 text-sm text-white"
                >
                  <option value="shield_dashboard">
                    内置离线隐私自检仪表盘（推荐 · 零外部请求 · 实时校验指纹）
                  </option>
                  <option value="blank">纯净空白页 (about:blank)</option>
                  <option value="custom">自定义启动网址</option>
                </select>
                {startPageMode === 'custom' && (
                  <input
                    type="url"
                    value={customStartUrl}
                    onChange={(e) => setCustomStartUrl(e.target.value)}
                    placeholder="https://duckduckgo.com"
                    className="mt-2 w-full rounded-xl bg-slate-950 border border-white/15 px-3.5 py-2 text-sm text-white"
                  />
                )}
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  加密隐私备注（仅保存在 HKDF-AES-256-GCM 密文保险库内）
                </label>
                <textarea
                  rows={3}
                  value={notes}
                  onChange={(e) => setNotes(e.target.value)}
                  placeholder="记录该分身的专属身份说明或注意事项..."
                  className="w-full rounded-xl bg-slate-950 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-400"
                />
              </div>
            </div>
          )}

          {activeTab === 'fingerprint' && (
            <div className="space-y-4">
              <div className="flex items-center justify-between bg-slate-950/70 p-3.5 rounded-xl border border-white/10">
                <div>
                  <div className="text-xs text-slate-400">64-bit 主指纹隔离种子</div>
                  <div className="font-mono text-sm font-bold text-emerald-400 mt-0.5">
                    {fp.seed} ({formatFingerprintBadge(fp.seed)})
                  </div>
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    onClick={() => setFp({ ...fp, seed: generateHexSeed() })}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-white border border-white/10 cursor-pointer"
                  >
                    <Dices className="w-3.5 h-3.5 text-emerald-400" />
                    仅重摇种子
                  </button>
                  <button
                    type="button"
                    onClick={handleRerollTemplate}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 text-xs text-emerald-300 border border-emerald-500/40 cursor-pointer"
                  >
                    一键生成整套真实模板
                  </button>
                </div>
              </div>

              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-300">硬件与系统伪装参数</span>
                <button
                  type="button"
                  onClick={() => setExpertMode(!expertMode)}
                  className="text-xs text-emerald-400 hover:underline cursor-pointer"
                >
                  {expertMode ? '切换回智能安全模式' : '展开专家细粒度参数'}
                </button>
              </div>

              <div className="grid grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-400 mb-1">操作系统特征</label>
                  <select
                    value={fp.osPreset}
                    onChange={(e) => handleChangeOsPreset(e.target.value as OSPlatformPreset)}
                    className="w-full rounded-lg bg-slate-950 border border-white/15 px-3 py-2 text-xs text-white"
                  >
                    <option value="win11">Windows 11 (64-bit)</option>
                    <option value="win10">Windows 10 (64-bit)</option>
                    <option value="macos">macOS Sonoma / Sequoia</option>
                    <option value="linux">Linux x86_64</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs text-slate-400 mb-1">CPU 核心与内存组合</label>
                  <select
                    value={`${fp.hardwareConcurrency}-${fp.deviceMemoryGb}`}
                    onChange={(e) => {
                      const [c, m] = e.target.value.split('-').map(Number);
                      setFp({
                        ...fp,
                        hardwareConcurrency: c as FingerprintConfig['hardwareConcurrency'],
                        deviceMemoryGb: m as FingerprintConfig['deviceMemoryGb'],
                      });
                    }}
                    className="w-full rounded-lg bg-slate-950 border border-white/15 px-3 py-2 text-xs text-white"
                  >
                    {HARDWARE_COMBOS.map((hc) => (
                      <option
                        key={`${hc.cores}-${hc.memoryGb}`}
                        value={`${hc.cores}-${hc.memoryGb}`}
                      >
                        {hc.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">WebGL 显卡驱动模板</label>
                <select
                  value={fp.webglRenderer}
                  onChange={(e) => {
                    const preset = REALISTIC_GPU_PRESETS.find(
                      (g) => g.renderer === e.target.value,
                    );
                    if (preset) {
                      setFp({
                        ...fp,
                        webglVendor: preset.vendor,
                        webglRenderer: preset.renderer,
                      });
                    }
                  }}
                  className="w-full rounded-lg bg-slate-950 border border-white/15 px-3 py-2 text-xs text-white"
                >
                  {REALISTIC_GPU_PRESETS.map((g) => (
                    <option key={g.renderer} value={g.renderer}>
                      {g.label}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-xs text-slate-400 mb-1">屏幕视口分辨率</label>
                <select
                  value={`${fp.screenWidth}x${fp.screenHeight}`}
                  onChange={(e) => {
                    const scr = SCREEN_PRESETS.find(
                      (s) => `${s.width}x${s.height}` === e.target.value,
                    );
                    if (scr) {
                      setFp({
                        ...fp,
                        screenWidth: scr.width,
                        screenHeight: scr.height,
                        deviceScaleFactor: scr.scale,
                      });
                    }
                  }}
                  className="w-full rounded-lg bg-slate-950 border border-white/15 px-3 py-2 text-xs text-white"
                >
                  {SCREEN_PRESETS.map((s) => (
                    <option key={`${s.width}x${s.height}`} value={`${s.width}x${s.height}`}>
                      {s.label}
                    </option>
                  ))}
                </select>
              </div>

              {expertMode && (
                <div>
                  <label className="block text-xs text-slate-400 mb-1">自定义 User-Agent</label>
                  <input
                    type="text"
                    value={fp.userAgent}
                    onChange={(e) => setFp({ ...fp, userAgent: e.target.value })}
                    className="w-full rounded-lg bg-slate-950 border border-white/15 px-3 py-2 text-xs font-mono text-slate-200"
                  />
                </div>
              )}

              <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-2.5">
                <div className="text-xs font-semibold text-white mb-1">
                  纵深反追踪与加噪护盾开关（默认保留恶意钓鱼网站防护）
                </div>
                {(
                  [
                    ['canvasNoise', 'Canvas 2D 分域确定性微噪点 / FPP 画布保护'],
                    ['webglNoise', 'WebGL 像素与着色器微扰动'],
                    ['audioNoise', 'AudioContext 声学采样确定性加噪'],
                    ['clientRectsNoise', 'DOMRect 几何边界亚像素加噪'],
                    ['blockBatteryAndDeviceApis', '封锁高熵硬件接口 (Battery / WebUSB / Bluetooth)'],
                    ['blockTrackers', '启用反追踪器拦截 (MV3 规则集 / Firefox ETP)'],
                    ['stripTrackingParams', '自动净化网址追踪后缀 (剥离 utm_* / fbclid / gclid)'],
                    ['sendGlobalPrivacyControl', '声明 Sec-GPC: 1 法定禁止出售/共享个人隐私信号'],
                  ] as const
                ).map(([key, label]) => (
                  <label
                    key={key}
                    className="flex items-center justify-between text-xs text-slate-300 cursor-pointer py-0.5"
                  >
                    <span>{label}</span>
                    <input
                      type="checkbox"
                      checked={fp[key]}
                      onChange={(e) => setFp({ ...fp, [key]: e.target.checked })}
                      className="accent-emerald-500 w-4 h-4"
                    />
                  </label>
                ))}

                {engine === 'chromium' && (
                  <label className="flex items-start justify-between gap-3 text-xs text-amber-200/90 cursor-pointer pt-2 mt-2 border-t border-white/10">
                    <div>
                      <div className="font-medium">
                        启用 CDP 调试协议脚本注入（默认关闭以兼容 Google 账号登录）
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        开启 `--remote-debugging-port` 会被 Google 登录判定为“浏览器不安全”。使用 `fingerprint-chromium` 内核时由 C++ 原生防指纹，无需开启此项。
                      </div>
                    </div>
                    <input
                      type="checkbox"
                      checked={Boolean(fp.enableCdpInjection)}
                      onChange={(e) =>
                        setFp({ ...fp, enableCdpInjection: e.target.checked })
                      }
                      className="accent-amber-500 w-4 h-4 mt-0.5 shrink-0"
                    />
                  </label>
                )}
              </div>
            </div>
          )}

          {activeTab === 'network' && (
            <div className="space-y-4">
              <div className="grid grid-cols-3 gap-2">
                {(
                  [
                    ['direct', '本机直连'],
                    ['saved_proxy', '代理库节点'],
                    ['custom_proxy', '独立配置代理'],
                  ] as Array<[ConnectionMode, string]>
                ).map(([mode, label]) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setNetCfg({ ...netCfg, mode })}
                    className={`py-2 px-3 rounded-xl border text-xs font-semibold transition cursor-pointer ${
                      netCfg.mode === mode
                        ? 'border-emerald-500/60 bg-emerald-500/15 text-emerald-300'
                        : 'border-white/10 bg-slate-950/60 text-slate-400 hover:text-white'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              {netCfg.mode === 'direct' && (
                <div className="rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-xs text-amber-200">
                  当前为直连模式：硬件指纹、Cookie 与跨站追踪已完全隔离，但目标网站仍可见本机公网 IP。如需隐藏网络出口，请绑定 SOCKS5/HTTP 代理。
                </div>
              )}

              {netCfg.mode === 'saved_proxy' && (
                <div>
                  <label className="block text-xs text-slate-400 mb-1.5">选择加密代理库节点</label>
                  {proxies.length === 0 ? (
                    <p className="text-xs text-rose-300 bg-rose-500/10 border border-rose-500/30 rounded-lg p-3">
                      代理库暂无节点，请切换到「独立配置代理」或在左侧「代理节点库」中添加。
                    </p>
                  ) : (
                    <select
                      value={netCfg.savedProxyId || ''}
                      onChange={(e) => setNetCfg({ ...netCfg, savedProxyId: e.target.value })}
                      className="w-full rounded-xl bg-slate-950 border border-white/15 px-3 py-2.5 text-xs text-white"
                    >
                      <option value="">-- 请选择代理节点 --</option>
                      {proxies.map((px) => (
                        <option key={px.id} value={px.id}>
                          {px.name} ({px.protocol.toUpperCase()}://{px.host}:{px.port}
                          {px.lastCountry ? ` · ${px.lastCountry}` : ''})
                        </option>
                      ))}
                    </select>
                  )}
                </div>
              )}

              {netCfg.mode === 'custom_proxy' && netCfg.customProxy && (
                <div className="space-y-3 rounded-xl border border-white/10 bg-slate-950/60 p-4">
                  <div className="grid grid-cols-3 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">协议</label>
                      <select
                        value={netCfg.customProxy.protocol}
                        onChange={(e) =>
                          setNetCfg({
                            ...netCfg,
                            customProxy: {
                              ...netCfg.customProxy!,
                              protocol: e.target.value as ProxyProtocol,
                            },
                          })
                        }
                        className="w-full rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
                      >
                        <option value="socks5">SOCKS5 (远程 DNS)</option>
                        <option value="http">HTTP CONNECT</option>
                        <option value="https">HTTPS TLS</option>
                      </select>
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">主机 / IP</label>
                      <input
                        type="text"
                        value={netCfg.customProxy.host}
                        onChange={(e) =>
                          setNetCfg({
                            ...netCfg,
                            customProxy: {
                              ...netCfg.customProxy!,
                              host: e.target.value.trim(),
                            },
                          })
                        }
                        placeholder="127.0.0.1"
                        className="w-full rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">端口</label>
                      <input
                        type="number"
                        value={netCfg.customProxy.port}
                        onChange={(e) =>
                          setNetCfg({
                            ...netCfg,
                            customProxy: {
                              ...netCfg.customProxy!,
                              port: Number(e.target.value),
                            },
                          })
                        }
                        className="w-full rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
                      />
                    </div>
                  </div>

                  <div className="grid grid-cols-2 gap-2.5">
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        认证账号 (选填)
                      </label>
                      <input
                        type="text"
                        value={netCfg.customProxy.username || ''}
                        onChange={(e) =>
                          setNetCfg({
                            ...netCfg,
                            customProxy: { ...netCfg.customProxy!, username: e.target.value },
                          })
                        }
                        className="w-full rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
                      />
                    </div>
                    <div>
                      <label className="block text-[11px] text-slate-400 mb-1">
                        认证密码 {hadExistingCustomPassword && !clearStoredPassword ? '(主进程已加密保管)' : '(选填)'}
                      </label>
                      <input
                        type="password"
                        value={customPasswordInput}
                        onChange={(e) => {
                          setCustomPasswordInput(e.target.value);
                          if (e.target.value) setClearStoredPassword(false);
                        }}
                        placeholder={
                          hadExistingCustomPassword && !clearStoredPassword
                            ? '留空则保持原加密密码不变'
                            : '输入代理密码...'
                        }
                        className="w-full rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
                      />
                    </div>
                  </div>
                </div>
              )}

              <div>
                <button
                  type="button"
                  disabled={probing}
                  onClick={handleTestNetwork}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-xs font-semibold cursor-pointer disabled:opacity-50"
                >
                  <Zap className="w-3.5 h-3.5 text-cyan-400" />
                  {probing ? '正在经由隔离隧道探测出口 IP 与时区...' : '实测网络出口并同步地理环境'}
                </button>

                {probeResult && (
                  <div
                    className={`mt-2.5 rounded-xl border p-3 text-xs ${
                      probeResult.ok
                        ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                        : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                    }`}
                  >
                    {probeResult.ok ? (
                      <div className="space-y-1">
                        <div className="font-semibold">
                          ✓ 隧道连通正常 ({probeResult.latencyMs} ms) · 出口 IP:{' '}
                          <span className="font-mono">{probeResult.exitIp}</span>
                        </div>
                        <div className="text-[11px] text-emerald-300/90">
                          地区: {probeResult.country} {probeResult.city} · 自动匹配时区:{' '}
                          {probeResult.timezone}
                        </div>
                      </div>
                    ) : (
                      <div>✗ 连接失败: {probeResult.error}</div>
                    )}
                  </div>
                )}
              </div>

              <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-3">
                <div className="text-xs font-semibold text-white">防网络身份穿帮与熔断策略</div>

                <label className="flex items-center justify-between text-xs text-slate-300 cursor-pointer">
                  <span>Geo-Sync：启动时根据出口 IP 自动锁定浏览器时区、语言与经纬度</span>
                  <input
                    type="checkbox"
                    checked={netCfg.autoGeoSync}
                    onChange={(e) => setNetCfg({ ...netCfg, autoGeoSync: e.target.checked })}
                    className="accent-emerald-500 w-4 h-4"
                  />
                </label>

                <label className="flex items-center justify-between text-xs text-slate-300 cursor-pointer">
                  <span>
                    Fail-Closed 断流熔断：代理异常时严禁启动或回退本机直连（零真实 IP 泄露）
                  </span>
                  <input
                    type="checkbox"
                    checked={netCfg.failClosedKillSwitch}
                    onChange={(e) =>
                      setNetCfg({ ...netCfg, failClosedKillSwitch: e.target.checked })
                    }
                    className="accent-emerald-500 w-4 h-4"
                  />
                </label>

                <div>
                  <label className="block text-[11px] text-slate-400 mb-1">
                    加密 DNS (DNS-over-HTTPS) 提供商
                  </label>
                  <select
                    value={netCfg.dohEndpoint}
                    onChange={(e) => setNetCfg({ ...netCfg, dohEndpoint: e.target.value })}
                    className="w-full rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-xs text-white"
                  >
                    {DOH_PRESETS.map((d) => (
                      <option key={d.url} value={d.url}>
                        {d.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          )}
        </form>

        {/* Footer */}
        <div className="px-6 py-4 border-t border-white/10 flex justify-end gap-3 bg-slate-950/60">
          <button
            type="button"
            onClick={onClose}
            className="px-4 py-2 rounded-xl border border-white/10 text-xs text-slate-300 hover:bg-white/5 cursor-pointer"
          >
            取消
          </button>
          <button
            type="button"
            onClick={handleSubmit}
            disabled={saving}
            className="px-5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs disabled:opacity-50 cursor-pointer"
          >
            {saving ? '正在加密写入保险库...' : '加密保存隐私分身'}
          </button>
        </div>
      </div>
    </div>
  );
};
