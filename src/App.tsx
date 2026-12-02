import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  ChevronDown,
  Copy,
  Eraser,
  Flame,
  FolderPlus,
  Globe,
  Layers,
  Lock,
  MoreHorizontal,
  Play,
  Plus,
  RefreshCw,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  Square,
  Trash2,
} from 'lucide-react';
import { OnboardingWizard } from './components/OnboardingWizard.tsx';
import { ProfileDrawer } from './components/ProfileDrawer.tsx';
import { ProxyVaultModal } from './components/ProxyVaultModal.tsx';
import { SecuritySettingsModal } from './components/SecuritySettingsModal.tsx';
import { VaultLockScreen } from './components/VaultLockScreen.tsx';
import { formatFingerprintBadge } from './shared/fingerprintPresets.ts';
import type {
  ActiveSessionRuntime,
  BrowserEngineKind,
  CrashResidualItem,
  PublicPrivacyProfile,
  PublicVaultView,
  SessionFeedbackEvent,
  VaultStatusSnapshot,
} from './shared/types.ts';

function formatBytes(bytes: number): string {
  if (!bytes || bytes <= 0) return '纯净新建态 (0 KB)';
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB 已加密`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB 已加密`;
}

function formatRelativeTime(ts?: number): string {
  if (!ts) return '尚未使用';
  const diffMin = Math.floor((Date.now() - ts) / 60000);
  if (diffMin < 1) return '刚刚封存';
  if (diffMin < 60) return `${diffMin} 分钟前`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr} 小时前`;
  return `${Math.floor(diffHr / 24)} 天前`;
}

const ACCENT_RING: Record<PublicPrivacyProfile['accentColor'], string> = {
  emerald: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  indigo: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
  amber: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  rose: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
};

export const App: React.FC = () => {
  const [status, setStatus] = useState<VaultStatusSnapshot | null>(null);
  const [vaultData, setVaultData] = useState<PublicVaultView | null>(null);
  const [sessions, setSessions] = useState<ActiveSessionRuntime[]>([]);

  const [selectedGroup, setSelectedGroup] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<PublicPrivacyProfile | null>(null);
  const [proxyModalOpen, setProxyModalOpen] = useState(false);
  const [settingsModalOpen, setSettingsModalOpen] = useState(false);

  const [burnerMenuOpen, setBurnerMenuOpen] = useState(false);
  const [cardMenuId, setCardMenuId] = useState<string | null>(null);

  const [rotateTarget, setRotateTarget] = useState<PublicPrivacyProfile | null>(null);
  const [rotateWipeCookies, setRotateWipeCookies] = useState(true);

  const [addingGroup, setAddingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');

  const [bannerError, setBannerError] = useState('');
  const [lastFeedback, setLastFeedback] = useState<SessionFeedbackEvent | null>(null);
  const [busyIds, setBusyIds] = useState<Record<string, boolean>>({});

  const refreshAll = useCallback(async () => {
    const snap = await window.browseNest.getVaultStatus();
    setStatus(snap);
    if (snap.initialized && snap.unlocked) {
      const full = await window.browseNest.getVaultData();
      setVaultData(full.vault);
      setSessions(full.sessions);
    } else {
      setVaultData(null);
    }
  }, []);

  useEffect(() => {
    void refreshAll();
    const unsubSessions = window.browseNest.onSessionsChanged((list) => {
      setSessions(list);
      void window.browseNest.getVaultStatus().then((snap) => {
        setStatus(snap);
        if (snap.unlocked) {
          void window.browseNest.getVaultData().then((d) => setVaultData(d.vault));
        }
      });
    });
    const unsubLock = window.browseNest.onVaultLocked(() => {
      setVaultData(null);
      void window.browseNest.getVaultStatus().then(setStatus);
    });
    const unsubFeedback = window.browseNest.onSessionFeedback((ev) => {
      setLastFeedback(ev);
    });
    return () => {
      unsubSessions();
      unsubLock();
      unsubFeedback();
    };
  }, [refreshAll]);

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'l') {
        e.preventDefault();
        void window.browseNest.lockVault().then((s) => {
          setVaultData(null);
          setStatus(s);
        });
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, []);

  const sessionMap = useMemo(() => {
    const map = new Map<string, ActiveSessionRuntime>();
    for (const s of sessions) map.set(s.profileId, s);
    return map;
  }, [sessions]);

  const residualByProfileMap = useMemo(() => {
    const map = new Map<string, CrashResidualItem>();
    for (const r of status?.crashResiduals ?? []) {
      map.set(r.profileId, r);
    }
    return map;
  }, [status]);

  const burnerSessions = useMemo(
    () => sessions.filter((s) => s.isBurner),
    [sessions],
  );

  const filteredProfiles = useMemo(() => {
    if (!vaultData) return [];
    const q = searchQuery.trim().toLowerCase();
    return vaultData.profiles.filter((p) => {
      if (selectedGroup === 'running' && !sessionMap.has(p.id)) return false;
      if (
        selectedGroup !== 'all' &&
        selectedGroup !== 'running' &&
        p.groupId !== selectedGroup
      ) {
        return false;
      }
      if (!q) return true;
      return (
        p.name.toLowerCase().includes(q) ||
        p.encryptedNotes.toLowerCase().includes(q) ||
        p.fingerprint.seed.toLowerCase().includes(q)
      );
    });
  }, [vaultData, selectedGroup, searchQuery, sessionMap]);

  if (!status) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#090D16] text-slate-400 text-sm">
        正在自检零信任安全沙盒...
      </div>
    );
  }

  if (!status.initialized) {
    return (
      <OnboardingWizard
        onInitialized={(next) => {
          setStatus(next);
          void refreshAll();
        }}
      />
    );
  }

  if (!status.unlocked || !vaultData) {
    return (
      <VaultLockScreen
        status={status}
        onUnlocked={(next) => {
          setStatus(next);
          void refreshAll();
        }}
        onRefreshStatus={() => void refreshAll()}
      />
    );
  }

  const handleLaunchProfile = async (profileId: string) => {
    setBannerError('');
    setBusyIds((prev) => ({ ...prev, [profileId]: true }));
    try {
      await window.browseNest.launchProfile(profileId);
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : '启动分身失败');
    } finally {
      setBusyIds((prev) => ({ ...prev, [profileId]: false }));
    }
  };

  const handleStopSession = async (profileId: string) => {
    setBannerError('');
    setBusyIds((prev) => ({ ...prev, [profileId]: true }));
    try {
      await window.browseNest.stopSession(profileId);
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : '关闭分身失败');
    } finally {
      setBusyIds((prev) => ({ ...prev, [profileId]: false }));
    }
  };

  const handleResolveResidual = async (
    runId: string,
    action: 'recover_and_seal' | 'shred_discard',
  ) => {
    setBannerError('');
    setBusyIds((prev) => ({ ...prev, [runId]: true }));
    try {
      await window.browseNest.resolveCrashResidual(runId, action);
      await refreshAll();
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : '处理待封存目录失败');
      await refreshAll();
    } finally {
      setBusyIds((prev) => ({ ...prev, [runId]: false }));
    }
  };

  const handleLaunchBurner = async (opts?: {
    engine?: BrowserEngineKind;
    savedProxyId?: string;
  }) => {
    setBurnerMenuOpen(false);
    setBannerError('');
    try {
      await window.browseNest.launchBurner(opts);
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : '启动一次性阅后即焚窗口失败');
    }
  };

  const handleConfirmRotate = async () => {
    if (!rotateTarget) return;
    setBannerError('');
    try {
      await window.browseNest.rotateProfileFingerprint(
        rotateTarget.id,
        rotateWipeCookies,
      );
      setRotateTarget(null);
      await refreshAll();
    } catch (e) {
      setBannerError(e instanceof Error ? e.message : '一键换脸失败');
    }
  };

  const handleAddGroup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newGroupName.trim()) return;
    const nextGroups = [
      ...vaultData.groups,
      {
        id: `grp_${Date.now().toString(36)}`,
        name: newGroupName.trim(),
        icon: 'folder',
      },
    ];
    await window.browseNest.saveGroups(nextGroups);
    setNewGroupName('');
    setAddingGroup(false);
    await refreshAll();
  };

  const getProxySummary = (
    p: PublicPrivacyProfile,
  ): { text: string; proxied: boolean } => {
    if (p.network.mode === 'direct') {
      return { text: '本机直连 · WebRTC 已封堵', proxied: false };
    }
    if (p.network.mode === 'saved_proxy') {
      const node = vaultData.proxies.find((n) => n.id === p.network.savedProxyId);
      if (!node) return { text: '绑定代理解析异常 (Fail-Closed 保护)', proxied: true };
      return {
        text: `${node.name}${node.lastCountry ? ` · ${node.lastCountry}` : ''}`,
        proxied: true,
      };
    }
    return {
      text: `${p.network.customProxy?.protocol.toUpperCase()} · ${p.network.customProxy?.host}:${p.network.customProxy?.port}`,
      proxied: true,
    };
  };

  return (
    <div
      className="h-screen flex bg-[#090D16] text-slate-100 select-none"
      onClick={() => {
        setBurnerMenuOpen(false);
        setCardMenuId(null);
      }}
    >
      {/* Left Sidebar */}
      <aside className="w-60 shrink-0 border-r border-white/10 bg-[#0B101C] flex flex-col justify-between p-4">
        <div className="space-y-6">
          <div className="flex items-center justify-between px-1">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <div className="text-sm font-bold text-white tracking-tight">BrowseNest</div>
                <div className="text-[10px] text-emerald-400/90 font-medium">
                  零信任双栈隐私舱
                </div>
              </div>
            </div>
            <button
              type="button"
              title="立即抹除内存密钥并锁定 (Ctrl+L)"
              onClick={async () => {
                const next = await window.browseNest.lockVault();
                setVaultData(null);
                setStatus(next);
              }}
              className="p-1.5 rounded-lg text-slate-400 hover:text-amber-300 hover:bg-amber-500/10 border border-transparent hover:border-amber-500/30 transition cursor-pointer"
            >
              <Lock className="w-4 h-4" />
            </button>
          </div>

          <div className="space-y-1">
            <div className="px-2 pb-1 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
              身份隔离空间
            </div>
            <button
              type="button"
              onClick={() => setSelectedGroup('all')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium transition cursor-pointer ${
                selectedGroup === 'all'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                  : 'text-slate-300 hover:bg-white/5'
              }`}
            >
              <span className="flex items-center gap-2">
                <Layers className="w-3.5 h-3.5" />
                全部持久分身
              </span>
              <span className="text-[11px] opacity-75">{vaultData.profiles.length}</span>
            </button>

            <button
              type="button"
              onClick={() => setSelectedGroup('running')}
              className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium transition cursor-pointer ${
                selectedGroup === 'running'
                  ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                  : 'text-slate-300 hover:bg-white/5'
              }`}
            >
              <span className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                活跃运行中
              </span>
              <span className="text-[11px] text-emerald-400 font-semibold">
                {sessions.length}
              </span>
            </button>

            {vaultData.groups.map((g) => {
              const cnt = vaultData.profiles.filter((p) => p.groupId === g.id).length;
              return (
                <button
                  key={g.id}
                  type="button"
                  onClick={() => setSelectedGroup(g.id)}
                  className={`w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs font-medium transition cursor-pointer ${
                    selectedGroup === g.id
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'text-slate-400 hover:text-slate-200 hover:bg-white/5'
                  }`}
                >
                  <span className="truncate"># {g.name}</span>
                  <span className="text-[11px] opacity-65">{cnt}</span>
                </button>
              );
            })}

            {addingGroup ? (
              <form onSubmit={handleAddGroup} className="pt-1">
                <input
                  type="text"
                  autoFocus
                  value={newGroupName}
                  onChange={(e) => setNewGroupName(e.target.value)}
                  onBlur={() => !newGroupName && setAddingGroup(false)}
                  placeholder="输入分组名回车..."
                  className="w-full rounded-lg bg-slate-950 border border-emerald-500/50 px-2.5 py-1.5 text-xs text-white focus:outline-none"
                />
              </form>
            ) : (
              <button
                type="button"
                onClick={() => setAddingGroup(true)}
                className="w-full flex items-center gap-2 px-3 py-1.5 rounded-xl text-xs text-slate-500 hover:text-slate-300 cursor-pointer"
              >
                <FolderPlus className="w-3.5 h-3.5" />
                新建隔离分组
              </button>
            )}
          </div>
        </div>

        {/* Bottom Infrastructure Controls */}
        <div className="space-y-2 border-t border-white/10 pt-3">
          <button
            type="button"
            onClick={() => setProxyModalOpen(true)}
            className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs text-slate-300 hover:bg-white/5 cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <Globe className="w-3.5 h-3.5 text-cyan-400" />
              加密代理节点库
            </span>
            <span className="text-[11px] px-1.5 py-0.5 rounded bg-slate-800 text-cyan-300">
              {vaultData.proxies.length}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setSettingsModalOpen(true)}
            className="w-full flex items-center justify-between px-3 py-2 rounded-xl text-xs text-slate-300 hover:bg-white/5 cursor-pointer"
          >
            <span className="flex items-center gap-2">
              <Settings className="w-3.5 h-3.5 text-slate-400" />
              安全、备份与双内核设置
            </span>
          </button>

          <div
            onClick={() => setSettingsModalOpen(true)}
            className={`mt-2 p-2.5 rounded-xl border text-[11px] cursor-pointer transition space-y-1 ${
              status.kernelReady || status.firefoxReady
                ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
            }`}
          >
            <div className="flex items-center justify-between">
              <span className="font-semibold">Chromium:</span>
              <span className={status.kernelReady ? 'text-emerald-400' : 'text-slate-500'}>
                {status.kernelReady ? '● 已就绪' : '未绑定'}
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="font-semibold">Firefox:</span>
              <span className={status.firefoxReady ? 'text-orange-300' : 'text-slate-500'}>
                {status.firefoxReady ? '● 已就绪' : '未绑定'}
              </span>
            </div>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="flex-1 flex flex-col min-w-0">
        {/* Top Action Bar */}
        <header className="px-7 py-4 border-b border-white/10 bg-[#0B101C]/60 flex items-center justify-between gap-4">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-500 absolute left-3.5 top-2.5" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="检索加密分身名称、备注或指纹种子..."
              className="w-full rounded-xl bg-slate-950 border border-white/10 pl-10 pr-4 py-2 text-xs text-white focus:outline-none focus:border-emerald-400"
            />
          </div>

          <div className="flex items-center gap-3">
            <div
              className="relative flex items-center"
              onClick={(e) => e.stopPropagation()}
            >
              <button
                type="button"
                onClick={() => handleLaunchBurner()}
                className="inline-flex items-center gap-1.5 pl-4 pr-3 py-2 rounded-l-xl bg-violet-600 hover:bg-violet-500 text-white text-xs font-bold transition cursor-pointer"
              >
                <Flame className="w-3.5 h-3.5" />
                临时浏览
              </button>
              <button
                type="button"
                onClick={() => setBurnerMenuOpen(!burnerMenuOpen)}
                className="px-2 py-2 rounded-r-xl bg-violet-700 hover:bg-violet-500 border-l border-violet-400/30 text-white text-xs cursor-pointer"
              >
                <ChevronDown className="w-3.5 h-3.5" />
              </button>

              {burnerMenuOpen && (
                <div className="absolute right-0 top-11 w-68 rounded-xl border border-white/15 bg-slate-900 shadow-2xl p-1.5 z-30 space-y-0.5">
                  <div className="px-2.5 py-1 text-[10px] text-slate-400 font-semibold">
                    选择阅后即焚引擎与网络出口
                  </div>
                  <button
                    type="button"
                    onClick={() => handleLaunchBurner({ engine: 'chromium' })}
                    className="w-full text-left px-3 py-2 rounded-lg text-xs text-slate-200 hover:bg-violet-500/20 cursor-pointer"
                  >
                    ⚡ Chromium 阅后即焚（本机直连）
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLaunchBurner({ engine: 'firefox' })}
                    className="w-full text-left px-3 py-2 rounded-lg text-xs text-orange-200 hover:bg-violet-500/20 cursor-pointer"
                  >
                    🦊 Firefox 阅后即焚（本机直连）
                  </button>
                  {vaultData.proxies.map((px) => (
                    <button
                      key={px.id}
                      type="button"
                      onClick={() => handleLaunchBurner({ savedProxyId: px.id })}
                      className="w-full text-left px-3 py-2 rounded-lg text-xs text-cyan-200 hover:bg-violet-500/20 truncate cursor-pointer"
                    >
                      🌐 经由 {px.name} ({px.protocol.toUpperCase()})
                    </button>
                  ))}
                </div>
              )}
            </div>

            <button
              type="button"
              onClick={() => {
                setEditingProfile(null);
                setDrawerOpen(true);
              }}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs transition cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              新建常用空间
            </button>
          </div>
        </header>

        {/* Alerts: Feedback, Error & Pending-Seal / Needs-Inspection / External-Alive Recovery */}
        <div className="px-7 pt-4 space-y-2.5">
          {lastFeedback && (
            <div
              className={`rounded-xl border px-4 py-3 text-xs flex items-start justify-between gap-4 ${
                lastFeedback.outcome === 'saved'
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                  : lastFeedback.outcome === 'cleaned'
                    ? 'border-violet-500/40 bg-violet-500/10 text-violet-200'
                    : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              }`}
            >
              <div>
                <div className="font-semibold">{lastFeedback.message}</div>
                <div className="text-[11px] opacity-85 mt-0.5">
                  {lastFeedback.downloadsNotice}
                </div>
              </div>
              <button
                type="button"
                onClick={() => setLastFeedback(null)}
                className="opacity-75 hover:opacity-100 shrink-0 cursor-pointer"
              >
                知道了
              </button>
            </div>
          )}

          {bannerError && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200 flex items-center justify-between">
              <span>{bannerError}</span>
              <button
                type="button"
                onClick={() => setBannerError('')}
                className="text-rose-300 hover:text-white ml-4 cursor-pointer"
              >
                关闭
              </button>
            </div>
          )}

          {status.crashResiduals.map((res) => (
            <div
              key={res.runId}
              className={`rounded-xl border px-4 py-3 text-xs flex items-center justify-between gap-4 ${
                res.status === 'running_external'
                  ? 'border-cyan-500/40 bg-cyan-500/10 text-cyan-200'
                  : res.status === 'needs_inspection'
                    ? 'border-rose-500/40 bg-rose-500/10 text-rose-200'
                    : 'border-amber-500/40 bg-amber-500/10 text-amber-200'
              }`}
            >
              <div className="flex items-start gap-2 min-w-0">
                {res.status === 'pending_seal' ? (
                  <Archive className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                ) : (
                  <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                )}
                <div className="min-w-0">
                  <div className="font-bold">
                    {res.status === 'pending_seal' &&
                      `[待封存] 分身「${res.profileName}」的登录态与站点数据已完整保留`}
                    {res.status === 'needs_inspection' &&
                      `[待核查] 发现未标记或标记受损目录「${res.profileName}」`}
                    {res.status === 'running_external' &&
                      `[外部存活运行中] 检测到浏览器窗口「${res.profileName}」仍在运行 (PID: ${res.browserPid ?? '占用中'})`}
                  </div>
                  {res.lastError && (
                    <div className="text-[11px] opacity-85 mt-0.5">{res.lastError}</div>
                  )}
                </div>
              </div>

              <div className="flex gap-2 shrink-0">
                {res.status === 'running_external' ? (
                  <button
                    type="button"
                    onClick={async () => {
                      await window.browseNest.rescanCrashResiduals();
                      await refreshAll();
                    }}
                    className="px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 font-bold cursor-pointer"
                  >
                    重新检测窗口状态
                  </button>
                ) : (
                  <>
                    <button
                      type="button"
                      disabled={busyIds[res.runId]}
                      onClick={() => handleResolveResidual(res.runId, 'recover_and_seal')}
                      className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold cursor-pointer disabled:opacity-50"
                    >
                      {busyIds[res.runId]
                        ? '正在流式校验封存...'
                        : res.status === 'needs_inspection'
                          ? '恢复为加密分身'
                          : '立即加密封存'}
                    </button>
                    <button
                      type="button"
                      disabled={busyIds[res.runId]}
                      onClick={() => handleResolveResidual(res.runId, 'shred_discard')}
                      className="px-3 py-1.5 rounded-lg bg-rose-500/25 border border-rose-500/40 text-rose-200 cursor-pointer disabled:opacity-50"
                    >
                      放弃更改并粉碎
                    </button>
                  </>
                )}
              </div>
            </div>
          ))}
        </div>

        {/* Workspace Scrollable Deck */}
        <div className="flex-1 overflow-y-auto px-7 py-4 space-y-5">
          {burnerSessions.length > 0 && (
            <div className="space-y-2">
              <div className="text-xs font-semibold text-violet-300 flex items-center gap-1.5">
                <Flame className="w-3.5 h-3.5 text-violet-400" />
                活跃中的一次性阅后即焚沙盒（零数据库痕迹 · 关闭即三轮覆写粉碎）
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {burnerSessions.map((bs) => (
                  <div
                    key={bs.profileId}
                    className="rounded-2xl border border-violet-500/40 bg-violet-950/20 px-4 py-3.5 flex items-center justify-between"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-sm font-bold text-white">{bs.profileName}</span>
                        <span className="font-mono text-[11px] px-2 py-0.5 rounded-full bg-violet-500/20 text-violet-200 border border-violet-500/30">
                          {bs.fingerprintShortHash}
                        </span>
                      </div>
                      <div className="text-xs text-violet-200/75 mt-1">
                        {bs.resolvedCountry
                          ? `🌐 代理隔离: ${bs.resolvedCountry} (${bs.resolvedExitIp})`
                          : '⚡ 本机直连 · 独立随机指纹'}
                        {bs.pid ? ` · PID ${bs.pid}` : ''}
                      </div>
                    </div>
                    <button
                      type="button"
                      disabled={bs.state === 'sealing'}
                      onClick={() => handleStopSession(bs.profileId)}
                      className="px-3.5 py-2 rounded-xl bg-violet-600 hover:bg-rose-600 text-white text-xs font-bold transition cursor-pointer disabled:opacity-50"
                    >
                      {bs.state === 'sealing' ? '正在覆写粉碎...' : '🔥 立即焚毁关闭'}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {filteredProfiles.length === 0 ? (
            <div className="h-80 rounded-2xl border border-dashed border-white/10 bg-slate-900/25 flex flex-col items-center justify-center text-center p-8">
              <div className="w-12 h-12 rounded-2xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center text-emerald-400 mb-3">
                <Shield className="w-6 h-6" />
              </div>
              <h3 className="text-sm font-bold text-white">
                {vaultData.profiles.length === 0
                  ? '您的零信任隐私保险库已就绪'
                  : '没有匹配的隐私分身'}
              </h3>
              <p className="text-xs text-slate-400 max-w-md mt-1.5">
                支持创建基于 Chromium 或 Firefox 的独立加密身份舱，自动保护大型 IndexedDB 数据并在锁库关窗时提供零丢失「待封存」守护。
              </p>
              {vaultData.profiles.length === 0 && (
                <div className="flex gap-3 mt-5">
                  <button
                    type="button"
                    onClick={() => {
                      setEditingProfile(null);
                      setDrawerOpen(true);
                    }}
                    className="px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs cursor-pointer"
                  >
                    + 创建第一个持久隐私舱
                  </button>
                  <button
                    type="button"
                    onClick={() => handleLaunchBurner()}
                    className="px-4 py-2 rounded-xl bg-violet-600/25 hover:bg-violet-600/35 border border-violet-500/40 text-violet-200 font-semibold text-xs cursor-pointer"
                  >
                    🔥 体验一次性阅后即焚
                  </button>
                </div>
              )}
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
              {filteredProfiles.map((prof) => {
                const live = sessionMap.get(prof.id);
                const pendingResidual = residualByProfileMap.get(prof.id);
                const isBusy = Boolean(
                  busyIds[prof.id] ||
                    (pendingResidual && busyIds[pendingResidual.runId]) ||
                    live?.state === 'unsealing' ||
                    live?.state === 'sealing',
                );
                const proxyInfo = getProxySummary(prof);
                const grpName =
                  vaultData.groups.find((g) => g.id === prof.groupId)?.name || '默认';

                return (
                  <div
                    key={prof.id}
                    className={`rounded-2xl border p-5 flex flex-col justify-between transition ${
                      live
                        ? 'border-emerald-500/55 bg-emerald-950/15 shadow-lg shadow-emerald-950/30'
                        : pendingResidual
                          ? 'border-amber-500/55 bg-amber-950/15'
                          : 'border-white/10 bg-[#0D1424]/90 hover:border-white/20'
                    }`}
                  >
                    <div>
                      <div className="flex items-start justify-between gap-2 mb-3">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div
                            className={`w-9 h-9 rounded-xl border flex items-center justify-center shrink-0 font-bold text-sm ${ACCENT_RING[prof.accentColor]}`}
                          >
                            {prof.name.slice(0, 1).toUpperCase()}
                          </div>
                          <div className="min-w-0">
                            <div className="flex items-center gap-1.5">
                              <span className="text-sm font-bold text-white truncate">
                                {prof.name}
                              </span>
                              <span
                                className={`text-[10px] px-1.5 py-0.2 rounded font-mono uppercase border ${
                                  prof.engine === 'firefox'
                                    ? 'bg-orange-500/15 text-orange-300 border-orange-500/30'
                                    : 'bg-cyan-500/10 text-cyan-300 border-cyan-500/25'
                                }`}
                              >
                                {prof.engine === 'firefox' ? 'Firefox' : 'Chromium'}
                              </span>
                            </div>
                            <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
                              <span>#{grpName}</span>
                              <span>·</span>
                              <span className="font-mono text-emerald-400/90">
                                {formatFingerprintBadge(prof.fingerprint.seed)}
                              </span>
                            </div>
                          </div>
                        </div>

                        <span
                          className={`shrink-0 px-2.5 py-0.5 rounded-full text-[11px] font-semibold border ${
                            live?.state === 'running'
                              ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                              : live?.state === 'unsealing'
                                ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
                                : live?.state === 'sealing'
                                  ? 'bg-amber-500/20 text-amber-200 border-amber-500/40'
                                  : pendingResidual?.status === 'running_external'
                                    ? 'bg-cyan-500/20 text-cyan-200 border-cyan-500/40'
                                    : pendingResidual
                                      ? 'bg-amber-500/25 text-amber-200 border-amber-500/50'
                                      : 'bg-slate-800/90 text-slate-400 border-white/10'
                          }`}
                        >
                          {live?.state === 'running'
                            ? '● 运行中'
                            : live?.state === 'unsealing'
                              ? '解封自检中...'
                              : live?.state === 'sealing'
                                ? '校验封存中...'
                                : pendingResidual?.status === 'running_external'
                                  ? '● 外部运行中'
                                  : pendingResidual
                                    ? '⏳ 待封存'
                                    : '已加密休眠'}
                        </span>
                      </div>

                      <div className="space-y-1.5 text-xs bg-slate-950/55 rounded-xl p-3 border border-white/5">
                        <div className="text-slate-300 flex items-center justify-between">
                          <span>
                            {prof.fingerprint.osPreset.toUpperCase()} ·{' '}
                            {prof.fingerprint.hardwareConcurrency}核/{prof.fingerprint.deviceMemoryGb}GB
                          </span>
                          <span className="text-[11px] text-emerald-400">
                            {prof.fingerprint.blockTrackers ? '反追踪 · GPC' : '基础加噪'}
                          </span>
                        </div>
                        <div
                          className={`truncate text-[11px] ${
                            proxyInfo.proxied ? 'text-cyan-300' : 'text-amber-300/90'
                          }`}
                        >
                          {proxyInfo.proxied ? '🌐 ' : '⚠️ '}
                          {live?.resolvedExitIp
                            ? `${live.resolvedCountry || '代理已连通'} (${live.resolvedExitIp})`
                            : proxyInfo.text}
                        </div>
                        <div className="text-[11px] text-slate-500 flex items-center justify-between pt-0.5">
                          <span>🔒 {formatBytes(prof.vaultSizeBytes)}</span>
                          <span>{formatRelativeTime(prof.lastUsedAt)}</span>
                        </div>
                      </div>

                      {prof.encryptedNotes && (
                        <p className="mt-2.5 text-[11px] text-slate-400 line-clamp-1">
                          📝 {prof.encryptedNotes}
                        </p>
                      )}
                    </div>

                    {/* Card Bottom Actions */}
                    <div className="mt-4 pt-3 border-t border-white/5 flex items-center justify-between gap-2">
                      {live ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() => handleStopSession(prof.id)}
                          className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-xl bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-xs font-bold transition cursor-pointer disabled:opacity-50"
                        >
                          <Square className="w-3.5 h-3.5 fill-current" />
                          {live.state === 'sealing'
                            ? '正在校验新存档并擦除目录...'
                            : '安全关闭并加密封存'}
                        </button>
                      ) : pendingResidual ? (
                        <button
                          type="button"
                          disabled={isBusy}
                          onClick={() =>
                            pendingResidual.status === 'running_external'
                              ? void window.browseNest.rescanCrashResiduals().then(refreshAll)
                              : handleResolveResidual(
                                  pendingResidual.runId,
                                  'recover_and_seal',
                                )
                          }
                          className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-xl bg-amber-500 hover:bg-amber-400 text-slate-950 text-xs font-bold transition cursor-pointer disabled:opacity-50"
                        >
                          <Archive className="w-3.5 h-3.5" />
                          {pendingResidual.status === 'running_external'
                            ? '外部窗口存活 · 点击复检'
                            : isBusy
                              ? '正在流式校验封存...'
                              : '立即重试加密封存'}
                        </button>
                      ) : (
                        <>
                          <button
                            type="button"
                            disabled={isBusy}
                            onClick={() => handleLaunchProfile(prof.id)}
                            className="flex-1 inline-flex items-center justify-center gap-1.5 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold transition cursor-pointer disabled:opacity-50"
                          >
                            <Play className="w-3.5 h-3.5 fill-current" />
                            启动隐私舱
                          </button>

                          <button
                            type="button"
                            title="一键换脸（重置硬件指纹与密钥）"
                            onClick={() => {
                              setRotateWipeCookies(true);
                              setRotateTarget(prof);
                            }}
                            className="p-2 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white border border-white/10 cursor-pointer"
                          >
                            <RefreshCw className="w-3.5 h-3.5" />
                          </button>

                          <button
                            type="button"
                            title="编辑分身配置"
                            onClick={() => {
                              setEditingProfile(prof);
                              setDrawerOpen(true);
                            }}
                            className="p-2 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-slate-300 hover:text-white border border-white/10 cursor-pointer"
                          >
                            <Settings className="w-3.5 h-3.5" />
                          </button>

                          <div
                            className="relative"
                            onClick={(e) => e.stopPropagation()}
                          >
                            <button
                              type="button"
                              onClick={() =>
                                setCardMenuId(cardMenuId === prof.id ? null : prof.id)
                              }
                              className="p-2 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-slate-300 border border-white/10 cursor-pointer"
                            >
                              <MoreHorizontal className="w-3.5 h-3.5" />
                            </button>

                            {cardMenuId === prof.id && (
                              <div className="absolute right-0 bottom-10 w-48 rounded-xl border border-white/15 bg-slate-900 shadow-2xl p-1.5 z-20 space-y-0.5">
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setCardMenuId(null);
                                    await window.browseNest.cloneProfile(prof.id);
                                    await refreshAll();
                                  }}
                                  className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs text-slate-200 hover:bg-white/10 cursor-pointer"
                                >
                                  <Copy className="w-3.5 h-3.5 text-cyan-400" />
                                  克隆配置（自动生成新指纹）
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setCardMenuId(null);
                                    await window.browseNest.wipeProfileCookiesAndStorage(
                                      prof.id,
                                    );
                                    await refreshAll();
                                  }}
                                  className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs text-amber-300 hover:bg-amber-500/10 cursor-pointer"
                                >
                                  <Eraser className="w-3.5 h-3.5" />
                                  粉碎 Cookie 与站点存储
                                </button>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setCardMenuId(null);
                                    await window.browseNest.deleteProfile(prof.id);
                                    await refreshAll();
                                  }}
                                  className="w-full flex items-center gap-2 px-3 py-2 rounded-lg text-xs text-rose-300 hover:bg-rose-500/15 cursor-pointer"
                                >
                                  <Trash2 className="w-3.5 h-3.5" />
                                  彻底覆写粉碎此分身
                                </button>
                              </div>
                            )}
                          </div>
                        </>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </main>

      {drawerOpen && (
        <ProfileDrawer
          initialProfile={editingProfile}
          groups={vaultData.groups}
          proxies={vaultData.proxies}
          defaultDoh={vaultData.settings.defaultDohEndpoint}
          hostPlatform={status.hostPlatform}
          firefoxReady={status.firefoxReady}
          onClose={() => setDrawerOpen(false)}
          onSaved={() => {
            setDrawerOpen(false);
            void refreshAll();
          }}
        />
      )}

      {proxyModalOpen && (
        <ProxyVaultModal
          proxies={vaultData.proxies}
          onClose={() => setProxyModalOpen(false)}
          onChanged={() => void refreshAll()}
        />
      )}

      {settingsModalOpen && (
        <SecuritySettingsModal
          settings={vaultData.settings}
          authMode={status.authMode}
          onClose={() => setSettingsModalOpen(false)}
          onUpdated={() => void refreshAll()}
          onPanicReset={(snap) => {
            setSettingsModalOpen(false);
            setVaultData(null);
            setStatus(snap);
          }}
        />
      )}

      {rotateTarget && (
        <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-4">
          <div className="w-full max-w-md rounded-2xl border border-white/10 bg-[#0C1220] p-6 space-y-4 shadow-2xl">
            <h3 className="text-base font-bold text-white">
              为「{rotateTarget.name}」执行一键换脸
            </h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              系统将为该分身重新生成全新的 64-bit 随机硬件指纹种子与显卡/设备特征参数。
            </p>
            <label className="flex items-start gap-2.5 p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-200 cursor-pointer">
              <input
                type="checkbox"
                checked={rotateWipeCookies}
                onChange={(e) => setRotateWipeCookies(e.target.checked)}
                className="mt-0.5 accent-emerald-500"
              />
              <span>
                <strong>强烈推荐：同时安全粉碎旧 Cookie 与本地存储并轮换文件密钥</strong>
              </span>
            </label>
            <div className="flex justify-end gap-2.5 pt-2">
              <button
                type="button"
                onClick={() => setRotateTarget(null)}
                className="px-4 py-2 rounded-xl border border-white/10 text-xs text-slate-300 cursor-pointer"
              >
                取消
              </button>
              <button
                type="button"
                onClick={handleConfirmRotate}
                className="px-4 py-2 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs cursor-pointer"
              >
                确认换脸并重新加密
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
