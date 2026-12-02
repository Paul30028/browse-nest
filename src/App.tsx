import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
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
import type { DecryptedVaultPayload } from '../electron/security/vaultManager.ts';
import { OnboardingWizard } from './components/OnboardingWizard.tsx';
import { ProfileDrawer } from './components/ProfileDrawer.tsx';
import { ProxyVaultModal } from './components/ProxyVaultModal.tsx';
import { SecuritySettingsModal } from './components/SecuritySettingsModal.tsx';
import { VaultLockScreen } from './components/VaultLockScreen.tsx';
import { formatFingerprintBadge } from './shared/fingerprintPresets.ts';
import type {
  ActiveSessionRuntime,
  PrivacyProfile,
  SavedProxyNode,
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

const ACCENT_RING: Record<PrivacyProfile['accentColor'], string> = {
  emerald: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
  cyan: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/40',
  indigo: 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40',
  amber: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  rose: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
};

export const App: React.FC = () => {
  const [status, setStatus] = useState<VaultStatusSnapshot | null>(null);
  const [vaultData, setVaultData] = useState<DecryptedVaultPayload | null>(null);
  const [sessions, setSessions] = useState<ActiveSessionRuntime[]>([]);

  const [selectedGroup, setSelectedGroup] = useState<string>('all');
  const [searchQuery, setSearchQuery] = useState('');

  const [drawerOpen, setDrawerOpen] = useState(false);
  const [editingProfile, setEditingProfile] = useState<PrivacyProfile | null>(null);
  const [proxyModalOpen, setProxyModalOpen] = useState(false);
  const [settingsModalOpen, setSettingsModalOpen] = useState(false);

  const [burnerMenuOpen, setBurnerMenuOpen] = useState(false);
  const [cardMenuId, setCardMenuId] = useState<string | null>(null);

  const [rotateTarget, setRotateTarget] = useState<PrivacyProfile | null>(null);
  const [rotateWipeCookies, setRotateWipeCookies] = useState(true);

  const [addingGroup, setAddingGroup] = useState(false);
  const [newGroupName, setNewGroupName] = useState('');

  const [bannerError, setBannerError] = useState('');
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
      // Refresh vault sizes when sessions finish sealing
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
    return () => {
      unsubSessions();
      unsubLock();
    };
  }, [refreshAll]);

  // Global Ctrl+L / Cmd+L Instant Lock Shortcut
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

  const handleLaunchBurner = async (proxy?: SavedProxyNode) => {
    setBurnerMenuOpen(false);
    setBannerError('');
    try {
      await window.browseNest.launchBurner(proxy);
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

  const getProxySummary = (p: PrivacyProfile): { text: string; proxied: boolean } => {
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
          {/* Brand */}
          <div className="flex items-center justify-between px-1">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
                <ShieldCheck className="w-5 h-5" />
              </div>
              <div>
                <div className="text-sm font-bold text-white tracking-tight">BrowseNest</div>
                <div className="text-[10px] text-emerald-400/90 font-medium">
                  零信任隐私分身舱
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

          {/* Groups Navigation */}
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
              安全、备份与内核设置
            </span>
          </button>

          <div
            onClick={() => setSettingsModalOpen(true)}
            className={`mt-2 p-2.5 rounded-xl border text-[11px] cursor-pointer transition ${
              status.kernelReady
                ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-300'
                : 'border-rose-500/40 bg-rose-500/10 text-rose-300'
            }`}
          >
            <div className="font-semibold flex items-center gap-1.5">
              <span
                className={`w-2 h-2 rounded-full ${
                  status.kernelReady ? 'bg-emerald-400' : 'bg-rose-400'
                }`}
              />
              {status.kernelReady
                ? `内核已就绪 (${status.kernelSummary?.version})`
                : '未关联浏览器内核 · 点击配置'}
            </div>
            {status.kernelSummary && (
              <div className="text-[10px] text-slate-400 truncate font-mono mt-0.5">
                SHA256: {status.kernelSummary.sha256Short}...
              </div>
            )}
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
            {/* One-Click Burner Split Button */}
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
                一键阅后即焚
              </button>
              <button
                type="button"
                onClick={() => setBurnerMenuOpen(!burnerMenuOpen)}
                className="px-2 py-2 rounded-r-xl bg-violet-700 hover:bg-violet-500 border-l border-violet-400/30 text-white text-xs cursor-pointer"
              >
                <ChevronDown className="w-3.5 h-3.5" />
              </button>

              {burnerMenuOpen && (
                <div className="absolute right-0 top-11 w-64 rounded-xl border border-white/15 bg-slate-900 shadow-2xl p-1.5 z-30">
                  <div className="px-2.5 py-1.5 text-[10px] text-slate-400 font-semibold">
                    选择阅后即焚沙盒网络出口
                  </div>
                  <button
                    type="button"
                    onClick={() => handleLaunchBurner()}
                    className="w-full text-left px-3 py-2 rounded-lg text-xs text-slate-200 hover:bg-violet-500/20 cursor-pointer"
                  >
                    ⚡ 本机直连（随机指纹 + 关窗自动粉碎）
                  </button>
                  {vaultData.proxies.map((px) => (
                    <button
                      key={px.id}
                      type="button"
                      onClick={() => handleLaunchBurner(px)}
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
              新建持久隐私舱
            </button>
          </div>
        </header>

        {/* Alerts: Error & Crash Guard Recovery */}
        <div className="px-7 pt-4 space-y-3">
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
              className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-200 flex items-center justify-between gap-4"
            >
              <div className="flex items-center gap-2">
                <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                <span>
                  断电/崩溃保护提醒：检测到分身「<strong>{res.profileName}</strong>」上次异常退出未完成加密封存。
                </span>
              </div>
              <div className="flex gap-2 shrink-0">
                <button
                  type="button"
                  onClick={async () => {
                    await window.browseNest.resolveCrashResidual(
                      res.runId,
                      'recover_and_seal',
                    );
                    await refreshAll();
                  }}
                  className="px-3 py-1 rounded-lg bg-emerald-500 text-slate-950 font-bold cursor-pointer"
                >
                  恢复并加密封存
                </button>
                <button
                  type="button"
                  onClick={async () => {
                    await window.browseNest.resolveCrashResidual(
                      res.runId,
                      'shred_discard',
                    );
                    await refreshAll();
                  }}
                  className="px-3 py-1 rounded-lg bg-rose-500/25 border border-rose-500/40 text-rose-200 cursor-pointer"
                >
                  直接三轮覆写销毁
                </button>
              </div>
            </div>
          ))}
        </div>

        {/* Workspace Scrollable Deck */}
        <div className="flex-1 overflow-y-auto px-7 py-4 space-y-5">
          {/* Active Burner Sandboxes Strip */}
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

          {/* Persistent Encrypted Profiles Grid */}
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
                创建不同用途的持久隐私分身（如日常检索、网购比价、敏感金融），每个分身拥有完全隔离的硬件指纹、独立加密存档与防泄露隧道。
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
                const isBusy = Boolean(
                  busyIds[prof.id] ||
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
                        : 'border-white/10 bg-[#0D1424]/90 hover:border-white/20'
                    }`}
                  >
                    <div>
                      {/* Card Top */}
                      <div className="flex items-start justify-between gap-2 mb-3">
                        <div className="flex items-center gap-2.5 min-w-0">
                          <div
                            className={`w-9 h-9 rounded-xl border flex items-center justify-center shrink-0 font-bold text-sm ${ACCENT_RING[prof.accentColor]}`}
                          >
                            {prof.name.slice(0, 1).toUpperCase()}
                          </div>
                          <div className="min-w-0">
                            <div className="text-sm font-bold text-white truncate">
                              {prof.name}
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
                                  : 'bg-slate-800/90 text-slate-400 border-white/10'
                          }`}
                        >
                          {live?.state === 'running'
                            ? `● 运行中`
                            : live?.state === 'unsealing'
                              ? '解封自检中...'
                              : live?.state === 'sealing'
                                ? '加密粉碎中...'
                                : '已加密休眠'}
                        </span>
                      </div>

                      {/* Fingerprint & Shield Specs */}
                      <div className="space-y-1.5 text-xs bg-slate-950/55 rounded-xl p-3 border border-white/5">
                        <div className="text-slate-300 flex items-center justify-between">
                          <span>
                            {prof.fingerprint.osPreset.toUpperCase()} ·{' '}
                            {prof.fingerprint.hardwareConcurrency}核/{prof.fingerprint.deviceMemoryGb}GB
                          </span>
                          <span className="text-[11px] text-emerald-400">
                            {prof.fingerprint.blockTrackers ? 'MV3 反追踪 · GPC' : '基础加噪'}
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
                            ? '正在加密封存并擦除临时目录...'
                            : '安全关闭并加密封存'}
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

      {/* Modals & Drawers */}
      {drawerOpen && (
        <ProfileDrawer
          initialProfile={editingProfile}
          groups={vaultData.groups}
          proxies={vaultData.proxies}
          defaultDoh={vaultData.settings.defaultDohEndpoint}
          hostPlatform={status.hostPlatform}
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

      {/* One-Click Face Swap Confirmation Dialog */}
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
                （若保留旧网站 Cookie，网站仍可通过既有账号会话将新老指纹关联起来！）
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
