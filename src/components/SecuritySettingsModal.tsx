import React, { useEffect, useState } from 'react';
import {
  AlertOctagon,
  ArchiveRestore,
  Cpu,
  Download,
  FolderOpen,
  HardDriveDownload,
  KeyRound,
  ShieldCheck,
  X,
} from 'lucide-react';
import { DOH_PRESETS } from '../shared/fingerprintPresets.ts';
import type {
  BrowserEngineKind,
  KernelDownloadProgress,
  SecuritySettings,
  VaultAuthMode,
  VaultStatusSnapshot,
} from '../shared/types.ts';

interface Props {
  settings: SecuritySettings;
  authMode?: VaultAuthMode;
  onClose: () => void;
  onUpdated: () => void;
  onPanicReset: (status: VaultStatusSnapshot) => void;
}

export const SecuritySettingsModal: React.FC<Props> = ({
  settings,
  authMode,
  onClose,
  onUpdated,
  onPanicReset,
}) => {
  const [curPw, setCurPw] = useState('');
  const [newPw, setNewPw] = useState('');
  const [backupPw, setBackupPw] = useState('');
  const [includeSessions, setIncludeSessions] = useState(true);
  const [panicPhrase, setPanicPhrase] = useState('');
  const [dlProgress, setDlProgress] = useState<KernelDownloadProgress | null>(null);
  const [downloading, setDownloading] = useState(false);
  const [message, setMessage] = useState<{ type: 'ok' | 'err'; text: string } | null>(null);

  useEffect(() => {
    return window.browseNest.onKernelDownloadProgress((p) => setDlProgress(p));
  }, []);

  const handleUpdateSetting = async (partial: Partial<SecuritySettings>) => {
    try {
      await window.browseNest.updateSecuritySettings(partial);
      onUpdated();
    } catch (e) {
      setMessage({ type: 'err', text: e instanceof Error ? e.message : '保存设置失败' });
    }
  };

  const handlePickKernel = async (engine: BrowserEngineKind) => {
    try {
      const meta = await window.browseNest.pickKernelExecutableDialog(engine);
      if (meta) {
        setMessage({
          type: 'ok',
          text: `${meta.engine === 'firefox' ? 'Firefox' : 'Chromium'} 内核已绑定并锁定 SHA-256 指纹 (${meta.sha256.slice(0, 16)}...)`,
        });
        onUpdated();
      }
    } catch (e) {
      setMessage({ type: 'err', text: e instanceof Error ? e.message : '选择内核失败' });
    }
  };

  const handleDownloadKernel = async () => {
    setDownloading(true);
    setMessage(null);
    try {
      const meta = await window.browseNest.downloadFingerprintChromium();
      setMessage({
        type: 'ok',
        text: `已成功下载并校验 ${meta.version} (SHA-256: ${meta.sha256.slice(0, 16)}...)`,
      });
      onUpdated();
    } catch (e) {
      setMessage({ type: 'err', text: e instanceof Error ? e.message : '下载内核失败' });
    } finally {
      setDownloading(false);
    }
  };

  const handleChangePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    setMessage(null);
    try {
      await window.browseNest.changeMasterPassword(
        authMode === 'master_password' ? curPw : undefined,
        newPw,
      );
      setCurPw('');
      setNewPw('');
      setMessage({
        type: 'ok',
        text: '主密钥信封重封装完成（Vault DEK 已使用新 Argon2id KEK 重新锁定）',
      });
      onUpdated();
    } catch (err) {
      setMessage({ type: 'err', text: err instanceof Error ? err.message : '修改密码失败' });
    }
  };

  const handleExportBackup = async () => {
    setMessage(null);
    try {
      const res = await window.browseNest.exportBackupDialog(backupPw, includeSessions);
      if (res.saved) {
        setMessage({
          type: 'ok',
          text: `加密备份包导出成功 (${((res.bytes || 0) / 1024).toFixed(1)} KB)`,
        });
      }
    } catch (err) {
      setMessage({ type: 'err', text: err instanceof Error ? err.message : '导出备份失败' });
    }
  };

  const handleImportBackup = async () => {
    setMessage(null);
    try {
      const res = await window.browseNest.importBackupDialog(backupPw);
      if (res.imported) {
        setMessage({
          type: 'ok',
          text: `成功恢复 ${res.profiles ?? 0} 个加密分身与 ${res.proxies ?? 0} 个代理节点`,
        });
        onUpdated();
      }
    } catch (err) {
      setMessage({ type: 'err', text: err instanceof Error ? err.message : '恢复备份失败' });
    }
  };

  const handlePanicShred = async () => {
    if (panicPhrase !== 'SHRED-ALL') return;
    const status = await window.browseNest.panicShredAll();
    onPanicReset(status);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-6">
      <div className="w-full max-w-3xl rounded-2xl border border-white/10 bg-[#0C1220] shadow-2xl flex flex-col max-h-[88vh]">
        <div className="px-6 py-4 border-b border-white/10 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <ShieldCheck className="w-5 h-5 text-emerald-400" />
            <div>
              <h2 className="text-base font-bold text-white">安全审计、双引擎内核与加密备份中心</h2>
              <p className="text-xs text-slate-400">
                Chromium & Firefox 供应链 SHA-256 锁定 · 毫秒级信封改密 · 离线加密迁移包 (.bnbak)
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-white/5 cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <div className="p-6 overflow-y-auto space-y-6">
          {message && (
            <div
              className={`rounded-xl border px-4 py-2.5 text-xs ${
                message.type === 'ok'
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-200'
                  : 'border-rose-500/40 bg-rose-500/10 text-rose-200'
              }`}
            >
              {message.text}
            </div>
          )}

          {/* Section 1: Dual-Engine Kernel Integrity */}
          <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-white">
              <Cpu className="w-4 h-4 text-emerald-400" />
              双栈隔离浏览器内核与 SHA-256 供应链防篡改校验
            </div>

            {dlProgress && (
              <div className="text-xs text-emerald-300 bg-slate-900 rounded-lg p-2.5 border border-emerald-500/30">
                {dlProgress.message} ({dlProgress.percent}%)
              </div>
            )}

            {/* Chromium Slot */}
            <div className="rounded-lg bg-slate-900/80 p-3 border border-white/5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-cyan-300">
                  1. Chromium 内核槽位 (fingerprint-chromium / Chrome / Brave / Edge)
                </span>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={downloading}
                    onClick={handleDownloadKernel}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-[11px] hover:bg-emerald-500/25 cursor-pointer disabled:opacity-50"
                  >
                    <Download className="w-3 h-3" />
                    {downloading ? '下载中...' : '一键下载 fingerprint-chromium'}
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePickKernel('chromium')}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 border border-white/10 text-[11px] text-white hover:bg-slate-700 cursor-pointer"
                  >
                    <FolderOpen className="w-3 h-3" />
                    指定 Chromium
                  </button>
                </div>
              </div>
              <div className="text-[11px] font-mono text-slate-300 space-y-0.5">
                <div className="truncate">路径: {settings.kernel.configuredPath || '尚未绑定'}</div>
                <div className="truncate text-emerald-400/90">
                  SHA-256: {settings.kernel.sha256 || '待核验'}
                </div>
              </div>
            </div>

            {/* Firefox Slot */}
            <div className="rounded-lg bg-slate-900/80 p-3 border border-white/5 space-y-2">
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-orange-300">
                  2. Firefox 内核槽位 (Camoufox / LibreWolf / Mullvad / Firefox)
                </span>
                <button
                  type="button"
                  onClick={() => handlePickKernel('firefox')}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-orange-500/15 border border-orange-500/40 text-[11px] text-orange-200 hover:bg-orange-500/25 cursor-pointer"
                >
                  <FolderOpen className="w-3 h-3" />
                  指定 Firefox / Camoufox
                </button>
              </div>
              <div className="text-[11px] font-mono text-slate-300 space-y-0.5">
                <div className="truncate">
                  路径: {settings.firefoxKernel.configuredPath || '尚未绑定'}
                </div>
                <div className="truncate text-emerald-400/90">
                  SHA-256: {settings.firefoxKernel.sha256 || '待核验'}
                </div>
              </div>
            </div>

            <label className="flex items-center justify-between text-xs text-slate-300 cursor-pointer pt-1">
              <span>每次启动分身前强制重算可执行文件 SHA-256 哈希（防止木马调包内核）</span>
              <input
                type="checkbox"
                checked={settings.verifyKernelHashBeforeLaunch}
                onChange={(e) =>
                  handleUpdateSetting({ verifyKernelHashBeforeLaunch: e.target.checked })
                }
                className="accent-emerald-500 w-4 h-4"
              />
            </label>
          </div>

          {/* Section 2: Auto-Lock & DoH */}
          <div className="grid grid-cols-2 gap-4">
            <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-3">
              <div className="text-xs font-semibold text-white">自动锁屏与密钥清零策略</div>
              <select
                value={settings.autoLockMinutes}
                onChange={(e) =>
                  handleUpdateSetting({ autoLockMinutes: Number(e.target.value) })
                }
                className="w-full rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-xs text-white"
              >
                <option value={5}>空闲 5 分钟锁定</option>
                <option value={15}>空闲 15 分钟锁定</option>
                <option value={30}>空闲 30 分钟锁定</option>
                <option value={60}>空闲 60 分钟锁定</option>
                <option value={0}>仅手动锁定 (`Ctrl+L`)</option>
              </select>
              <label className="flex items-center justify-between text-xs text-slate-300 cursor-pointer">
                <span>窗口最小化时立即抹除密钥并锁定</span>
                <input
                  type="checkbox"
                  checked={settings.lockOnMinimize}
                  onChange={(e) => handleUpdateSetting({ lockOnMinimize: e.target.checked })}
                  className="accent-emerald-500 w-4 h-4"
                />
              </label>
            </div>

            <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-3">
              <div className="text-xs font-semibold text-white">新建分身默认加密 DoH 服务器</div>
              <select
                value={settings.defaultDohEndpoint}
                onChange={(e) => handleUpdateSetting({ defaultDohEndpoint: e.target.value })}
                className="w-full rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-xs text-white"
              >
                {DOH_PRESETS.map((d) => (
                  <option key={d.url} value={d.url}>
                    {d.label}
                  </option>
                ))}
              </select>
              <p className="text-[11px] text-slate-400">
                加密 DNS 防止本地网络运营商监控您访问过的站点域名记录。
              </p>
            </div>
          </div>

          {/* Section 3: Master Password Rotation */}
          <form
            onSubmit={handleChangePassword}
            className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-3"
          >
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <KeyRound className="w-4 h-4 text-cyan-400" />
              {authMode === 'master_password'
                ? '更换主密码（信封重封装 · 无需重加密分身文件）'
                : '升级为 Argon2id 零知识主密码锁'}
            </div>
            <div className="grid grid-cols-3 gap-2.5">
              {authMode === 'master_password' && (
                <input
                  type="password"
                  value={curPw}
                  onChange={(e) => setCurPw(e.target.value)}
                  placeholder="当前主密码"
                  className="rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-xs text-white"
                />
              )}
              <input
                type="password"
                value={newPw}
                onChange={(e) => setNewPw(e.target.value)}
                placeholder="新主密码 (至少 8 位)"
                className="rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-xs text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 text-xs font-semibold py-2 px-3 cursor-pointer"
              >
                更新密钥信封
              </button>
            </div>
          </form>

          {/* Section 4: Encrypted Backup (.bnbak) */}
          <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4 space-y-3">
            <div className="text-xs font-semibold text-white">
              端到端加密离线备份与自托管迁移 (.bnbak)
            </div>
            <div className="flex flex-wrap items-center gap-2.5">
              <input
                type="password"
                value={backupPw}
                onChange={(e) => setBackupPw(e.target.value)}
                placeholder="输入备份包专属加密/解密密码 (至少 8 位)"
                className="flex-1 min-w-56 rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-xs text-white"
              />
              <label className="flex items-center gap-1.5 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={includeSessions}
                  onChange={(e) => setIncludeSessions(e.target.checked)}
                  className="accent-emerald-500"
                />
                包含 Cookie 与登录态存档
              </label>
              <button
                type="button"
                onClick={handleExportBackup}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 text-xs font-semibold cursor-pointer"
              >
                <HardDriveDownload className="w-3.5 h-3.5" />
                导出备份
              </button>
              <button
                type="button"
                onClick={handleImportBackup}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-white/10 text-slate-200 text-xs font-semibold cursor-pointer"
              >
                <ArchiveRestore className="w-3.5 h-3.5" />
                导入恢复
              </button>
            </div>
          </div>

          {/* Section 5: Panic Shred */}
          <div className="rounded-xl border border-rose-500/35 bg-rose-950/20 p-4 space-y-2.5">
            <div className="flex items-center gap-2 text-xs font-bold text-rose-300">
              <AlertOctagon className="w-4 h-4 text-rose-400" />
              紧急彻底粉碎（Panic Shred — 不可逆销毁）
            </div>
            <div className="flex gap-2.5">
              <input
                type="text"
                value={panicPhrase}
                onChange={(e) => setPanicPhrase(e.target.value)}
                placeholder="输入 SHRED-ALL 解锁销毁按钮"
                className="flex-1 rounded-lg bg-slate-950 border border-rose-500/30 px-3 py-1.5 text-xs font-mono text-rose-200"
              />
              <button
                type="button"
                disabled={panicPhrase !== 'SHRED-ALL'}
                onClick={handlePanicShred}
                className="px-4 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-bold text-xs disabled:opacity-35 cursor-pointer"
              >
                立即覆写粉碎全部数据
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
