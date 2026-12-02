import React, { useEffect, useState } from 'react';
import { Archive, Flame, KeyRound, Lock, Shield, Unlock } from 'lucide-react';
import type { VaultStatusSnapshot } from '../shared/types.ts';

interface Props {
  status: VaultStatusSnapshot;
  onUnlocked: (status: VaultStatusSnapshot) => void;
  onRefreshStatus: () => void;
}

export const VaultLockScreen: React.FC<Props> = ({
  status,
  onUnlocked,
  onRefreshStatus,
}) => {
  const [password, setPassword] = useState('');
  const [unlocking, setUnlocking] = useState(false);
  const [launchingBurner, setLaunchingBurner] = useState(false);
  const [error, setError] = useState('');
  const [cooldownSec, setCooldownSec] = useState(
    Math.ceil(status.cooldownRemainingMs / 1000),
  );

  useEffect(() => {
    setCooldownSec(Math.ceil(status.cooldownRemainingMs / 1000));
    if (status.cooldownRemainingMs <= 0) return;
    const timer = setInterval(() => {
      setCooldownSec((prev) => {
        if (prev <= 1) {
          clearInterval(timer);
          return 0;
        }
        return prev - 1;
      });
    }, 1000);
    return () => clearInterval(timer);
  }, [status.cooldownRemainingMs]);

  const handleUnlock = async (e: React.FormEvent) => {
    e.preventDefault();
    if (cooldownSec > 0) return;
    setError('');
    setUnlocking(true);
    try {
      const next = await window.browseNest.unlockVault(
        status.authMode === 'master_password' ? password : undefined,
      );
      setPassword('');
      onUnlocked(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : '解锁失败');
      onRefreshStatus();
    } finally {
      setUnlocking(false);
    }
  };

  const handleEmergencyBurner = async () => {
    setError('');
    setLaunchingBurner(true);
    try {
      await window.browseNest.launchBurner();
      onRefreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : '启动一次性阅后即焚窗口失败');
    } finally {
      setLaunchingBurner(false);
    }
  };

  return (
    <div className="min-h-screen flex flex-col items-center justify-center p-6 bg-[radial-gradient(circle_at_top,_var(--tw-gradient-stops))] from-slate-900 via-[#090D16] to-[#060910]">
      <div className="w-full max-w-md rounded-2xl border border-white/10 bg-slate-900/80 backdrop-blur-xl p-8 shadow-2xl">
        <div className="flex flex-col items-center text-center mb-6">
          <div className="w-14 h-14 rounded-2xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400 mb-4 shadow-lg shadow-emerald-500/10">
            <Lock className="w-7 h-7" />
          </div>
          <h1 className="text-xl font-bold text-white">BrowseNest 保险库已锁定</h1>
          <p className="text-xs text-slate-400 mt-1">
            内存中所有密钥已清零 · 静态存档处于 HKDF-AES-256-GCM 密文保护态
          </p>
        </div>

        {status.pendingSealCount > 0 && (
          <div className="mb-4 rounded-xl border border-amber-500/40 bg-amber-500/10 px-3.5 py-2.5 text-xs text-amber-200 flex items-start gap-2">
            <Archive className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>
              有 <strong>{status.pendingSealCount}</strong> 个分身在锁库期间关闭，其最新登录态与站点数据已完整保留为「<strong>待封存</strong>」，解锁后即可一键完成加密归档。
            </span>
          </div>
        )}

        {error && (
          <div className="mb-4 rounded-xl border border-rose-500/40 bg-rose-500/10 px-3.5 py-2.5 text-xs text-rose-200">
            {error}
          </div>
        )}

        <form onSubmit={handleUnlock} className="space-y-4">
          {status.authMode === 'master_password' ? (
            <div>
              <div className="relative">
                <KeyRound className="w-4 h-4 text-slate-400 absolute left-3.5 top-3" />
                <input
                  type="password"
                  autoFocus
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder="输入保险库主密码解锁..."
                  disabled={cooldownSec > 0 || unlocking}
                  className="w-full rounded-xl bg-slate-950 border border-white/15 pl-10 pr-4 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-400 disabled:opacity-50"
                />
              </div>
            </div>
          ) : (
            <p className="text-xs text-center text-slate-300 bg-slate-950/60 rounded-xl p-3 border border-white/5">
              当前使用系统安全凭据保护模式，点击下方按钮立即解封保险库。
            </p>
          )}

          <button
            type="submit"
            disabled={unlocking || cooldownSec > 0}
            className="w-full py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm flex items-center justify-center gap-2 transition disabled:opacity-50 cursor-pointer"
          >
            <Unlock className="w-4 h-4" />
            {cooldownSec > 0
              ? `防爆破冷却中 (${cooldownSec}s)`
              : unlocking
                ? '正在通过 Argon2id 验证并解封...'
                : '解锁隐私分身保险库'}
          </button>
        </form>

        <div className="my-6 flex items-center gap-3">
          <div className="h-px flex-1 bg-white/10" />
          <span className="text-[11px] text-slate-500">或者免解锁应急访问</span>
          <div className="h-px flex-1 bg-white/10" />
        </div>

        <button
          type="button"
          disabled={launchingBurner}
          onClick={handleEmergencyBurner}
          className="w-full py-2.5 px-4 rounded-xl bg-violet-500/15 hover:bg-violet-500/25 border border-violet-500/40 text-violet-200 text-xs font-semibold flex items-center justify-center gap-2 transition disabled:opacity-50 cursor-pointer"
        >
          <Flame className="w-4 h-4 text-violet-400" />
          {launchingBurner
            ? '正在铸造临时隔离沙盒...'
            : '无需解锁保险库 · 直接开启一次性阅后即焚窗口'}
        </button>

        {status.activeBurnerCount > 0 && (
          <div className="mt-3 text-center text-[11px] text-violet-300">
            当前有 {status.activeBurnerCount} 个阅后即焚沙盒正在独立运行（关窗自动覆写粉碎）
          </div>
        )}
      </div>

      <div className="mt-6 flex items-center gap-2 text-[11px] text-slate-500">
        <Shield className="w-3.5 h-3.5 text-emerald-500/70" />
        <span>主进程密钥隔离 · 零外网连接 · 4KB 块填充防侧信道分析</span>
      </div>
    </div>
  );
};
