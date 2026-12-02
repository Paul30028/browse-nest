import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Download,
  FolderOpen,
  KeyRound,
  Lock,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import type {
  DetectedBrowserCandidate,
  KernelDownloadProgress,
  VaultAuthMode,
  VaultStatusSnapshot,
} from '../shared/types.ts';

function evaluatePasswordEntropy(pw: string): {
  bits: number;
  label: string;
  color: string;
  percent: number;
} {
  if (!pw) return { bits: 0, label: '未输入', color: 'bg-slate-700', percent: 0 };
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pw)) pool += 33;
  if (/[^\x00-\x7F]/.test(pw)) pool += 64;
  const bits = Math.round(pw.length * Math.log2(Math.max(pool, 2)));

  if (bits < 42) return { bits, label: `较弱 (${bits} bits)`, color: 'bg-rose-500', percent: 28 };
  if (bits < 68) return { bits, label: `良好 (${bits} bits)`, color: 'bg-amber-500', percent: 58 };
  if (bits < 95) return { bits, label: `高强度 (${bits} bits)`, color: 'bg-emerald-500', percent: 84 };
  return { bits, label: `军规级零知识熵 (${bits} bits)`, color: 'bg-cyan-400', percent: 100 };
}

interface Props {
  onInitialized: (status: VaultStatusSnapshot) => void;
}

export const OnboardingWizard: React.FC<Props> = ({ onInitialized }) => {
  const [step, setStep] = useState<1 | 2 | 3>(1);
  const [authMode, setAuthMode] = useState<VaultAuthMode>('master_password');
  const [password, setPassword] = useState('');
  const [confirmPw, setConfirmPw] = useState('');
  const [autoLockMinutes, setAutoLockMinutes] = useState(15);

  const [candidates, setCandidates] = useState<DetectedBrowserCandidate[]>([]);
  const [selectedChromiumPath, setSelectedChromiumPath] = useState('');
  const [selectedFirefoxPath, setSelectedFirefoxPath] = useState('');
  const [dlProgress, setDlProgress] = useState<KernelDownloadProgress | null>(null);
  const [downloading, setDownloading] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState('');

  const entropy = useMemo(() => evaluatePasswordEntropy(password), [password]);

  useEffect(() => {
    void window.browseNest.scanLocalKernels().then((list) => {
      setCandidates(list);
      const firstCr = list.find((c) => c.engine === 'chromium');
      const firstFf = list.find((c) => c.engine === 'firefox');
      if (firstCr) setSelectedChromiumPath(firstCr.path);
      if (firstFf) setSelectedFirefoxPath(firstFf.path);
    });
    const unsub = window.browseNest.onKernelDownloadProgress((p) => setDlProgress(p));
    return unsub;
  }, []);

  const handleNextStep1 = () => {
    setError('');
    if (authMode === 'master_password') {
      if (password.length < 8) {
        setError('主密码至少需要 8 个字符以保障 Argon2id 抗爆破强度');
        return;
      }
      if (password !== confirmPw) {
        setError('两次输入的主密码不一致');
        return;
      }
    }
    setStep(2);
  };

  const handleDownloadOfficialKernel = async () => {
    setError('');
    setDownloading(true);
    try {
      const meta = await window.browseNest.downloadFingerprintChromium();
      setSelectedChromiumPath(meta.configuredPath);
      const updated = await window.browseNest.scanLocalKernels();
      setCandidates(updated);
    } catch (e) {
      setError(e instanceof Error ? e.message : '自动下载内核失败，可手动选择本地内核');
    } finally {
      setDownloading(false);
    }
  };

  const handlePickManualKernel = async () => {
    setError('');
    try {
      const meta = await window.browseNest.pickKernelExecutableDialog();
      if (meta) {
        if (meta.engine === 'firefox') {
          setSelectedFirefoxPath(meta.configuredPath);
        } else {
          setSelectedChromiumPath(meta.configuredPath);
        }
        if (!candidates.some((c) => c.path === meta.configuredPath)) {
          setCandidates((prev) => [
            {
              name: `手动绑定内核 (${meta.version})`,
              path: meta.configuredPath,
              engine: meta.engine,
              type: meta.detectedType,
            },
            ...prev,
          ]);
        }
      }
    } catch (e) {
      setError(e instanceof Error ? e.message : '读取内核文件失败');
    }
  };

  const handleFinish = async () => {
    setError('');
    setSubmitting(true);
    try {
      const status = await window.browseNest.initializeVault({
        authMode,
        masterPassword: authMode === 'master_password' ? password : undefined,
        autoLockMinutes,
        kernelPath: selectedChromiumPath || undefined,
        firefoxKernelPath: selectedFirefoxPath || undefined,
      });
      onInitialized(status);
    } catch (e) {
      setError(e instanceof Error ? e.message : '初始化保险库失败');
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center p-6 bg-[radial-gradient(ellipse_at_top,_var(--tw-gradient-stops))] from-emerald-950/35 via-[#090D16] to-[#090D16]">
      <div className="w-full max-w-2xl rounded-2xl border border-white/10 bg-slate-900/75 backdrop-blur-xl shadow-2xl p-8">
        <div className="flex items-center justify-between mb-6">
          <div className="flex items-center gap-3">
            <div className="w-11 h-11 rounded-xl bg-emerald-500/15 border border-emerald-500/40 flex items-center justify-center text-emerald-400">
              <ShieldCheck className="w-6 h-6" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-white tracking-tight">
                BrowseNest 零信任隐私保险库初始化
              </h1>
              <p className="text-xs text-slate-400">
                支持 Chromium & Firefox 双引擎 · Argon2id + HKDF-AES-256-GCM 流式封存
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 text-xs font-medium">
            {[1, 2, 3].map((n) => (
              <span
                key={n}
                className={`w-7 h-7 rounded-full flex items-center justify-center border ${
                  step === n
                    ? 'bg-emerald-500/20 border-emerald-400 text-emerald-300'
                    : step > n
                      ? 'bg-emerald-500 text-slate-950 border-emerald-500'
                      : 'border-white/10 text-slate-500'
                }`}
              >
                {n}
              </span>
            ))}
          </div>
        </div>

        {error && (
          <div className="mb-5 rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-200">
            {error}
          </div>
        )}

        {step === 1 && (
          <div className="space-y-5">
            <div className="grid grid-cols-2 gap-3">
              <button
                type="button"
                onClick={() => setAuthMode('master_password')}
                className={`text-left p-4 rounded-xl border transition cursor-pointer ${
                  authMode === 'master_password'
                    ? 'border-emerald-500/60 bg-emerald-500/10'
                    : 'border-white/10 bg-slate-950/50 hover:border-white/20'
                }`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-white mb-1">
                  <KeyRound className="w-4 h-4 text-emerald-400" />
                  零知识主密码模式（强烈推荐）
                </div>
                <p className="text-xs text-slate-400">
                  使用 Argon2id 派生密钥，即使硬盘被拆走也无法解密任何分身。
                </p>
              </button>

              <button
                type="button"
                onClick={() => setAuthMode('os_credential')}
                className={`text-left p-4 rounded-xl border transition cursor-pointer ${
                  authMode === 'os_credential'
                    ? 'border-emerald-500/60 bg-emerald-500/10'
                    : 'border-white/10 bg-slate-950/50 hover:border-white/20'
                }`}
              >
                <div className="flex items-center gap-2 text-sm font-semibold text-white mb-1">
                  <Lock className="w-4 h-4 text-cyan-400" />
                  本机凭据快速模式
                </div>
                <p className="text-xs text-slate-400">
                  由系统 DPAPI 托管随机密钥，启动免输密码，后续可随时升级主密码。
                </p>
              </button>
            </div>

            {authMode === 'master_password' && (
              <div className="space-y-4 bg-slate-950/60 p-5 rounded-xl border border-white/5">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    设定保险库主密码（至少 8 位）
                  </label>
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="输入高强度主密码或长口令短语..."
                    className="w-full rounded-lg bg-slate-900 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-400"
                  />
                  <div className="mt-2 flex items-center justify-between text-xs">
                    <div className="w-2/3 h-1.5 rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className={`h-full transition-all ${entropy.color}`}
                        style={{ width: `${entropy.percent}%` }}
                      />
                    </div>
                    <span className="text-slate-400">{entropy.label}</span>
                  </div>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    再次确认主密码
                  </label>
                  <input
                    type="password"
                    value={confirmPw}
                    onChange={(e) => setConfirmPw(e.target.value)}
                    placeholder="再次输入主密码..."
                    className="w-full rounded-lg bg-slate-900 border border-white/15 px-3.5 py-2.5 text-sm text-white focus:outline-none focus:border-emerald-400"
                  />
                </div>

                <p className="text-xs text-amber-300/90 bg-amber-500/10 border border-amber-500/25 rounded-lg p-3">
                  ⚠️ 零知识声明：BrowseNest 无任何云端服务器，绝不备份密码。遗忘主密码将导致加密分身无法恢复。
                </p>
              </div>
            )}

            <div className="flex justify-end">
              <button
                type="button"
                onClick={handleNextStep1}
                className="px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-sm transition cursor-pointer"
              >
                下一步：绑定双引擎隐私内核 →
              </button>
            </div>
          </div>
        )}

        {step === 2 && (
          <div className="space-y-5">
            <div className="rounded-xl border border-white/10 bg-slate-950/60 p-4">
              <div className="flex items-center justify-between mb-3">
                <div className="flex items-center gap-2 text-sm font-semibold text-white">
                  <Cpu className="w-4 h-4 text-emerald-400" />
                  自动识别或下载 Chromium / Firefox 隐私内核
                </div>
                <div className="flex gap-2">
                  <button
                    type="button"
                    disabled={downloading}
                    onClick={handleDownloadOfficialKernel}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500/15 border border-emerald-500/40 text-emerald-300 text-xs hover:bg-emerald-500/25 disabled:opacity-50 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    {downloading ? '下载中...' : '一键获取开源 fingerprint-chromium'}
                  </button>
                  <button
                    type="button"
                    onClick={handlePickManualKernel}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 border border-white/10 text-slate-200 text-xs hover:bg-slate-700 cursor-pointer"
                  >
                    <FolderOpen className="w-3.5 h-3.5" />
                    手动指定 Chromium / Firefox
                  </button>
                </div>
              </div>

              {dlProgress && (
                <div className="mb-3 rounded-lg bg-slate-900 p-3 border border-emerald-500/30">
                  <div className="flex justify-between text-xs text-emerald-300 mb-1.5">
                    <span>{dlProgress.message}</span>
                    <span>{dlProgress.percent}%</span>
                  </div>
                  <div className="w-full h-1.5 rounded-full bg-slate-800 overflow-hidden">
                    <div
                      className="h-full bg-emerald-400 transition-all"
                      style={{ width: `${dlProgress.percent}%` }}
                    />
                  </div>
                </div>
              )}

              <div className="space-y-2 max-h-56 overflow-y-auto">
                {candidates.length === 0 ? (
                  <p className="text-xs text-slate-400 py-4 text-center">
                    暂未自动扫描到内核，可点击上方按钮下载或手动绑定 `chrome.exe` / `firefox.exe`。
                  </p>
                ) : (
                  candidates.map((c) => {
                    const checked =
                      c.engine === 'firefox'
                        ? selectedFirefoxPath === c.path
                        : selectedChromiumPath === c.path;
                    return (
                      <label
                        key={c.path}
                        className={`flex items-start gap-3 p-3 rounded-lg border cursor-pointer transition ${
                          checked
                            ? 'border-emerald-500/60 bg-emerald-500/10'
                            : 'border-white/5 bg-slate-900/60 hover:border-white/15'
                        }`}
                      >
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => {
                            if (c.engine === 'firefox') {
                              setSelectedFirefoxPath(checked ? '' : c.path);
                            } else {
                              setSelectedChromiumPath(checked ? '' : c.path);
                            }
                          }}
                          className="mt-1 accent-emerald-500"
                        />
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-semibold text-white">{c.name}</span>
                            <span
                              className={`text-[10px] px-1.5 py-0.5 rounded font-mono uppercase ${
                                c.engine === 'firefox'
                                  ? 'bg-orange-500/20 text-orange-300 border border-orange-500/30'
                                  : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                              }`}
                            >
                              {c.engine}
                            </span>
                          </div>
                          <div className="text-[11px] text-slate-400 truncate font-mono mt-0.5">
                            {c.path}
                          </div>
                        </div>
                      </label>
                    );
                  })
                )}
              </div>
            </div>

            <div className="flex justify-between">
              <button
                type="button"
                onClick={() => setStep(1)}
                className="px-4 py-2 rounded-xl border border-white/10 text-slate-300 text-sm hover:bg-white/5 cursor-pointer"
              >
                ← 上一步
              </button>
              <button
                type="button"
                onClick={() => setStep(3)}
                className="px-5 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-sm cursor-pointer"
              >
                下一步：确认护盾策略 →
              </button>
            </div>
          </div>
        )}

        {step === 3 && (
          <div className="space-y-5">
            <div className="rounded-xl border border-white/10 bg-slate-950/60 p-5 space-y-4">
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  空闲自动锁定保险库时长
                </label>
                <select
                  value={autoLockMinutes}
                  onChange={(e) => setAutoLockMinutes(Number(e.target.value))}
                  className="w-full rounded-lg bg-slate-900 border border-white/15 px-3 py-2 text-sm text-white"
                >
                  <option value={5}>5 分钟无操作自动抹除内存密钥</option>
                  <option value={15}>15 分钟无操作自动锁定（推荐）</option>
                  <option value={30}>30 分钟无操作自动锁定</option>
                  <option value={60}>60 分钟无操作自动锁定</option>
                  <option value={0}>仅在关闭软件或手动点击时锁定</option>
                </select>
              </div>

              <div className="space-y-2 text-xs text-slate-300 pt-2 border-t border-white/10">
                <div className="flex items-center gap-2 text-emerald-300 font-medium">
                  <Sparkles className="w-4 h-4" />
                  已默认激活的安全与隐私护盾：
                </div>
                <ul className="space-y-1.5 text-slate-400 pl-1">
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    主进程文件密钥隔离：每个环境 256-bit FEK 永不离开安全主进程，且保留恶意钓鱼网站本地防护
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    Chromium + Firefox 双引擎支持，搭载分域确定性加噪、`Sec-GPC: 1` 与 URL 追踪后缀净化
                  </li>
                  <li className="flex items-center gap-2">
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    锁库关窗或磁盘满时自动进入「待封存」零丢失保护态，流式归档支持超大 IndexedDB 数据
                  </li>
                </ul>
              </div>
            </div>

            <div className="flex justify-between">
              <button
                type="button"
                onClick={() => setStep(2)}
                className="px-4 py-2 rounded-xl border border-white/10 text-slate-300 text-sm hover:bg-white/5 cursor-pointer"
              >
                ← 上一步
              </button>
              <button
                type="button"
                disabled={submitting}
                onClick={handleFinish}
                className="px-6 py-2.5 rounded-xl bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-sm disabled:opacity-50 cursor-pointer"
              >
                {submitting ? '正在派生密钥并铸造保险库...' : '完成铸造并进入隐私舱'}
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
