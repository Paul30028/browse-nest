import React, { useState } from 'react';
import { Globe, Plus, Trash2, X, Zap } from 'lucide-react';
import type { ProxyProtocol, PublicSavedProxyNode } from '../shared/types.ts';

interface Props {
  proxies: PublicSavedProxyNode[];
  onClose: () => void;
  onChanged: () => void;
}

function parseProxyQuickString(raw: string): {
  protocol: ProxyProtocol;
  host: string;
  port: number;
  username?: string;
  password?: string;
} | null {
  const trimmed = raw.trim();
  try {
    if (trimmed.includes('://')) {
      const u = new URL(trimmed);
      const proto = u.protocol.replace(':', '').toLowerCase();
      if (proto === 'socks5' || proto === 'http' || proto === 'https') {
        return {
          protocol: proto,
          host: u.hostname,
          port: Number(u.port || 1080),
          username: decodeURIComponent(u.username || ''),
          password: decodeURIComponent(u.password || ''),
        };
      }
    }
    const parts = trimmed.split(':');
    if (parts.length === 4 && !Number.isNaN(Number(parts[1]))) {
      return {
        protocol: 'socks5',
        host: parts[0],
        port: Number(parts[1]),
        username: parts[2],
        password: parts[3],
      };
    }
  } catch {
    return null;
  }
  return null;
}

export const ProxyVaultModal: React.FC<Props> = ({ proxies, onClose, onChanged }) => {
  const [quickUri, setQuickUri] = useState('');
  const [name, setName] = useState('');
  const [protocol, setProtocol] = useState<ProxyProtocol>('socks5');
  const [host, setHost] = useState('');
  const [port, setPort] = useState(1080);
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [testingId, setTestingId] = useState<string | null>(null);
  const [error, setError] = useState('');

  const handleQuickParse = (val: string) => {
    setQuickUri(val);
    const parsed = parseProxyQuickString(val);
    if (parsed) {
      setProtocol(parsed.protocol);
      setHost(parsed.host);
      setPort(parsed.port);
      setUsername(parsed.username || '');
      setPassword(parsed.password || '');
      if (!name) setName(`${parsed.protocol.toUpperCase()} · ${parsed.host}`);
    }
  };

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    setError('');
    if (!host.trim() || !port) {
      setError('请填写代理服务器地址与端口');
      return;
    }
    try {
      await window.browseNest.saveProxyNode({
        name: name.trim() || `${protocol.toUpperCase()} ${host}:${port}`,
        protocol,
        host: host.trim(),
        port,
        username: username || undefined,
        password: password || undefined,
      });
      setQuickUri('');
      setName('');
      setHost('');
      setUsername('');
      setPassword('');
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : '添加代理失败');
    }
  };

  const handleProbe = async (px: PublicSavedProxyNode) => {
    setTestingId(px.id);
    try {
      await window.browseNest.probeProxy({
        savedProxyId: px.id,
        updateSavedProxyStatus: true,
      });
      onChanged();
    } finally {
      setTestingId(null);
    }
  };

  const handleDelete = async (id: string) => {
    await window.browseNest.deleteProxyNode(id);
    onChanged();
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-xs p-6">
      <div className="w-full max-w-3xl rounded-2xl border border-white/10 bg-[#0C1220] shadow-2xl flex flex-col max-h-[86vh]">
        <div className="px-6 py-4 border-b border-white/10 flex items-center justify-between">
          <div className="flex items-center gap-2.5">
            <Globe className="w-5 h-5 text-cyan-400" />
            <div>
              <h2 className="text-base font-bold text-white">零知识加密代理节点库</h2>
              <p className="text-xs text-slate-400">
                密码仅驻留安全主进程（界面仅回显脱敏状态）· SOCKS5 默认强制远端 DNS 解析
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

        <div className="p-6 overflow-y-auto space-y-5">
          {error && (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-2.5 text-xs text-rose-200">
              {error}
            </div>
          )}

          <form
            onSubmit={handleAdd}
            className="rounded-xl border border-white/10 bg-slate-950/65 p-4 space-y-3"
          >
            <div>
              <label className="block text-[11px] text-slate-400 mb-1">
                智能一键粘贴识别（支持 `socks5://user:pass@host:port` 或 `host:port:user:pass`）
              </label>
              <input
                type="text"
                value={quickUri}
                onChange={(e) => handleQuickParse(e.target.value)}
                placeholder="粘贴代理链接自动拆分填入..."
                className="w-full rounded-lg bg-slate-900 border border-white/10 px-3 py-2 text-xs font-mono text-emerald-300"
              />
            </div>

            <div className="grid grid-cols-12 gap-2.5">
              <input
                type="text"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="节点备注名 (如 瑞士苏黎世)"
                className="col-span-3 rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
              />
              <select
                value={protocol}
                onChange={(e) => setProtocol(e.target.value as ProxyProtocol)}
                className="col-span-2 rounded-lg bg-slate-900 border border-white/15 px-2 py-2 text-xs text-white"
              >
                <option value="socks5">SOCKS5</option>
                <option value="http">HTTP</option>
                <option value="https">HTTPS</option>
              </select>
              <input
                type="text"
                value={host}
                onChange={(e) => setHost(e.target.value)}
                placeholder="主机 / IP"
                className="col-span-3 rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
              />
              <input
                type="number"
                value={port}
                onChange={(e) => setPort(Number(e.target.value))}
                placeholder="端口"
                className="col-span-2 rounded-lg bg-slate-900 border border-white/15 px-2.5 py-2 text-xs text-white"
              />
              <button
                type="submit"
                className="col-span-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                加密保存
              </button>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <input
                type="text"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="认证用户名 (选填)"
                className="rounded-lg bg-slate-900 border border-white/15 px-2.5 py-1.5 text-xs text-white"
              />
              <input
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="认证密码 (保存后主进程托管，不向界面明文回传)"
                className="rounded-lg bg-slate-900 border border-white/15 px-2.5 py-1.5 text-xs text-white"
              />
            </div>
          </form>

          <div className="space-y-2.5">
            {proxies.length === 0 ? (
              <div className="text-center py-8 text-xs text-slate-500">
                暂未保存任何代理节点
              </div>
            ) : (
              proxies.map((px) => (
                <div
                  key={px.id}
                  className="flex items-center justify-between rounded-xl border border-white/10 bg-slate-900/60 px-4 py-3"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-semibold text-white">{px.name}</span>
                      <span className="px-2 py-0.5 rounded-md text-[10px] font-mono uppercase bg-slate-800 text-cyan-300 border border-white/10">
                        {px.protocol}
                      </span>
                      {px.healthy === true && (
                        <span className="text-[11px] text-emerald-400">
                          ● {px.lastLatencyMs}ms · {px.lastCountry} ({px.lastExitIp}) ·{' '}
                          {px.lastTimezone}
                        </span>
                      )}
                      {px.healthy === false && (
                        <span className="text-[11px] text-rose-400">● 连接超时或不可达</span>
                      )}
                    </div>
                    <div className="text-xs font-mono text-slate-400 mt-0.5">
                      {px.host}:{px.port}{' '}
                      {px.hasPassword
                        ? `· 账号 ${px.username || '-'} (密码已脱敏保护)`
                        : '· 无密节点'}
                    </div>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={testingId === px.id}
                      onClick={() => handleProbe(px)}
                      className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-cyan-300 border border-white/10 cursor-pointer disabled:opacity-50"
                    >
                      <Zap className="w-3.5 h-3.5" />
                      {testingId === px.id ? '测速中...' : '测速验真'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDelete(px.id)}
                      className="p-1.5 rounded-lg text-slate-400 hover:text-rose-400 hover:bg-rose-500/10 cursor-pointer"
                    >
                      <Trash2 className="w-4 h-4" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
};
