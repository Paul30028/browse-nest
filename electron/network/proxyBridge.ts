import http from 'node:http';
import https from 'node:https';
import net from 'node:net';
import tls from 'node:tls';
import type { ProxyEndpoint, ProxyProbeResult } from '../../src/shared/types.ts';

// ============================================================================
// BrowseNest Local Loopback Proxy Bridge & Fail-Closed Tunnel
// - Binds strictly to 127.0.0.1:<ephemeralPort> (zero LAN exposure)
// - Bridges unauthenticated local Chromium traffic to authenticated upstream
//   SOCKS5 (RFC 1928 + RFC 1929) or HTTP/HTTPS CONNECT proxies
// - Enforces Remote DNS (SOCKS5 ATYP = 0x03 Domain) -> Zero Local ISP DNS Leak!
// - Fail-Closed Kill Switch: Upstream failure immediately destroys sockets
// ============================================================================

const COUNTRY_LANGUAGE_MAP: Record<string, string[]> = {
  US: ['en-US', 'en'],
  GB: ['en-GB', 'en'],
  CA: ['en-CA', 'en-US', 'en'],
  AU: ['en-AU', 'en'],
  SG: ['en-SG', 'zh-CN', 'en'],
  JP: ['ja-JP', 'ja', 'en-US'],
  KR: ['ko-KR', 'ko', 'en-US'],
  DE: ['de-DE', 'de', 'en-US'],
  FR: ['fr-FR', 'fr', 'en-US'],
  NL: ['nl-NL', 'nl', 'en-US'],
  CH: ['de-CH', 'fr-CH', 'en-US'],
  SE: ['sv-SE', 'sv', 'en-US'],
  HK: ['zh-HK', 'zh-TW', 'en-US'],
  TW: ['zh-TW', 'zh', 'en-US'],
  CN: ['zh-CN', 'zh'],
};

function readExactBytes(socket: net.Socket, count: number, timeoutMs = 10000): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let total = 0;

    const timer = setTimeout(() => {
      cleanup();
      reject(new Error('Upstream proxy handshake timed out'));
    }, timeoutMs);

    const onReadable = () => {
      while (total < count) {
        const needed = count - total;
        const chunk = socket.read(needed) as Buffer | null;
        if (!chunk) break;
        chunks.push(chunk);
        total += chunk.length;
      }
      if (total === count) {
        cleanup();
        resolve(Buffer.concat(chunks, count));
      }
    };

    const onError = (err: Error) => {
      cleanup();
      reject(err);
    };

    const onClose = () => {
      cleanup();
      reject(new Error('Upstream proxy closed connection prematurely'));
    };

    function cleanup() {
      clearTimeout(timer);
      socket.off('readable', onReadable);
      socket.off('error', onError);
      socket.off('close', onClose);
    }

    socket.on('readable', onReadable);
    socket.on('error', onError);
    socket.on('close', onClose);
    onReadable();
  });
}

/**
 * Establishes an outbound TCP stream to (targetHost:targetPort) via an upstream
 * SOCKS5 or HTTP/HTTPS proxy. Never resolves targetHost locally!
 */
export async function openUpstreamProxyTunnel(
  upstream: ProxyEndpoint,
  targetHost: string,
  targetPort: number,
  timeoutMs = 12000,
): Promise<net.Socket> {
  if (upstream.protocol === 'socks5') {
    return openSocks5Tunnel(upstream, targetHost, targetPort, timeoutMs);
  }
  return openHttpConnectTunnel(upstream, targetHost, targetPort, timeoutMs);
}

async function openSocks5Tunnel(
  upstream: ProxyEndpoint,
  targetHost: string,
  targetPort: number,
  timeoutMs: number,
): Promise<net.Socket> {
  const socket = await new Promise<net.Socket>((resolve, reject) => {
    const s = net.connect({ host: upstream.host, port: upstream.port });
    const t = setTimeout(() => {
      s.destroy();
      reject(new Error(`连接 SOCKS5 代理超时 (${upstream.host}:${upstream.port})`));
    }, timeoutMs);

    s.once('connect', () => {
      clearTimeout(t);
      resolve(s);
    });
    s.once('error', (err) => {
      clearTimeout(t);
      reject(err);
    });
  });

  try {
    const hasAuth = Boolean(upstream.username && upstream.username.length > 0);
    // Greeting: VER=0x05, NMETHODS, METHODS (0x00 NoAuth, 0x02 User/Pass)
    const greeting = hasAuth
      ? Buffer.from([0x05, 0x02, 0x00, 0x02])
      : Buffer.from([0x05, 0x01, 0x00]);
    socket.write(greeting);

    const methodResp = await readExactBytes(socket, 2, timeoutMs);
    if (methodResp[0] !== 0x05) {
      throw new Error('无效的 SOCKS5 协议响应');
    }

    if (methodResp[1] === 0x02) {
      const userBuf = Buffer.from(upstream.username ?? '', 'utf8');
      const passBuf = Buffer.from(upstream.password ?? '', 'utf8');
      if (userBuf.length > 255 || passBuf.length > 255) {
        throw new Error('SOCKS5 账号或密码超出 255 字节上限');
      }
      // RFC 1929 Username/Password subnegotiation (VER = 0x01)
      const authReq = Buffer.concat([
        Buffer.from([0x01, userBuf.length]),
        userBuf,
        Buffer.from([passBuf.length]),
        passBuf,
      ]);
      socket.write(authReq);
      passBuf.fill(0);

      const authResp = await readExactBytes(socket, 2, timeoutMs);
      if (authResp[1] !== 0x00) {
        throw new Error('SOCKS5 代理账号或密码认证失败');
      }
    } else if (methodResp[1] !== 0x00) {
      throw new Error('SOCKS5 代理拒绝了认证方式');
    }

    // CONNECT Request: Always prefer ATYP=0x03 (Domain) to prevent local DNS leak!
    const ipVersion = net.isIP(targetHost);
    let addrPart: Buffer;
    if (ipVersion === 4) {
      const octets = targetHost.split('.').map((n) => Number.parseInt(n, 10));
      addrPart = Buffer.from([0x01, ...octets]);
    } else if (ipVersion === 6) {
      // Pass IPv6 literal or domain safely; domain format works on most proxies too,
      // or parse 16-byte IPv6
      const hostBuf = Buffer.from(targetHost, 'utf8');
      addrPart = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
    } else {
      const hostBuf = Buffer.from(targetHost, 'utf8');
      addrPart = Buffer.concat([Buffer.from([0x03, hostBuf.length]), hostBuf]);
    }

    const portBuf = Buffer.allocUnsafe(2);
    portBuf.writeUInt16BE(targetPort, 0);

    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), addrPart, portBuf]));

    const connHead = await readExactBytes(socket, 4, timeoutMs);
    if (connHead[0] !== 0x05 || connHead[1] !== 0x00) {
      throw new Error(`SOCKS5 目标隧道建立失败 (错误码 0x${connHead[1].toString(16)})`);
    }

    // Consume BND.ADDR + BND.PORT
    const atyp = connHead[3];
    if (atyp === 0x01) {
      await readExactBytes(socket, 4 + 2, timeoutMs);
    } else if (atyp === 0x04) {
      await readExactBytes(socket, 16 + 2, timeoutMs);
    } else if (atyp === 0x03) {
      const lenByte = await readExactBytes(socket, 1, timeoutMs);
      await readExactBytes(socket, lenByte[0] + 2, timeoutMs);
    }

    return socket;
  } catch (err) {
    socket.destroy();
    throw err;
  }
}

async function openHttpConnectTunnel(
  upstream: ProxyEndpoint,
  targetHost: string,
  targetPort: number,
  timeoutMs: number,
): Promise<net.Socket> {
  const socket: net.Socket = await new Promise((resolve, reject) => {
    const onConnect = (s: net.Socket) => {
      clearTimeout(t);
      resolve(s);
    };
    const s =
      upstream.protocol === 'https'
        ? tls.connect(
            { host: upstream.host, port: upstream.port, servername: upstream.host },
            () => onConnect(s),
          )
        : net.connect({ host: upstream.host, port: upstream.port }, () => onConnect(s));

    const t = setTimeout(() => {
      s.destroy();
      reject(new Error(`连接 HTTP 代理超时 (${upstream.host}:${upstream.port})`));
    }, timeoutMs);

    s.once('error', (err) => {
      clearTimeout(t);
      reject(err);
    });
  });

  return new Promise<net.Socket>((resolve, reject) => {
    const authHeader =
      upstream.username && upstream.username.length > 0
        ? `Proxy-Authorization: Basic ${Buffer.from(
            `${upstream.username}:${upstream.password ?? ''}`,
            'utf8',
          ).toString('base64')}\r\n`
        : '';

    const reqStr =
      `CONNECT ${targetHost}:${targetPort} HTTP/1.1\r\n` +
      `Host: ${targetHost}:${targetPort}\r\n` +
      authHeader +
      `Proxy-Connection: Keep-Alive\r\n\r\n`;

    let headerBuf = Buffer.alloc(0);
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('HTTP CONNECT 代理隧道握手超时'));
    }, timeoutMs);

    const onData = (chunk: Buffer) => {
      headerBuf = Buffer.concat([headerBuf, chunk]);
      const endIdx = headerBuf.indexOf('\r\n\r\n');
      if (endIdx !== -1) {
        clearTimeout(timer);
        socket.off('data', onData);
        const statusLine = headerBuf.subarray(0, headerBuf.indexOf('\r\n')).toString('ascii');
        if (!/^HTTP\/1\.[01]\s+200\b/i.test(statusLine)) {
          socket.destroy();
          reject(new Error(`HTTP 代理拒绝连接: ${statusLine}`));
          return;
        }
        const leftover = headerBuf.subarray(endIdx + 4);
        if (leftover.length > 0) {
          socket.unshift(leftover);
        }
        resolve(socket);
      }
    };

    socket.on('data', onData);
    socket.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
    socket.write(reqStr);
  });
}

export class LocalProxyBridge {
  private server: http.Server | null = null;
  private readonly activeSockets = new Set<net.Socket>();
  private port = 0;
  private killed = false;
  private readonly upstream: ProxyEndpoint;

  constructor(upstream: ProxyEndpoint) {
    this.upstream = upstream;
  }

  get listenPort(): number {
    return this.port;
  }

  get proxyServerArg(): string {
    return `http://127.0.0.1:${this.port}`;
  }

  async start(): Promise<number> {
    if (this.server) return this.port;

    const srv = http.createServer(async (req, res) => {
      if (this.killed || !req.url) {
        res.destroy();
        return;
      }
      try {
        const parsed = new URL(req.url);
        const targetPort = parsed.port
          ? Number.parseInt(parsed.port, 10)
          : parsed.protocol === 'https:'
            ? 443
            : 80;

        const upstreamSock = await openUpstreamProxyTunnel(
          this.upstream,
          parsed.hostname,
          targetPort,
        );
        this.trackSocket(upstreamSock);

        const pathAndQuery = `${parsed.pathname || '/'}${parsed.search || ''}`;
        const headerLines: string[] = [`${req.method ?? 'GET'} ${pathAndQuery} HTTP/1.1`];
        for (const [k, v] of Object.entries(req.headers)) {
          const lk = k.toLowerCase();
          if (lk.startsWith('proxy-') || lk === 'connection') continue;
          if (Array.isArray(v)) {
            for (const item of v) headerLines.push(`${k}: ${item}`);
          } else if (v !== undefined) {
            headerLines.push(`${k}: ${v}`);
          }
        }
        headerLines.push('Connection: close');
        upstreamSock.write(`${headerLines.join('\r\n')}\r\n\r\n`);
        req.pipe(upstreamSock);
        upstreamSock.pipe(res.socket!);
        upstreamSock.on('error', () => res.destroy());
      } catch {
        // Fail-Closed: Never fall back to direct network!
        res.writeHead(502, { 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('BrowseNest Fail-Closed Kill Switch: Upstream proxy unreachable.');
      }
    });

    srv.on('connect', async (req, clientSocket, head) => {
      const sock = clientSocket as net.Socket;
      this.trackSocket(sock);
      if (this.killed || !req.url) {
        sock.destroy();
        return;
      }

      const [rawHost, rawPort] = req.url.split(':');
      const targetHost = rawHost || '';
      const targetPort = rawPort ? Number.parseInt(rawPort, 10) : 443;

      try {
        const upstreamSock = await openUpstreamProxyTunnel(
          this.upstream,
          targetHost,
          targetPort,
        );
        this.trackSocket(upstreamSock);

        sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
        if (head && head.length > 0) {
          upstreamSock.write(head);
        }
        upstreamSock.pipe(sock);
        sock.pipe(upstreamSock);

        upstreamSock.on('error', () => sock.destroy());
        sock.on('error', () => upstreamSock.destroy());
        upstreamSock.on('close', () => sock.destroy());
        sock.on('close', () => upstreamSock.destroy());
      } catch {
        // Fail-Closed Kill Switch: immediately reject tunnel
        sock.write('HTTP/1.1 502 Bad Gateway\r\n\r\n');
        sock.destroy();
      }
    });

    await new Promise<void>((resolve, reject) => {
      srv.once('error', reject);
      srv.listen(0, '127.0.0.1', () => {
        const addr = srv.address();
        if (addr && typeof addr === 'object') {
          this.port = addr.port;
          this.server = srv;
          resolve();
        } else {
          reject(new Error('Failed to bind local proxy bridge on 127.0.0.1'));
        }
      });
    });

    return this.port;
  }

  async stop(): Promise<void> {
    this.killed = true;
    for (const s of this.activeSockets) {
      s.destroy();
    }
    this.activeSockets.clear();
    if (this.server) {
      const srv = this.server;
      this.server = null;
      await new Promise<void>((resolve) => srv.close(() => resolve()));
    }
  }

  private trackSocket(sock: net.Socket): void {
    this.activeSockets.add(sock);
    sock.once('close', () => this.activeSockets.delete(sock));
  }
}

/**
 * Probes exit IP, Country, Timezone, and Latency strictly through the given proxy
 * (or direct if proxy is undefined) to power Geo-Sync & Fail-Closed verification.
 */
export async function probeNetworkEnvironment(
  proxy?: ProxyEndpoint,
  timeoutMs = 10000,
): Promise<ProxyProbeResult> {
  const started = Date.now();
  try {
    const rawJson = await fetchHttpsJsonViaOptionalProxy(
      'ipwho.is',
      '/',
      proxy,
      timeoutMs,
    );
    const latencyMs = Date.now() - started;
    const data = JSON.parse(rawJson) as {
      success?: boolean;
      ip?: string;
      country?: string;
      country_code?: string;
      city?: string;
      latitude?: number;
      longitude?: number;
      connection?: { isp?: string; org?: string };
      timezone?: { id?: string };
      message?: string;
    };

    if (data.success === false || !data.ip) {
      return {
        ok: false,
        error: data.message || '出口 IP 检测服务返回无效响应',
      };
    }

    const cc = (data.country_code || 'US').toUpperCase();
    const languages = COUNTRY_LANGUAGE_MAP[cc] ?? ['en-US', 'en'];

    return {
      ok: true,
      exitIp: data.ip,
      country: data.country || cc,
      countryCode: cc,
      city: data.city || '',
      isp: data.connection?.isp || data.connection?.org || '',
      timezone: data.timezone?.id || Intl.DateTimeFormat().resolvedOptions().timeZone,
      languages,
      latitude: data.latitude,
      longitude: data.longitude,
      latencyMs,
    };
  } catch (err) {
    return {
      ok: false,
      error: err instanceof Error ? err.message : '代理连接失败',
    };
  }
}

async function fetchHttpsJsonViaOptionalProxy(
  host: string,
  pathUrl: string,
  proxy: ProxyEndpoint | undefined,
  timeoutMs: number,
): Promise<string> {
  let rawSocket: net.Socket | undefined;
  if (proxy) {
    rawSocket = await openUpstreamProxyTunnel(proxy, host, 443, timeoutMs);
  }

  return new Promise<string>((resolve, reject) => {
    const req = https.request(
      {
        hostname: host,
        port: 443,
        path: pathUrl,
        method: 'GET',
        headers: {
          Accept: 'application/json',
          'User-Agent': 'curl/8.7.1',
          Connection: 'close',
        },
        timeout: timeoutMs,
        ...(rawSocket
          ? {
              createConnection: () =>
                tls.connect({
                  socket: rawSocket,
                  servername: host,
                }),
            }
          : {}),
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (c: Buffer) => chunks.push(c));
        res.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error('网络出口探测超时'));
    });
    req.on('error', reject);
    req.end();
  });
}
