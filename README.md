# BrowseNest · 零信任本地隐私分身舱

面向个人隐私保护的零知识反追踪指纹浏览器管理器。**无注册账号、零遥测回传、全盘静态密文、关闭即覆写粉碎。**

## 核心隐私护盾架构

1. **零知识信封加密底座（Zero-Knowledge Envelope Encryption）**
   - 采用 **Argon2id**（OWASP 标准 `m = 19 MiB, t = 2, p = 1`）从用户主密码派生主密钥 `KEK`，封装 256-bit `Vault DEK`。
   - 索引数据库对齐填充至 **4096 字节整数倍**（防御冷磁盘元数据侧信道分析），经 **HKDF-AES-256-GCM**（单次独立子密钥 + 硬件 AES-NI 加速，100% 兼容 Chromium BoringSSL 与 OpenSSL）认证加密落盘。
   - 每个持久分身拥有独立的 256-bit 文件加密密钥（`Profile FEK`），支持毫秒级修改主密码与一键轮换密钥。
2. **`.bnvault` 流式分块加密与多轮安全粉碎（Seal & Multi-Pass Shred）**
   - 启动时解封核心会话至独占临时目录；窗口关闭瞬间自动剔除百 MB 级无用缓存（`Cache / GPUCache / Code Cache`），将核心状态压缩并按 64KB 认证分块写入 `.bnvault`。
   - 随后对临时运行目录执行**三轮安全销毁**（零字节覆写 $\rightarrow$ CSPRNG 随机流覆写 $\rightarrow$ 混淆重命名文件名后删除），并内置断电崩溃残留守护（**Crash Guard**）。
3. **分域确定性加噪（Domain-Keyed Farbling）与双层反指纹**
   - 原生兼容开源 `fingerprint-chromium` C++ 启动参数（`--fingerprint`、`--timezone`），同时搭载 CDP 协议级 `waitForDebuggerOnStart` 预注入护盾，对 Canvas 2D、WebGL、AudioContext、DOMRect 施加基于 `(分身种子 + 站点主域名)` 的确定性微扰动——**同一网站内特征稳定自然，跨不同网站完全无法关联**。
4. **防 DNS / WebRTC / 断流泄露隧道（Fail-Closed Proxy Bridge）**
   - 内置本地 `127.0.0.1` 认证代理桥，支持带账密的 `SOCKS5` 与 `HTTP/HTTPS` 代理，强制域名经远端代理解析（`SOCKS5 ATYP = 0x03` + `--host-resolver-rules`），并开启 **Fail-Closed 断流熔断**。
   - 启动前自动探测出口 IP 地理位置，将浏览器的时区、语言与经纬度 100% 对齐。
5. **内置离线 MV3 反追踪扩展与 `Sec-GPC: 1`**
   - 默认通过浏览器原生 C++ `declarativeNetRequest` 拦截主流跨站广告追踪像素，自动剥离 `utm_* / fbclid / gclid / msclkid` 等网址追踪后缀，并向站点发送法定 `Sec-GPC: 1` 拒绝数据出售信号。

## 快速启动与验证

```bash
# 1. 运行密码学、分块封存粉碎与防泄露代理桥自动化审计测试
npm test

# 2. 构建前端与安全宿主进程并启动桌面端
npm start
```
