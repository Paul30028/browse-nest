# BrowseNest

[中文](#中文) · [English](#english)

## 中文

BrowseNest 是免费的本地隐私浏览空间管理器（面向 Windows，无账号体系、零云端上传）。用「临时浏览」打开同一个网站，可以独立登录另一个账号且关闭即清理；「常用空间」则把浏览器资料保存在本机的加密存档中。现已支持 **Chromium 系**（`fingerprint-chromium` / `ungoogled-chromium` / Brave / Chrome / Edge）与 **Firefox 系**（`Camoufox` / `LibreWolf` / `Mullvad Browser` / Firefox）双引擎独立隔离。

### 隐私与安全设计

| 功能 | 实现与适用范围 |
| :--- | :--- |
| 本地保险库 | 主密码通过 Argon2id（19 MiB、2 次迭代、并行度 1）派生密钥，用于封装 256 位保险库密钥（`Vault DEK`）。索引载荷按 4096 字节对齐填充，使用 HKDF-SHA256 派生单次子密钥并以 AES-256-GCM 认证加密。每个常用空间拥有独立 256 位文件密钥（`Profile FEK`）且仅驻留安全主进程，界面渲染进程不接触文件密钥或明文代理密码。 |
| 会话保存、恢复与清理 | 浏览器运行时使用独立的本地明文目录。关闭常用空间时，程序仅排除明确识别的临时缓存，将持久站点数据（无 32 MiB 限制，流式支持大型 IndexedDB）按 64 KiB 分块认证加密写入 `.bnvault` 并在替换前完成全流完整性核验。若锁库期间关窗或写入遇磁盘满（`ENOSPC`），原目录保留为「待封存」供解锁后重试。临时浏览关闭后会尝试覆写并删除临时目录；保存在空间目录外的用户下载文件会保留在系统下载目录。 |
| 指纹与账号兼容 | 支持 `fingerprint-chromium` 与 `Camoufox` 的原生 C++ 参数；Firefox 启用 dFPI 全量分区 Cookie 与 FPP 指纹保护。为兼容 Google / 银行等严格登录风控，默认不开启 `--remote-debugging-port` 与 CDP 脚本注入（需要时可在空间高级设置中按需开启）。同一账号或共享网络出口仍可能关联多次访问，仅凭页面指纹哈希不同不足以证明访问无法关联。 |
| 网络连接与防泄露 | 支持本机直连或通过本地回环代理桥连接 SOCKS5、HTTP、HTTPS 代理（含认证），强制远端域名解析（SOCKS5 `ATYP=0x03`）并封堵非代理 WebRTC UDP。开启故障阻断（Fail-Closed）时，代理预检失败会阻止启动且不回退直连；直连模式下网站可见当前网络出口 IP。 |
| 跟踪器拦截与安全默认 | 内置 Manifest V3 扩展（原生隐私 Chromium 内核）与 Firefox ETP 可拦截规则覆盖的第三方追踪请求、清除常见 URL 跟踪参数（如 `utm_*`、`fbclid`、`gclid`）并发送 `Sec-GPC: 1` 信号。默认保留浏览器标准恶意/钓鱼网站防护（Safe Browsing），仅关闭遥测与广告画像接口。 |

### 安全边界与已知说明

* **物理介质残留边界**：应用层文件覆写与删除无法保证清除现代 SSD（磨损均衡）、文件系统快照、卷影副本或系统备份中的历史副本。高敏设备请配合全盘加密（如 BitLocker）。
* **下载文件留存**：浏览器下载至系统「下载」目录的文件位于隔离空间之外，关闭「临时浏览」或「常用空间」后**不会被自动删除**，如需清理请手动处理。
* **关联边界**：登录同一线上账号、复用相同出口 IP 或上传相同个人文件，仍可能被目标站点关联为同一用户。
* 更多验收标准见 [发布前实机验收清单](docs/release-checklist.md)。

### 从源码运行

在仓库根目录使用 Node.js 24 和 npm，依次安装锁定依赖、运行自动化测试、构建并启动桌面程序：

```sh
npm ci
npm test
npm start
```

---

## English

BrowseNest is a free, local-first privacy browser profile manager for Windows with no user accounts and zero cloud telemetry. Open a **Temporary Session** to sign in to a separate account and wipe the profile directory on exit, or create **Persistent Spaces** stored in encrypted local archives. Both **Chromium-family** (`fingerprint-chromium`, `ungoogled-chromium`, Brave, Chrome, Edge) and **Firefox-family** (`Camoufox`, `LibreWolf`, `Mullvad Browser`, Firefox) engines are supported.

### Privacy & Security Design

| Feature | Implementation and Scope |
| :--- | :--- |
| Local Vault | Argon2id (19 MiB, 2 iterations, parallelism 1) derives a key from the master password to wrap a 256-bit `Vault DEK`. The vault index is padded to 4,096-byte boundaries and encrypted with HKDF-SHA256 one-time subkeys and AES-256-GCM. Each persistent space has its own 256-bit File Encryption Key (`Profile FEK`) kept strictly in the Main process; the Renderer never receives file keys or plaintext proxy passwords. |
| Session Sealing & Recovery | Running browsers use an isolated plaintext runtime directory. On exit, BrowseNest excludes only explicitly identified caches and streams persistent site data (no 32 MiB cap; handles large IndexedDB blobs) into 64 KiB authenticated chunks (`.bnvault`), verifying the full stream before atomically swapping the archive. If the vault is locked or disk space runs out (`ENOSPC`), the runtime directory is retained in `pending_seal` state for retry after unlocking. Temporary sessions attempt overwrite-and-delete cleanup on exit; files downloaded outside the profile directory remain in the OS Downloads folder. |
| Fingerprinting & Sign-In Compatibility | Supports native C++ flags for `fingerprint-chromium` and `Camoufox`, plus Firefox Total Cookie Protection (dFPI) and FPP. To remain compatible with strict sign-in checks (such as Google Accounts), `--remote-debugging-port` and CDP JS injection are **off by default** and opt-in per space. Signing into the same account or sharing a network exit IP can still link visits; differing canvas/audio hashes alone do not guarantee unlinkability. |
| Networking & Anti-Leak | Supports direct connections or a local loopback bridge to authenticated SOCKS5, HTTP, or HTTPS proxies with remote DNS resolution (`ATYP=0x03`) and WebRTC non-proxied UDP blocking. With Fail-Closed enabled, proxy preflight failure blocks launch without falling back to direct network. Direct connections expose the host exit IP. |
| Tracker Blocking & Safe Defaults | Bundled MV3 rules (on privacy Chromium builds) and Firefox ETP block third-party trackers, strip common URL tracking parameters (`utm_*`, `fbclid`, `gclid`), and send `Sec-GPC: 1`. Standard browser Safe Browsing malware/phishing defenses remain enabled by default while telemetry and ad-measurement APIs are disabled. |

### Honest Security Boundaries

* **Storage Media Limits**: Application-level file overwriting cannot guarantee erasure from SSD wear-leveling blocks, filesystem snapshots, Volume Shadow Copies, or OS backups. Use full-disk encryption (e.g., BitLocker) on sensitive machines.
* **User Downloads**: Files downloaded to the system Downloads folder live outside the isolated profile directory and are **not** deleted when closing a temporary or persistent session.
* **Account & Network Correlation**: Reusing the same account credentials or exit IP across spaces can still link sessions regardless of fingerprint isolation.
* See [Release Acceptance Checklist](docs/release-checklist.md) for automated coverage and manual Windows verification criteria.

### Run from Source

From the repository root with Node.js 24 and npm:

```sh
npm ci
npm test
npm start
```
