# BrowseNest 发布前验收清单（Release Checklist）

> 当前代码基线：`main`（包含 `4a8d11e`、`1b92aa6` 及后续单环境串行锁与退出反馈优化）。
> 本文档明确区分**已通过自动化回归验证的项目**与**发布前需在 Windows 实机人工完成验收的项目**。

---

## 一、自动化回归测试覆盖（`npm test`）

| 验收项 | 状态 | 自动化验证内容 |
| :--- | :--- | :--- |
| 信封加密、密钥清零与 4KB 填充 | ✅ 已自动化验证 | Argon2id + HKDF-AES-256-GCM 封装/解封、错误 AAD/密文篡改拦截、`SecretKeyBuffer.zeroize()`、4096B 块对齐 |
| 锁库后关窗零丢失（`pending_seal`） | ✅ 已自动化验证 | 常用空间运行时锁定保险库再关窗，原目录完整保留为「待封存」，解锁重试封存后成功恢复登录态 Cookie |
| 封存时磁盘写满（`ENOSPC` 注入） | ✅ 已自动化验证 | 写入中途抛出 `ENOSPC` 时旧 `.bnvault` 完好可读、新会话目录保留为「待封存」，释放空间后重试成功升级 |
| 大于 32 MiB 站点数据流式保存恢复 | ✅ 已自动化验证 | 36 MiB 模拟 IndexedDB 文件经 `BNV2` 流式封存、写后校验与解封后 SHA-256 逐字节一致，且临时缓存已剥离 |
| 管理器崩溃但浏览器仍在运行 | ✅ 已自动化验证 | 新建 `VaultManager` 启动扫描识别存活 PID/锁文件为 `running_external`（绝不误删），损坏标记进入 `needs_inspection` 隔离 |
| 浏览器 15ms 提前退出竞态 | ✅ 已自动化验证 | 子进程同步注册 `error`/`exit`，快速退出不卡死、状态回归休眠且无目录残留 |
| 界面数据最小化（密钥与密码脱敏） | ✅ 已自动化验证 | `toPublicVaultView` 返回值中零 `profileFekHex`、零代理明文密码 |
| 安全默认值与默认无 CDP 兼容 | ✅ 已自动化验证 | `safebrowsing.enabled === true` 且默认启动不传入 `--remote-debugging-port` 与 `--load-extension` |
| SOCKS5 远程 DNS 与 Fail-Closed | ✅ 已自动化验证 | 验证 `RFC 1929` 账密认证、`ATYP=0x03` 域名远端解析、代理断连返回 `502` 阻断 |
| Firefox 引擎完整生命周期 | ✅ 已自动化验证 | 独立子进程验证 `-profile -no-remote -new-instance`、硬化 `user.js`、`cookies.sqlite` 写入封存与重开恢复 |

---

## 二、Windows 实机人工验收项（发布前必检）

以下项目需在真实 Windows 桌面环境下，配合真实安装的 Chrome / Firefox 浏览器执行并记录结果：

- [ ] **双浏览器实机闭环（Chrome + Firefox）**
  - [ ] 仅安装 Chrome、仅安装 Firefox、两者均安装、两者均缺失四种本机环境的识别与引导提示。
  - [ ] 使用真实 Firefox 创建常用空间 $\rightarrow$ 登录测试站点 $\rightarrow$ 退出封存 $\rightarrow$ 重新打开确认登录状态保持。
- [ ] **真实 Google 账号登录兼容**
  - [ ] 默认无 CDP 模式下，在真实 Chrome / Edge 隔离空间中打开 `accounts.google.com` 完成账号登录，确认不再出现「此浏览器或应用可能不安全」。
- [ ] **下载文件留存与清晰提示**
  - [ ] 在「临时浏览」和「常用空间」中各下载一个文件到系统「下载」目录，正常关闭浏览器后确认：
    1. 界面清晰显示「已清理」或「已保存」并提示下载文件仍在系统下载目录；
    2. 运行目录已被清理，系统下载目录中的文件内容完整可用。
- [ ] **受控端点网络防泄露实测**
  - [ ] 直连模式与 SOCKS5 代理模式分别访问受控检测站（BrowserLeaks / Mullvad Check），确认代理出口 IP、时区对齐、DNS 与 WebRTC 行为符合预期。
  - [ ] 运行中手动断开上游代理，验证连接被阻断而非回退本机直连 IP。
- [ ] **并发点击与易用性体验**
  - [ ] 连续双击「启动隐私舱」确认单环境串行锁拦截重复启动、不产生重复目录。
  - [ ] 窄窗口（`1020x680`）、键盘 `Tab` / `Enter` / `Ctrl+L` 锁屏操作与中文排版无截断错位。
