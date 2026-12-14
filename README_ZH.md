<p align="center">
  <img src="./Bitkey.svg" alt="Bitkey Logo" width="380" />
</p>

<p align="center">
  运行在 Cloudflare Workers 上的个人密码管理器
</p>

<p align="center">
  <a href="https://deploy.workers.cloudflare.com/?url=https://github.com/linuxbt/bitkey">一键部署</a>
</p>

<p align="center">
  <a href="https://workers.cloudflare.com/"><img src="https://img.shields.io/badge/Powered%20by-Cloudflare-F38020?logo=cloudflare&logoColor=white" alt="Powered by Cloudflare" /></a>
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-LGPL--3.0-2ea44f" alt="License: LGPL-3.0" /></a>
  <a href="https://github.com/shuaiplus/NodeWarden/releases/latest"><img src="https://img.shields.io/github/v/release/shuaiplus/NodeWarden?display_name=tag" alt="Upstream NodeWarden release" /></a>

</p>

<p align="center">
  <a href="https://t.me/NodeWarden_News">Telegram 频道</a> |
  <a href="https://t.me/NodeWarden_Official">Telegram 群组</a>
</p>

<p align="center">
  <a href="./README.md">English</a> |
  <a href="./Bitkey-新手部署教程.md">新手教程</a> |
  <a href="#客户端兼容性">客户端兼容性</a> |
  <a href="./CONTRIBUTING.md">贡献指南</a> |
  <a href="https://nodewarden.app">官方wiki</a>
</p>

> **免责声明**  
> 本项目仅供学习与交流使用，请定期备份你的密码库。  
> Bitkey 是 NodeWarden 的独立分支，与 Bitwarden 官方无关。Bitkey 的问题请反馈到本仓库，不要向 Bitwarden 或上游 NodeWarden 团队提交本分支的问题。

---

## 版本更新记录

### 2.0 发布后更新 - 2026-12-14

**Bitwarden 官方 Chrome 和 Firefox 扩展均已实测登录成功。** CLI 也已通过登录、同步和解密读取测试。详见[客户端兼容性](#客户端兼容性)。

- 修复了部分 Bitwarden 客户端通过密码验证后，在初始化密码库时提示“意外错误”的问题。网页端使用 ML-DSA-44 签署账户公钥和安全状态，并用 XAES-256-GCM 加密签名私钥。
- 新账户注册时自动生成 V2 账户签名。已有 2.0 账户更新后，**先在新版网页用主密码完整登录一次**，浏览器会校验原密钥对并补齐缺失的签名。保留原有 D1、KV 或 R2 及三个长期密钥，无需重新注册。
- D1 自动添加签名字段，实例备份和恢复保留账户签名。若补签时网络中断，网页版仍可使用，下次用主密码登录时会重试。
- 网页端默认不勾选“信任此设备 30 天”。主动勾选后，服务器通过 `Secure`、`HttpOnly`、`SameSite=Strict` Cookie 保存设备信任令牌。网页不再从登录响应正文或 `localStorage` 读取该令牌。网页信任最多 30 天，仅 Bitwarden 客户端可设为永久信任。联网退出时撤销当前浏览器的信任，离线解锁仍可单独启用。
- 网页和 Bitwarden 客户端分开验证设备信任。旧记录无法区分来源，升级时会统一失效。**升级前请确认团队成员能使用各自的两步验证方式或恢复码**。下次需要两步验证时可重新选择信任设备。
- 附件的签名上传和登录后上传共用 D1 一次性写入许可，适用于 KV 和 R2。D1 自动更新，已有和从备份恢复的附件无需重新上传。请先完成正在进行的上传，跨版本未完成的上传需重新发起。
- 新增[全实例资源配额](#全实例资源配额)。共用同一 D1 的所有账户合计用量，升级会自动统计已有文件，无需新增 Worker 变量。
- 网页端离线解锁记录改用 XAES-256-GCM 加密用户 ID、名称和角色。浏览器启动时删除旧的独立明文资料快照。已启用离线解锁的设备可继续断网使用，**在新版网页首次成功解锁或登录后**，浏览器会将原有的有效离线记录升级为加密格式。

### 2.0 - 2026-12-14

**从 2.0 之前的版本升级时，密码库格式不兼容。** 请另用空的 D1 和空的 KV 或 R2 重新注册。旧账户、旧密文和旧实例备份无法直接迁移。部署不会自动删除任何资源。请保留有用的旧环境与备份。

- 网页端条目、文件夹、附件、Send 和账户私钥使用 XAES-256-GCM。账户主密钥仅通过 Argon2id 派生，默认迭代 6 次、内存 32 MiB、并行度 4。
- 主密钥封装用户密钥仍使用 AES-256-CBC 与 HMAC-SHA256。登录验证、Send 密码和外部加密文件格式仍有 PBKDF2 用途。部分公钥操作仍依赖 RSA，整套系统尚未实现后量子安全。
- 首次部署用 `npm run deploy` 自动签发 `ADMIN_SETUP_KEY`。在私有部署日志中查找等号后的 64 个十六进制字符。15 分钟有效，注册成功后自动失效，未初始化时重新部署会替换旧密钥。无需添加或删除临时 Worker 变量。
- **请限制部署日志的访问权限。** 密钥有效时，能读日志的人也能注册首位管理员。D1 仅保存摘要和过期时间，首次注册成功时原子删除摘要并标记初始化完成。后续部署不再签发。详见[新手教程](./Bitkey-新手部署教程.md)。

### 1.0 - 2026-12-13

这是 Bitkey 首个正式命名的版本，集中整合以下安全审计修复与部署完善。界面版本显示为 `1.0`，npm 包版本使用 `1.0.0`。此前的 Bitkey 品牌、默认 D1 + KV 部署和 KDF 设置能力继续保留；下方的上游对比单独说明这些基础调整。

| 范围 | 1.0 的修复与完善 |
|---|---|
| 并发限流 | 在凭据校验前原子预占额度，成功仅退还本次请求的额度；令牌和公开签名上传/下载入口也受限流保护。匿名 2FA 恢复不能消耗已认证用户的敏感操作预算。 |
| 客户端 IP 信任 | 移除 `X-Real-IP` / `X-Forwarded-For` 回退；生产限流只采用 `CF-Connecting-IP`，伪造 `Host` 不能触发本地开发回退。 |
| 账户秘密与 API key | 使用独立账户密钥加密 TOTP 秘密和恢复码，并迁移旧凭据。API key 仅保存哈希，新建时只显示一次，区分创建与轮换；修改主密码、相关 2FA 设置及封禁会使 key 失效，轮换还会撤销会话。 |
| 首次管理员初始化 | 首次注册需要独立的 `ADMIN_SETUP_KEY`，并在 D1 中永久记录初始化状态。2.0 起自动签发并消耗此密钥。 |
| 会话撤销 | 每次验证访问令牌时从 D1 读取最新用户及设备安全状态，消除 Worker 实例内缓存造成的撤销延迟。 |
| 签名令牌与刷新会话 | 要求 HS256/JWT 头及有限数值、未过期的有效期；缺少安全戳、设备戳或绝对期限的旧刷新记录直接拒绝。每次刷新均原子轮换令牌；并发重试宽限期过后重放旧令牌会撤销该登录的令牌族。 |
| 登录请求 | 批准需要再次验证主密码，访问码以哈希保存，并发兑换仅一次成功。新增跨 IP、设备 ID 的邮箱级额度，每 10 分钟固定窗口最多 5 次，降低审批弹窗骚扰。 |
| 设备与管理操作 | 网页端信任或删除设备、清空审计日志时要求主密码证明。全局 Yubico 凭据初始化及隐式路径仅允许有效管理员操作，绑定新 YubiKey 必须提供 OTP。 |
| 备份传输与图标 | 备份目的地只接受 HTTPS；WebDAV/S3 拒绝 HTTP 跳转，图标下载同样拒绝跳转和私有目标域名。设置 `DISABLE_ICON_DOWNLOAD=1` 可关闭外部域名图标查询。 |
| 备份加密与配置 | 引入格式 3，以独立备份密钥对 `db.enc` 做 AES-GCM 加密并认证清单；仅导出允许的配置，排除运行时服务凭据，恢复的 2FA 数据按目标账户密钥重新加密。 |
| 备份与恢复执行 | 限制实际响应字节、传输时间和 S3 分页；本地恢复、远端恢复和导出共享任务租约。恢复时轮换用户安全戳，出站计划保持关闭待管理员重新启用，并明确提示覆盖恢复不保留的数据。 |
| 文件容量与上传 | 附件和文件 Send 共用每用户 256 MiB、1,000 对象的原子容量预留；R2/KV 均校验实际上传字节，并在失败后清理部分对象。 |
| 导入与批量操作 | 批量 ID 数组在访问数据库前限制为 5,000 个，检查类型和长度；ZIP 解压前筛选条目，同时限制声明大小和实际解压量。 |
| 客户端加密 | 拒绝无 MAC 的旧 CBC 密文、缺失 MAC 密钥及篡改数据。派生、账户修改、导入导出和离线记录均校验 KDF 参数。 |
| 离线隐私与缓存 | 持久化离线解锁改为主动选择，清除未获同意的旧自动保存记录，退出时清理相关状态；运行时缓存随构建版本更新并删除旧缓存，离线连接页不回退到旧构建。 |
| 实时通知 | 限制 WebSocket 连接数和消息大小；退出关闭已连接及未握手连接，封禁用户发送退出通知。 |
| 响应缓存 | 默认 JSON API 响应设置 `Cache-Control: no-store`，减少敏感响应被意外缓存。 |
| Send 与导出 | 保留 Send 密码的首尾空格；CSV 导出会识别类似公式的单元格，并要求用户明确确认后才保留和导出；提示已本地化为 11 种界面语言。 |
| 部署与 CI | 直接调用本地安装的 Wrangler，避免 shell 拼接；通过 `keep_vars = true` 保留控制台普通变量。CI 增加类型、安全/兼容回归和生产构建，npm audit、Semgrep 失败不再静默忽略。 |
| 文档 | 新增[英文新手教程](./Bitkey-Beginners-Guide.md)，与[中文教程](./Bitkey-新手部署教程.md)共同覆盖密钥、迁移、备份排除项、存储切换及回退准备。 |

**升级要求：** 在现有 `JWT_SECRET` 之外，配置并保管独立的 `ACCOUNT_ENCRYPTION_KEY` 和 `BACKUP_ENCRYPTION_KEY`。现存有效刷新会话会保留，并在下一次刷新时轮换。1.0 不能直接恢复旧明文实例备份。升级前保存 D1、文件存储和配置，单独回退 Git 代码不能撤销凭据迁移；部署前请阅读[本次安全升级与备份兼容性](#本次安全升级与备份兼容性)。

**验证范围：** 已在本地通过 64 项审计边界测试，以及认证、并发、密码库、KDF、通知等相关回归、前后端 TypeScript 检查、11 语言检查和生产构建；另用本地 workerd/Miniflare 检查 R2/KV 上传长度和 D1 配额。不代表已验证生产迁移、全部官方客户端或云端安全扫描。

**仍有的边界：** KDF、known-device 保留协议所需的信息，匿名审批骚扰只能降低，不能彻底消除。任意域名的 DNS 重绑定和离线主密码猜测仍有局限。用户明确确认后仍可导出包含类似公式内容的 CSV，不确定时请使用加密 JSON。API key 保留非交互式登录模式，新增主密码证明可能影响第三方客户端，生产代理/WAF 也需要按实际部署核查。

Send 密码迁移会以可续跑的后台批次进行，读取旧记录时也会即时加固。可在 D1 控制台运行以下只读查询检查是否还有旧格式记录；结果为 `0` 表示按迁移条件已无旧记录：

```sql
SELECT COUNT(*) AS remaining_legacy_send_passwords
FROM sends
WHERE password_hash IS NOT NULL
  AND password_hash <> ''
  AND password_hash NOT LIKE '$%'
  AND COALESCE(password_salt, '') = ''
  AND (password_iterations IS NULL OR password_iterations = 0);
```

---

## 关于 Bitkey：与上游 NodeWarden 的区别

Bitkey 基于 [shuaiplus/NodeWarden](https://github.com/shuaiplus/NodeWarden) 开发，在保留上游功能的基础上，整合安全修复、调整部署默认值并完善使用体验。原项目作者、贡献者及 LGPL-3.0 开源协议继续保留。

以下说明针对本分支已整合的上游代码与当前实现，**不是对上游最新版本的实时漏洞判断**。网页密码库、TOTP、Passkey、实时同步、备份中心等基础能力来自上游；这里列出的是本分支的调整和加固，不将它们全部视为新增功能。

### 功能与部署完善

| 项目 | Bitkey 的调整 |
|---|---|
| 默认存储 | 默认使用 D1 + KV；`npm run deploy` 自动进入 KV 部署流程，无需先开通 R2。需要 R2 时按教程添加绑定。 |
| 重复部署 | 部署脚本查找并复用匹配项目名称的 KV；配置已固定 ID 时直接使用该 ID，减少重复创建命名空间的问题。 |
| 部署名称 | 默认 Worker 为 `bitkey`、D1 为 `bitkey-db`、KV 命名空间为 `bitkey`。 |
| KDF 设置 | 网页端仅使用 Argon2id，支持参数修改、登录、离线解锁和主密码修改。 |
| 品牌与界面 | 登录页、后台、404 页、浏览器/PWA 图标和 README 使用 Bitkey 品牌；调整图标比例、文字对齐并修复旧蒙版样式残留。 |
| 使用文档 | 增加一键部署入口及[中文](./Bitkey-新手部署教程.md)、[英文](./Bitkey-Beginners-Guide.md)新手教程，覆盖 KV、R2、客户端连接、自动更新和回退准备。 |

### 已实施的安全优化

- **减少公开信息泄露**：登录页不再提供主密码提示；公开 Send 响应不返回创建者邮箱。这里不是仅依赖可伪造的 Origin/Referer 请求头限制访问。
- **Send 密码存储加固**：客户端提交的密码哈希经随机盐和服务端 KDF 二次处理后保存；旧记录通过读取和可续跑后台任务迁移。Send 密码修改后，已有访问及下载令牌失效。
- **共享、原子化的请求限流**：请求额度使用跨 Cloudflare 节点共享的 D1 原子计数；导入请求保留独立且有限的额度，不能靠导入请求头无限跳过限流。
- **敏感操作防猜测**：登录后再次验证主密码的敏感操作共享账户额度，每 2 分钟固定窗口最多 10 次，校验成功后重置。密码登录单独按来源 IP 和账户组合限流。
- **令牌与设备信任撤销**：修改主密码、相关两步验证/Passkey 设置时撤销记住设备的令牌；封禁账户会轮换安全戳并撤销刷新令牌和设备信任，避免解封后旧令牌恢复有效。
- **内部身份参数隔离**：剥离客户端提交的内部设备身份请求头和通知路由参数，仅由已验证的身份重新设置内部值。
- **校验与异常处理**：TOTP 令牌签名、登录请求访问码等敏感校验采用常量时间比较，拒绝空访问码；身份接口的畸形请求返回 400，避免作为未处理异常返回 500。
- **下载与浏览器防护**：清理危险/畸形下载 MIME 类型，增加 `nosniff`；HTTPS 响应增加 HSTS，不强制覆盖子域名。生产页面禁止内联脚本，保留界面需要的内联样式；令牌接口要求 HTTPS，并限制不安全的自定义 WebAuthn 来源。
- **凭据表单清理**：成功登录、锁定和退出时清理相关邮箱、明文密码及验证表单状态；进入两步验证阶段后清理明文密码。浏览器密码管理器自行保存/回填的内容属于浏览器行为，不等同于应用保留表单状态。
- **回归验证**：增加安全修复、安全加固、KDF、表单清理等回归测试，并保留现有审计脚本。测试覆盖可重复验证的行为，不能替代生产环境检查或保证没有漏洞。

### 使用前需要了解的边界

- 预登录必须提供真实 KDF 参数，自定义 KDF 账户的存在性无法彻底隐藏。
- 空数据库的首个管理员必须提供独立的临时 `ADMIN_SETUP_KEY`。D1 会永久记录已完成初始化；后续账户需要邀请码。
- 每次刷新都会轮换刷新令牌。并发请求在 10 秒宽限期内重用旧令牌时返回可重试错误；宽限期后重放会撤销该登录的令牌族。
- Send 旧记录迁移完成前，未转换的数据仍有旧存储格式风险；已经泄露或下载的历史备份无法追溯修复。
- D1 限流增加写入和延迟；请监控配额。KV 与 R2 均受平台额度约束，切换存储不会自动搬迁旧附件。

这些改动降低已识别的风险，不代表“零安全隐患”，也不改变定期备份、验证恢复及保护主密码的必要性。

---

## 与 Bitwarden 官方服务端能力对比

| 能力 | Bitwarden免费版 | Bitkey | 说明 |
|---|---|---|---|
| 网页密码库 | ✅ | ✅ | **原创Web Vault界面** |
| TOTP | ❌ | ✅ | 包括 `steam://` 支持 |
| **PWA / 离线使用** | ❌ | ✅ | **可安装、离线使用、App快捷方式** |
| **Passkey 登录** | ✅ | ✅ | **支持WebAuthn/FIDO2无密码登录** |
| API 密钥 | ✅ | ✅ | 供 Bitwarden CLI 使用，支持创建和轮换，新建时仅显示一次 |
| 登录 2FA | ✅ | ✅ | 支持 TOTP、YubiKey、Passkey |
| 2FA 恢复码 | ✅ | ✅ | 一次性恢复码用于禁用 2FA |
| 实时推送同步 | ✅ | ✅ | 服务端支持推送同步，各端实测范围见[客户端兼容性](#客户端兼容性) |
| 附件 / Send| ✅ | ✅ | Cloudflare R2 或 KV |
| 导入 / 导出 | ✅ | ✅ | 支持 Bitwarden JSON / CSV / **ZIP 导入（包括附件）** |
| **云端备份中心** | ❌ | ✅ | **支持 WebDAV / S3 定时增量备份** |
| 设备管理 | ✅ | ✅ | **删除设备、撤销信任、永久信任** |
| 登录请求 | ✅ | ✅ | **多端免密登录审批、跨设备解锁请求** |
| **多用户使用** | ✅ | ✅ | 支持邀请码注册 |
| 域名规则 | ✅ | ✅ | 自定义等效域名、全局域名排除 |
| Fill-assist | ✅ | ✅ | `POST /fill-assist` 辅助客户端自动填充；不能绕过保险库解锁 |
| 组织 / 集合 / 成员权限 | ✅ | ❌ | 未实现 |
| SSO / SCIM / 企业目录 | ✅ | ❌ | 未实现 |

---

## 修改密钥派生算法（KDF）

在 **账户设置 → 主密码 → 密钥派生（KDF）** 中调整 Argon2id 参数。修改前请同步所有设备。保存时需要输入当前主密码，成功后所有设备需要重新登录。修改只重新封装原有密码库密钥，已有条目无需重新加密。

Argon2id 可设置 2–10 次、16–256 MiB 内存和 1–16 并行度。请考虑最慢设备的性能。在可信设备的账户设置中启用离线解锁后，联网重新登录并完成同步。断网时可用主密码解锁已缓存的条目。退出登录或清除站点数据后需重新联网登录。

离线解锁记录和开关使用带随机盐的账户摘要，避免重复保存明文邮箱。锁屏仍需通过独立的会话记录读取邮箱，离线解锁所需的 Argon2id 参数也仍可见。升级前已保存的旧记录在首次成功迁移前可能包含明文资料。关闭离线解锁会删除该记录和开关，锁定密码库则会保留离线能力。

## 本次安全升级与备份兼容性

部署前在 Worker 的运行时 Secrets 中配置以下独立随机密钥，不要放进仓库或构建变量：

| Secret | 格式与用途 |
|---|---|
| `JWT_SECRET` | 至少 32 字符的强随机字符串，用于签发会话及保护备份连接配置。 |
| `ACCOUNT_ENCRYPTION_KEY` | 32 个随机字节的标准 Base64（44 字符，末尾为 `=`），加密数据库中的两步验证秘密和恢复码。 |
| `BACKUP_ENCRYPTION_KEY` | 另行生成的 32 字节标准 Base64，认证并加密实例备份数据库；恢复时必须提供导出时的此密钥。 |

已有明文两步验证字段会在首次 API 请求初始化数据库时迁移；缺少账户加密密钥时拒绝迁移，避免悄悄丢失凭据。已有 API key 自动转为哈希，原 key 仍可用于登录，但不能再次读取。创建时只显示一次；修改主密码、相关两步验证设置或轮换 API key 会撤销旧 key 或会话。缺少安全戳或绝对期限的旧刷新会话需要重新登录。请分别保管这些密钥；随意更换账户加密密钥会使现有两步验证数据无法读取。

**个人 API key 可用于非交互式登录，登录时无需另输两步验证码。** 解锁密码库仍需主密码或其他解锁方式。凭据迁移只改变存储方式，如怀疑原凭据曾泄露，请更换受影响的凭据。

格式 3 实例备份使用 AES-GCM 加密 `db.enc` 并认证 `manifest.json`。清单本身未加密，附件标识、大小和数量等元数据可见。附件保留客户端加密格式，远程备份可将附件与 ZIP 分开存放。请在恢复演练中实际下载并解密附件。

旧的明文 `db.json` 备份不能直接导入此版本。升级前请保留原实例和可信备份，升级后生成格式 3 备份并验证恢复。跨实例恢复需要原 `BACKUP_ENCRYPTION_KEY`，两步验证数据会按目标实例的 `ACCOUNT_ENCRYPTION_KEY` 重新加密。

实例备份包含密码库条目、文件夹、附件及部分账户配置，**不包含 Sends、设备、刷新会话、API key、推送服务和全局 Yubico 凭据**。覆盖恢复会清除原实例中未包含的这些运行数据，Sends 应事先单独保留。恢复后的备份目的地需要管理员重新确认并启用计划。备份目的地只接受 HTTPS 且不跟随跳转。恢复前会检查账户数和附件配额。

在网页端批准登录请求、信任或删除设备时，需要再次验证主密码。未发送验证字段的第三方客户端可能无法完成这些操作。离线解锁由用户主动开启，浏览器中保留的加密副本仍允许离线猜测主密码，不能由服务器限流或 2FA 消除。

限流身份只接受 `CF-Connecting-IP`，生产 API 缺少此头会拒绝请求；其他部署环境必须由可信入口覆盖并提供该头。不要直接信任来自互联网的同名请求头。图标默认仍会向第三方图标服务查询域名，可设置 `DISABLE_ICON_DOWNLOAD=1` 禁止外部查询。Wrangler 配置使用 `keep_vars = true` 保留控制台普通变量；密钥仍应保存为 Secret。

## 全实例资源配额

同一 D1 下的所有用户共用以下默认额度，原有的每用户限制仍然生效。部署 2.0 更新时保留原数据库、文件存储和密钥。

| 项目 | 全实例上限 |
| --- | --- |
| 账户总数 | 50 个，包含管理员和停用账户 |
| 附件和文件 Send 合计 | 768 MiB 且最多 3,000 个对象，每用户仍限 256 MiB 和 1,000 个对象 |
| 邀请注册 | 每天 20 次，首个管理员初始化单独处理 |
| 密码库条目、文件夹、Send 等常规写入 | 每天 10,000 次请求 |
| 附件和文件 Send 上传 | 每天合计 800 次 |
| 密码库批量导入 | 每天 100 次请求，文件夹和条目合计最多 20,000 项 |
| 管理员本地和远程备份恢复 | 每天合计 10 次 |

每日额度在 UTC 00:00（北京时间 08:00）重置。达到每日额度的 80% 和 100% 时，Worker 会记录 `Instance daily quota threshold` 警告。已预扣的请求即使后续失败也可能计入当日用量。超限会返回 `429` 和 `Retry-After`，批量导入在写入前检查整批额度。读取、同步下载和删除不占常规写入额度。

文件在创建元数据时预留容量，删除对应记录后释放。升级时超额的已有数据会保留，清理后可继续新增。应用按元数据和请求计量，Cloudflare 的实际存储、D1 行读写、流量和费用还需单独监控。默认值见 [limits.ts](./src/config/limits.ts)。账户和文件总量限制也写入了 D1 触发器，修改这些限制时需要同步更新数据库迁移和已有触发器。

## 客户端兼容性

| 客户端 | 已验证功能 | 验证方式 |
|---|---|---|
| Bitkey 网页密码库 | 登录、打开密码库 | 自托管实例实测 |
| Bitwarden Chrome 扩展 | 登录成功 | 自托管实例实测 |
| Bitwarden Firefox 扩展 | 登录成功 | 自托管实例实测 |
| Bitwarden CLI `2026.11.2` | 新注册及补签账户均可登录、同步、解密并读取测试条目 | 本地集成测试 |

在客户端选择**自托管**，填写 Bitkey 的 HTTPS 根地址。已有 2.0 账户首次补签时，请在隐私窗口用邮箱和主密码登录新版网页，再登录客户端。仅解锁已有会话不会触发补签。详见[新手教程第 6.2 节](./Bitkey-新手部署教程.md#62-方式二bitwarden-客户端连接自建服务)。

Android、iOS 和桌面端尚待实测。浏览器扩展的双向编辑同步、自动填充、离线解锁及附件读写也需分别验证。

---

## 可视化快速部署

1. Fork [Bitkey 仓库](https://github.com/linuxbt/bitkey)到自己的 GitHub 账号
2. 进入 [Cloudflare Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages/create)
3. 选择 Continue with GitHub 并选择你的仓库
4. 构建命令填 `npm run build`，部署命令填 `npm run deploy`
   - 默认使用 KV；`npm run deploy:kv` 是等效命令。需要 R2 时请参考新手教程。
5. 配置下方三个长期 Secret。在最新生产部署日志里找到 `ADMIN_SETUP_KEY=`，打开 Workers 域名，在 15 分钟内用这把密钥完成首次注册。过期后重新执行 `npm run deploy`。

- Workers 默认域名在部分网络环境不可直连。如需自定义域名，到 [Workers 设置](https://dash.cloudflare.com/?to=/:account/workers/services/view/bitkey/production/settings)里添加。

- 页面提示缺少 `JWT_SECRET` 时，到 Workers 设置里添加 Secret。正式环境至少使用 32 个字符以上的随机字符串，不要使用临时值或示例值。
- 使用 2.0 前，还需配置独立的 `ACCOUNT_ENCRYPTION_KEY` 和 `BACKUP_ENCRYPTION_KEY` 运行时 Secret，生成与保存方法见[新手教程](./Bitkey-新手部署教程.md#51-添加运行时-secret)。

- 如需隐藏 Web Vault，在 Workers 的“设置 → 变量和机密”中添加文本变量 `HIDE_WEB_VAULT`，值设为 `1`。启用后，服务器上的前端页面和静态资源统一返回 `404 Not Found`，Bitwarden 客户端所需的登录、同步、附件、图标、通知等服务端接口仍可使用；已经安装或缓存的 PWA 可以继续使用本地前端。删除该变量（或将值改为非 `1`）即可恢复服务器上的 Web Vault。

- 本加固版本不会在登录页显示主密码提示，也不会在公开 Send 响应中返回创建者邮箱。修改主密码或两步验证设置会撤销记住设备的令牌，这些设备需要重新完成两步验证。令牌请求要求 HTTPS，自定义 WebAuthn 来源不允许 HTTP 或本地、私有 IP 地址。
- Send 客户端密码哈希现使用随机盐和服务端 KDF 二次处理。旧记录在读取时及 API 请求、定时事件后的可续跑后台任务中转换，无须更改链接或密码；大量旧 Send 首次转换时可能增加同步耗时。迁移完成前，尚未读取的旧记录仍可能保留客户端哈希。已下载的历史备份无法追溯保护；若旧哈希已泄露，请更换 Send 密码或重建链接。Send 访问和下载令牌绑定当前密码配置，配置变更后失效；本次升级前签发的短期 Send 令牌需要重新获取。
- 所有请求额度使用跨数据中心共享的 D1 原子计数；导入保留每用户每分钟 2,000 次的独立有限额度。相较边缘缓存计数，这会增加 D1 写入和请求延迟，请留意 D1 配额。敏感操作的主密码校验共享每账号每 2 分钟固定窗口 10 次的额度，校验成功后重置。生产页面不再允许内联脚本；界面所需的内联样式仍保留。
- 兼容性边界：预登录必须返回真实 KDF 参数，自定义 KDF 账号的存在性无法彻底隐藏。请在分享新实例地址前完成首次管理员初始化。刷新轮换保留原绝对期限；并发旧令牌请求会收到临时错误，宽限期后重放会撤销该登录。这些属于剩余设计约束，不能据此保证零风险。

- 这套流程里，用户实际做的是把代码交给 Cloudflare 构建并部署。代码里的 `wrangler.toml` 或 `wrangler.kv.toml` 决定绑定名，Worker 第一次处理请求时会自动初始化 D1 schema，不需要用户上传 SQL。


> [!TIP] 
> 默认 KV 与可选 R2 的区别（配置与迁移步骤见新手教程）：
>   | 储存 | 是否需绑卡 | 单个附件/Send文件上限 | 免费额度 |
>   |---|---|---|---|
>   | R2 | 需要 | 100 MiB（项目默认值，仍受平台限制） | 10 GB |
>   | KV | 不需要 | 25 MiB（Cloudflare限制） | 1 GB |


## 常见问题：
- **Fork 完仓库后，在 Cloudflare 连接 GitHub 账户时看不到自己的仓库，或者选择仓库后返回 404？**  
  这通常与 GitHub Fork 仓库的识别或 Cloudflare 对仓库的授权/同步有关。如果 Fork 后仓库名称、描述等信息与上游项目高度一致，可能更容易触发相关限制或异常。建议在 Fork 时就将仓库名称修改为与上游不同的名称，并同时修改仓库描述，例如改为 `2233warden`。如果已经完成 Fork，也可以直接在 GitHub 仓库设置中修改名称和描述，然后重新尝试在 Cloudflare 中连接。

- **我删掉部署后重新部署，为什么注册又开始要求邀请码了？**  
  因为删除 Worker 或重新部署并不会自动删除已经创建的持久化数据。D1 数据库和 KV 命名空间中的用户、邀请码及相关配置仍然存在，因此重新部署后仍会读取原来的数据，并继续要求邀请码。  
  如果希望完全重新开始，需要同时删除对应的 **D1 数据库和 KV 命名空间**。

- **我配置了 `JWT_SECRET`，为什么页面仍然提示缺少？**  
  请将 `JWT_SECRET` 配置在 Cloudflare Workers 的 **Settings → Variables and Secrets** 中，并确保它属于 **Runtime variables and secrets**，而不是 **Build variables**。  
  Build 阶段的变量只在项目构建过程中可用，Worker 实际运行时无法通过运行时环境读取，因此即使构建能够正常完成，页面仍可能提示 `JWT_SECRET` 缺失。

- **为什么升级或重新部署后，`JWT_SECRET` 好像消失了？**  
  建议将 `JWT_SECRET` 配置为 **Secret**，而不是普通的明文变量。`JWT_SECRET` 属于敏感的运行时凭据，也不应该出现在代码仓库中。  
  如果部署流程会重新生成或覆盖 Worker 的变量配置，普通变量可能受到影响；使用 Secret 更适合保存这类需要在多次部署之间持续存在的敏感配置。重新部署后如果仍提示缺失，请检查当前 Worker 的 **Variables and Secrets** 中是否仍存在该 Secret。

---

## 更新方法：
- 手动：打开你 Fork 的 GitHub 仓库，看到顶部同步提示后，点击 `Sync fork` ➜ `Update branch`




## CLI 部署

```powershell
git clone https://github.com/linuxbt/bitkey.git
cd bitkey

npm ci
npx wrangler login

# 默认：KV 模式
npm run deploy

# 等效的显式 KV 命令
npm run deploy:kv

# 本地开发
npm run dev
npm run dev:kv
```

---


## 开源协议

LGPL-3.0 License

---

## 致谢

- [NodeWarden](https://github.com/shuaiplus/NodeWarden) - 上游项目、原始实现及贡献者
- [Bitwarden](https://bitwarden.com/) - 原始设计与客户端
- [Vaultwarden](https://github.com/dani-garcia/vaultwarden) - 服务端实现参考
- [Cloudflare Workers](https://workers.cloudflare.com/) - 无服务器平台

---

## 贡献者

<a href="https://github.com/shuaiplus/nodewarden/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=shuaiplus/nodewarden" alt="NodeWarden contributors" />
</a>

## Star History

<a href="https://www.star-history.com/?repos=shuaiplus%2FNodeWarden&type=timeline&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=shuaiplus/NodeWarden&type=timeline&theme=dark&legend=top-left&sealed_token=ck0AMqR8EFMjJ6tMbnGDHT5QwMpO85IUuN7i8e82zRRNPtjoLsAAFwVzxmSZwaid97wLUwy56EEiVE9M-OY0cf16bQKBrU9GaauFoOFXGq-vMqcOyk0tIc4b3o1ZGfDw9IH8o6NUxC125TJkjKSLn9fxhFUUeNr1f1El0UcAUcjsMPl_LX80qQrlvQqp" />
   <source media="(prefers-color-scheme: light)" srcset="https://api.star-history.com/chart?repos=shuaiplus/NodeWarden&type=timeline&legend=top-left&sealed_token=ck0AMqR8EFMjJ6tMbnGDHT5QwMpO85IUuN7i8e82zRRNPtjoLsAAFwVzxmSZwaid97wLUwy56EEiVE9M-OY0cf16bQKBrU9GaauFoOFXGq-vMqcOyk0tIc4b3o1ZGfDw9IH8o6NUxC125TJkjKSLn9fxhFUUeNr1f1El0UcAUcjsMPl_LX80qQrlvQqp" />
   <img alt="Star History Chart" src="https://api.star-history.com/chart?repos=shuaiplus/NodeWarden&type=timeline&legend=top-left&sealed_token=ck0AMqR8EFMjJ6tMbnGDHT5QwMpO85IUuN7i8e82zRRNPtjoLsAAFwVzxmSZwaid97wLUwy56EEiVE9M-OY0cf16bQKBrU9GaauFoOFXGq-vMqcOyk0tIc4b3o1ZGfDw9IH8o6NUxC125TJkjKSLn9fxhFUUeNr1f1El0UcAUcjsMPl_LX80qQrlvQqp" />
 </picture>
</a>
