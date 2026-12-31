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
  <a href="https://github.com/linuxbt/bitkey/tags"><img src="https://img.shields.io/github/v/tag/linuxbt/bitkey" alt="Bitkey 版本" /></a>
</p>

<p align="center">
  <a href="#版本更新记录">版本更新记录</a> |
  <a href="https://github.com/linuxbt/bitkey/issues">问题反馈</a>
</p>

<p align="center">
  <a href="./README.md">English</a> |
  <a href="./Bitkey-新手部署教程.md">新手教程</a> |
  <a href="#客户端兼容性">客户端兼容性</a> |
  <a href="./CONTRIBUTING.md">贡献指南</a> |
  <a href="./SECURITY.md">安全政策</a>
</p>

> **免责声明**  
> 本项目仅供学习与交流使用，请定期备份你的密码库。  
> 本项目基于 NodeWarden 二次开发，感谢 NodeWarden 提供开源框架和 Bitwarden 提供客户端支持。Bitkey 与 Bitwarden 官方无关。Bitkey 的问题请反馈到本仓库，不要向 Bitwarden 或上游 NodeWarden 团队提交本分支的问题。

---

## 版本更新记录

> 以下为已发布版本的更新记录（最新 2.1）。默认分支是未发布的
> 2.2.0 开发状态（`package.json` 与页脚已显示 2.2）；2.2 **尚未**
> 发布、未打 tag。未发布变更记在 [CHANGELOG.md](./CHANGELOG.md)
> 的 `[2.2.0] - Unreleased` 下；教程中「2.2 起」类行为说明描述的
> 是该未发布分支状态，不是已发布版本。

### 2.1 后量子实例备份（Backup V4）- 2026-12-19

实例备份现使用 **ML-KEM-1024 + P-384 混合 KEM + XAES-256-GCM** 端到端加密（Backup V4）。Worker 只持有备份**公钥**，恢复**私钥**留在您的设备上。备份对象被盗、或 D1/KV/R2 被只读复制，没有恢复文件及其通行短语都无法解密。

**部署前**先注册备份公钥；没有激活的公钥时导出会以 `No active backup public key` 失败。见[备份恢复密钥](#备份恢复密钥)。

- 归档仍是含 `manifest.json`、`db.enc` 与附件 blob 的 ZIP。`db.enc` 现在是 V4 容器：固定头、由 HKDF-SHA512 派生密钥加密的认证 manifest（容器 formatVersion 3；存量 HKDF-SHA256 容器照常解密）、XAES-256-GCM 分块。
- manifest 与归档可读的 `manifest.json` 哈希绑定，把加密载荷在归档之间调换会在解密时被拒绝。
- 服务端无法还原加密的 V4 归档。用恢复 CLI 在本地解密外层 ML-KEM-1024+P-384，再导入得到的归档：设了 `BACKUP_ENCRYPTION_KEY` 时归档仍带内层 `db.inner` 密文、服务端在内存里解内层，明文不过网络；未设时导入的是明文归档。恢复私钥与通行短语不离开设备。
- 旧对称备份无法被本版本解密。仍需要时，先用对应的旧版本还原。

### 2.1 安全审计修复 - 2026-12-15

**个人 API key 和 Send 默认关闭。** 如需启用，请分别添加[构建变量](#可选功能开关)，再重新构建并部署。**第三方网站图标查询也默认关闭**，但它不是构建功能：如需启用，在 Worker 运行时把 Secret `DISABLE_ICON_DOWNLOAD` 设为 `0`（类型选 **Secret**，不要选 Text；无需重新构建），且仅在您接受把密码库中的网站域名发送给第三方图标服务时才设置。首位管理员改用您在 Worker Secret 中自行配置的 `ADMIN_SETUP_KEY` 注册（类型选 **Secret**，不要选 Text），不再从部署日志读取。

**使用 WebDAV 或 S3 的管理员请在部署前**配置独立的 `BACKUP_SETTINGS_ENCRYPTION_KEY` 和 `BACKUP_ALLOWED_HOSTS`。保留原 `JWT_SECRET`，直到确认旧配置迁移成功并完成恢复测试。详见[远程备份升级步骤](#本次安全升级与备份兼容性)。

- **V-01、V-02** 主密码和 Send 密码校验不再直接接受旧格式验证值。后台分批迁移可识别的记录，无法识别的无盐旧 Send 会被停用。部署后请[检查 D1 迁移进度](#旧凭据迁移检查)。
- **V-03** 远程备份仅允许通过 HTTPS 443 访问白名单中的完整主机名，拒绝跳转。白名单为空时禁止远程传输。此措施降低了 DNS 重绑定风险，但未固定实际连接的 IP。
- **V-04 与账户隐私** 所有账户统一使用 Argon2id，固定迭代 6 次、内存 256 MiB、并行度 4。两个预登录接口均无需查询账户，对所有邮箱返回相同的 KDF 参数。账户不再支持自定义 KDF。
- **设备隐私** 已移除通过邮箱和设备标识公开查询关联关系的功能。未登录时访问 `GET /api/devices/knowndevice`，无论请求头填写什么都返回 `401`。登录后仍可管理本人的设备。
- **V-05** 服务端校验 JWT 的签发者、受众、用途、签发时间和有效期。客户端可能需要刷新会话或重新登录，临时上传和下载链接需重新生成。
- **V-06** 管理员打开备份设置时，旧版连接配置从 v2 迁移到 v3，改用独立密钥加密。实例备份归档使用 V4（ML-KEM-1024 + P-384 混合 KEM + 用户的恢复密钥；纯 ML-KEM 旧格式不接受）。
- **V-07** 两份 Wrangler 配置的 `compatibility_date` 均更新为 `2026-07-01`。
- **匿名登录审批**新增限流。每个固定的 1 分钟窗口内，全实例最多接受 60 次请求，同一邮箱与设备组合最多 1 次。实例级额度改为在确认目标账户有效后才消耗，无效账户的请求无法耗尽它。
- **Send 密码尝试限流**：`send_access` OAuth 授权和 `/api/sends/access/*` 接口分别拥有独立的每 IP 额度（分别 15 次/分和 10 次/分），泄露的 Send 链接无法被暴力破解。
- **远程备份目标**每次传输前都会解析主机名，指向私有、回环、链路本地或元数据地址时直接拒绝，DNS 变化无法绕过白名单。
- **主密码策略** 网页端注册或修改主密码时，现在要求至少 16 位，并同时包含大写字母、小写字母、数字和特殊字符；常用与易猜的主密码（例如 `Admin...`、`123456...`）会被拒绝。注册和改密还会通过 Pwned Passwords 的 k-anonymity 范围接口检查是否属于已泄露密码（只有 SHA-1 前 5 位十六进制字符会离开浏览器），命中已知泄露则拒绝。所有检查都在浏览器内完成，明文主密码不会发送给服务器。
- **网站图标查询**默认关闭。只有在您接受把密码库中的网站域名发送给第三方图标服务时，才在 Worker 运行时设置 Secret `DISABLE_ICON_DOWNLOAD=0`（不是构建变量）。
- **CSV 导出**现在直接中和可能被电子表格当成公式的单元格（以 `=`、`+`、`-`、`@`、制表符或回车开头），不再只弹出警告——例外是密码与 TOTP 列永不中和（逐字节保留以便再导入），在电子表格中仍可能被当公式执行。绝不要用电子表格打开 CSV 导出，不确定时用加密 JSON。

**本地验证**已通过 230 项测试、前后端 TypeScript 检查和 11 种语言校验。已核对网页端和 Worker 的五组构建产物，覆盖单独开启各项功能、同时开启、均未配置和变量值无效的情况。切换 Send 开关后，网页端下次联网时会重新同步，离线时仍可查看已缓存的密码库条目。旧凭据迁移已用本地 D1 测试数据验证。生产 D1 迁移结果及远程备份恢复仍需管理员在部署后确认。

### 2.1 密码保护 JSON 导入导出修复 - 2026-12-15

- 网页端按 Bitwarden 的规则处理 Argon2id 文件盐值，保留文件密码首尾的空格。解密失败时不再使用旧版 Bitkey 盐值或去掉首尾空格的密码重试。
- 修复了官方客户端将名称加密在整条数据中时，服务端拒绝导入或同步遗漏条目的问题。网页端可以查看、编辑和再次导出这些导入的条目。条目校验失败时也不会再留下本次导入创建的空文件夹。
- **Argon2id 文件参数限制** 密码保护的 JSON 及 ZIP 中的加密 JSON 仅接受迭代 6 至 10 次、内存 32 至 256 MiB、并行度 4 至 16。参数超出范围或使用旧版 Bitkey 盐值的文件，需要从来源端重新导出。直接编辑文件中的 KDF 字段无法转换密文。

### 2.1 部署配置更新 - 2026-12-15

默认关闭 `workers.dev` 和版本预览地址。**如果目前只通过 `workers.dev` 访问，请在更新前绑定并验证自定义域名，或在本次部署中保留 `workers_dev = true`。** 详见[访问地址设置](#访问地址设置)。

### 2.1 - 2026-12-14

**这是从 2.0 兼容升级。保留当前 D1、KV/R2 和长期密钥，不需要重建账户或清空数据。**

- Bitkey 网页端为支持 PRF 的 Passkey 新增直接解锁方式。浏览器用 PRF 派生的密钥通过 XAES-256-GCM 加密用户密钥。不保存 RSA 包裹副本：提交旧 RSA 包裹字段会被拒绝，旧 RSA-only Passkey 须在网页端重新启用直接解锁。
- 跨设备登录审批（auth requests）与旧 RSA 包裹的 Passkey 解锁副本已直接删除，无开关可恢复。账号 Passkey 解锁走 PRF/XAES 直接封装 + ML-KEM-1024+P-384 混合封装。官方 Bitwarden 协议所需的 RSA 账户公钥字段保留。
- 网页密码库新建或编辑时，登录密码、TOTP 密钥、卡号、安全码、身份号码、银行账号、PIN、护照和驾照号码默认隐藏。SSH 私钥和隐藏类型的自定义字段保留多行格式。设置中的 API 密钥、Yubico 密钥、恢复码和 TOTP 二维码也默认隐藏。
- 新手教程补充了在自定义域名上要求 TLS 1.3 的 Cloudflare 设置方法。

### 2.0 发布后更新 - 2026-12-14

- **设置 → 域名规则 → 提交 PR** 现在会打开 Bitkey 的[自定义域名规则文件](./src/static/global_domains.custom.json)编辑页。网页端和 GitHub 问题模板中的项目链接也已更新为 Bitkey 的相关入口。
Chrome、Firefox 官方扩展和 CLI 的测试结果来自移除公开设备查询之前的版本。详见[客户端兼容性](#客户端兼容性)。

- 修复了部分 Bitwarden 客户端通过密码验证后，在初始化密码库时提示“意外错误”的问题。网页端使用 ML-DSA-44 签署账户公钥和安全状态，并用 XAES-256-GCM 加密签名私钥。
- 新账户注册时自动生成 V2 账户签名。已有 2.0 账户更新后，**先在新版网页用主密码完整登录一次**，浏览器会校验原密钥对并补齐缺失的签名。保留原有 D1、KV 或 R2 及全部长期 Secret（`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`BACKUP_SETTINGS_ENCRYPTION_KEY`，以及已设置的 `BACKUP_ENCRYPTION_KEY`；前两个始终必需，第三个在保存远程备份设置前必需，第四个在产生内层备份后必需），无需重新注册。
- D1 自动添加签名字段，实例备份和恢复保留账户签名。若补签时网络中断，网页版仍可使用，下次用主密码登录时会重试。
- 网页端默认不勾选“信任此设备 30 天”。主动勾选后，服务器通过 `Secure`、`HttpOnly`、`SameSite=Strict` Cookie 保存设备信任令牌。网页不再从登录响应正文或 `localStorage` 读取该令牌。网页信任最多 30 天，仅 Bitwarden 客户端可设为永久信任。联网退出时撤销当前浏览器的信任，离线解锁仍可单独启用。
- 网页和 Bitwarden 客户端分开验证设备信任。旧记录无法区分来源，升级时会统一失效。**升级前请确认团队成员能使用各自的两步验证方式或恢复码**。下次需要两步验证时可重新选择信任设备。
- 附件与 Send 文件的签名上传和登录后上传共用 D1 一次性写入许可（claim），适用于 KV 和 R2，并发上传不会互相覆盖，已完成或升级前创建的文件 Send 不能再覆盖已存 blob。D1 自动更新，已有和从备份恢复的附件无需重新上传。请先完成正在进行的上传，跨版本未完成的上传需重新发起（文件 Send 需删掉重建）。
- 永久删除（单条或批量）、删除已完成附件、改写已有附件的加密文件名/密钥（经 metadata 端点或 cipher 更新内嵌元数据；原样回传已存值仍只需 session）、删除 Send（单条或批量）、把 Send 删除日期提前、去掉或更改 Send 密码/auth 保护、重新启用已停用的 Send 或放宽其访问限制（调高 maxAccessCount 或清除为无限、延长或清除 expirationDate）、删除文件夹（单条或批量）、关闭条目的主密码二次确认（reprompt 1→0）、改写 cipher 或 Send 的 key、揭示 Send 已隐藏的创建者邮箱（hideEmail true→false/null），须主密码（有二步验证还需 step-up），由 Web Vault 索取证明（批量一次覆盖整批，空批量为 no-op）。官方客户端无法提供该证明，会被拒绝并提示改用 Web Vault；软删除、恢复、普通编辑、未完成上传回滚、登录/同步/自动填充不受影响。附件删除先删行、后删 blob。Web Vault 下载发现旧版附件格式时，会先索取该证明再修复元数据；取消则不修复直接下载并给出提示，之后再次下载可补完修复。Send 删除日期在创建与更新时都必须是未来时间；延长删除日期（或创建时选近日期）仍只需 session，把已有 Send 的删除日期提前则须上述破坏性操作证明。收紧 Send 限制（停用、调低 maxAccessCount、缩短或首次设置 expirationDate）、原样回传已存值、或省略这些字段，同样只需 session；Web Vault 编辑器仅在编辑实际放宽访问时索取证明，未改动的过期日期原样回传、不会被误判为延长。打开 reprompt/hideEmail、原样回传已存 reprompt/hideEmail/key、或省略这些字段，同样只需 session；Web Vault 编辑 Send 时把已存 hideEmail 原样回传，关闭 reprompt 或首次保存展开的 sealed 旧条目（会改写其 key）时界面索取证明——该次保存与删除附件各需一次一次性证明，请分开保存。远程备份列表须以 POST 携带主密码证明（永不放 URL；下载/删除/恢复仍须 step-up），邀请码审计只记 SHA-256 邀请 id、永不记明文码。
- 新增[全实例资源配额](#全实例资源配额)。共用同一 D1 的所有账户合计用量，升级会自动统计已有文件，无需新增 Worker 变量。
- 网页端离线解锁记录改用 XAES-256-GCM 加密用户 ID、名称和角色。浏览器启动时删除旧的独立明文资料快照。到期绑定之前保存的离线记录（含旧 v1）会被直接丢弃、不会升级迁移，须联网登录一次重新保存。

### 2.0 - 2026-12-14

**从 2.0 之前的版本升级时，密码库格式不兼容。** 请另用空的 D1 和空的 KV 或 R2 重新注册。旧账户、旧密文和旧实例备份无法直接迁移。部署不会自动删除任何资源。请保留有用的旧环境与备份。

- 网页端条目、文件夹、附件、Send 和账户私钥使用 XAES-256-GCM。账户主密钥仅通过 Argon2id 派生，固定迭代 6 次、内存 256 MiB、并行度 4。
- 主密钥仍以 AES-256-CBC 与 HMAC-SHA256 封装（XAES-256-GCM）用户密钥，这是 Bitwarden 客户端协议对该字段的要求。登录验证、Send 密码和外部加密文件格式仍有 PBKDF2 用途。RSA 仅剩 Bitwarden 协议账户密钥对字段；Bitkey 自有面为 ML-KEM-1024+P-384 / ML-DSA-87（见下）。
- 请预先把 `ADMIN_SETUP_KEY` 配置为 Cloudflare Worker 的 Secret（类型选 **Secret**，不要选 Text）。生成一把强随机字符串（建议 64 位十六进制）并一次性设置。首个管理员注册时必须提供这个确切值。只要还有账户存在，首管理员注册就保持关闭；重新部署或修改该 Secret 都不会重新开启。只有账户被全部删除后初始化才会重新开放，且仍须凭 `ADMIN_SETUP_KEY`。详见[新手教程](./Bitkey-新手部署教程.md)。

### 1.0 - 2026-12-13

这是 Bitkey 首个正式命名的版本，集中整合以下安全审计修复与部署完善。界面版本显示为 `1.0`，npm 包版本使用 `1.0.0`。此前的 Bitkey 品牌、默认 D1 + KV 部署和 KDF 设置能力继续保留；下方的上游对比单独说明这些基础调整。

| 范围 | 1.0 的修复与完善 |
|---|---|
| 并发限流 | 在凭据校验前原子预占额度，成功仅退还本次请求的额度；令牌和公开签名上传/下载入口也受限流保护。匿名 2FA 恢复不能消耗已认证用户的敏感操作预算。 |
| 客户端 IP 信任 | 移除 `X-Real-IP` / `X-Forwarded-For` 回退；生产限流只采用 `CF-Connecting-IP`，伪造 `Host` 不能触发本地开发回退。 |
| 账户秘密与 API key | 使用独立账户密钥加密 TOTP 秘密和恢复码，并迁移旧凭据。API key 仅保存哈希，新建时只显示一次，区分创建与轮换；修改主密码、相关 2FA 设置及封禁会使 key 失效，轮换还会撤销会话。 |
| 首次管理员初始化 | 首次注册需要部署者预配置的 `ADMIN_SETUP_KEY` Worker Secret，并在 D1 中永久记录初始化状态。密钥不会出现在部署日志中。 |
| 会话撤销 | 每次验证访问令牌时从 D1 读取最新用户及设备安全状态，消除 Worker 实例内缓存造成的撤销延迟。 |
| 签名令牌与刷新会话 | 要求 HS256/JWT 头及有限数值、未过期的有效期；缺少安全戳、设备戳或绝对期限的旧刷新记录直接拒绝。每次刷新均原子轮换令牌；并发重试宽限期过后重放旧令牌会撤销该登录的令牌族。 |
| 登录请求 | 已直接删除（无开关可恢复）：不再提供跨设备登录审批，每台设备用主密码或账号 Passkey 登录。 |
| 设备与管理操作 | 网页端信任、deactivate 或删除设备、清空审计日志时要求主密码 + step-up 证明。全局 Yubico 凭据初始化及隐式路径仅允许有效管理员操作，绑定新 YubiKey 必须提供 OTP。 |
| 备份传输与图标 | 备份目的地只接受 HTTPS；WebDAV/S3 拒绝 HTTP 跳转，图标下载同样拒绝跳转和私有目标域名。外部域名图标查询默认关闭，只有显式设置 `DISABLE_ICON_DOWNLOAD=0` 才会运行。 |
| 备份加密与配置 | 备份格式 V4：以用户 ML-KEM-1024 + P-384 混合恢复公钥加密 `db.enc`（XAES-256-GCM 分块），并用 ML-DSA-87 + SLH-DSA-SHA2-256f 双签对归档来源签名，附件摘要纳入签名；仅导出允许的配置，排除运行时服务凭据，恢复的 2FA 数据按目标账户密钥重新加密。 |
| 备份与恢复执行 | 限制实际响应字节、传输时间和 S3 分页；本地恢复、远端恢复和导出共享任务租约。恢复时轮换用户安全戳，出站计划保持关闭待管理员重新启用，并明确提示覆盖恢复不保留的数据。 |
| 文件容量与上传 | 附件和文件 Send 共用每用户 256 MiB、1,000 对象的原子容量预留；R2/KV 均校验实际上传字节，并在失败后清理部分对象。 |
| 导入与批量操作 | 批量 ID 数组在访问数据库前限制为 20,000 个，检查类型和长度；ZIP 解压前筛选条目，同时限制声明大小和实际解压量。 |
| 客户端加密 | 拒绝无 MAC 的旧 CBC 密文、缺失 MAC 密钥及篡改数据。派生、账户修改、导入导出和离线记录均校验 KDF 参数。 |
| 离线隐私与缓存 | 持久化离线解锁改为主动选择，清除未获同意的旧自动保存记录，退出时清理相关状态；运行时缓存随构建版本更新并删除旧缓存，离线连接页不回退到旧构建。 |
| 实时通知 | 限制 WebSocket 连接数和消息大小；退出关闭已连接及未握手连接，封禁用户发送退出通知。 |
| 响应缓存 | 默认 JSON API 响应设置 `Cache-Control: no-store`，减少敏感响应被意外缓存。 |
| Send 与导出 | 保留 Send 密码的首尾空格；CSV 导出会识别类似公式的单元格，并要求用户明确确认后才保留和导出；提示已本地化为 11 种界面语言。 |
| 部署与 CI | 直接调用本地安装的 Wrangler，避免 shell 拼接；通过 `keep_vars = true` 保留控制台普通变量。CI 增加类型、安全/兼容回归和生产构建，npm audit、Semgrep 失败不再静默忽略。 |
| 文档 | 新增[英文新手教程](./Bitkey-Beginners-Guide.md)，与[中文教程](./Bitkey-新手部署教程.md)共同覆盖密钥、迁移、备份排除项、存储切换及回退准备。 |

**升级要求：** 在现有 `JWT_SECRET` 之外，配置并保管独立的 `ACCOUNT_ENCRYPTION_KEY`；使用 WebDAV / S3 远程备份时再配置 `BACKUP_SETTINGS_ENCRYPTION_KEY`。现存有效刷新会话会保留，并在下一次刷新时轮换。1.0 不能直接恢复旧明文实例备份。升级前保存 D1、文件存储和配置，单独回退 Git 代码不能撤销凭据迁移；部署前请阅读[本次安全升级与备份兼容性](#本次安全升级与备份兼容性)。

**验证范围：** 已在本地通过 64 项审计边界测试，以及认证、并发、密码库、KDF、通知等相关回归、前后端 TypeScript 检查、11 语言检查和生产构建；另用本地 workerd/Miniflare 检查 R2/KV 上传长度和 D1 配额。不代表已验证生产迁移、全部官方客户端或云端安全扫描。

**1.0 的已知限制**包括预登录返回账户特有的 KDF 参数和已知设备查询暴露关联信息。当前处理方式见 [2.1 更新记录](#版本更新记录)。匿名审批骚扰、DNS 重绑定和离线主密码猜测仍有风险。用户明确确认后仍可导出包含类似公式内容的 CSV，不确定时请使用加密 JSON。API key 启用后仍支持非交互式登录，新增主密码证明可能影响第三方客户端，生产代理/WAF 也需要按实际部署核查。

## 旧凭据迁移检查

升级后，后台会分批迁移可识别的旧主密码和 Send 验证值。旧主密码记录迁移前无法登录，请等待迁移后重试。无法识别的主密码格式需要账户恢复。读取旧 Send 也会触发迁移，无法识别的无盐旧记录会被停用，请重设密码或重新创建。迁移无法撤销已经泄露的旧凭据，怀疑泄露时请更换受影响的密码。

在 D1 控制台运行以下只读统计。前两项应为 `0`，第三项统计需要处理的 Send。请同时查看迁移告警，无需导出验证值。

```sql
SELECT COUNT(*) AS raw_legacy_master_hashes
FROM users
WHERE master_password_hash IS NOT NULL
  AND master_password_hash <> ''
  AND master_password_hash NOT LIKE '$%';

SELECT COUNT(*) AS remaining_legacy_send_passwords
FROM sends
WHERE password_hash IS NOT NULL
  AND password_hash <> ''
  AND password_hash NOT LIKE '$%'
  AND COALESCE(password_salt, '') = ''
  AND (password_iterations IS NULL OR password_iterations = 0);

SELECT COUNT(*) AS sends_requiring_password_reset
FROM sends WHERE password_hash = '$invalid$';
```

---

## 关于 Bitkey：与上游 NodeWarden 的区别

[Bitkey](https://github.com/linuxbt/bitkey) 基于 `shuaiplus/NodeWarden` 开发，在保留上游功能的基础上，整合安全修复、调整部署默认值并完善使用体验。原项目作者、贡献者及 LGPL-3.0 开源协议继续保留。

以下说明针对本分支已整合的上游代码与当前实现，**不是对上游最新版本的实时漏洞判断**。网页密码库、TOTP、Passkey、实时同步、备份中心等基础能力来自上游；这里列出的是本分支的调整和加固，不将它们全部视为新增功能。

### 功能与部署完善

| 项目 | Bitkey 的调整 |
|---|---|
| 默认存储 | 默认使用 D1 + KV；`npm run deploy` 自动进入 KV 部署流程，无需先开通 R2。需要 R2 时按教程添加绑定。 |
| 重复部署 | 部署脚本查找并复用匹配项目名称的 KV；配置已固定 ID 时直接使用该 ID，减少重复创建命名空间的问题。 |
| 部署名称 | 默认 Worker 为 `bitkey`、D1 为 `bitkey-db`、KV 命名空间为 `bitkey`。 |
| KDF 设置 | 网页端只读展示固定的 Argon2id 参数。注册、登录、离线解锁和修改主密码均使用相同配置。 |
| 品牌与界面 | 登录页、后台、404 页、浏览器/PWA 图标和 README 使用 Bitkey 品牌；调整图标比例、文字对齐并修复旧蒙版样式残留。 |
| 使用文档 | 增加一键部署入口及[中文](./Bitkey-新手部署教程.md)、[英文](./Bitkey-Beginners-Guide.md)新手教程，覆盖 KV、R2、客户端连接、自动更新和回退准备。 |

### 已实施的安全优化

- **减少公开信息泄露**：登录页不再提供主密码提示；公开 Send 响应不返回创建者邮箱。这里不是仅依赖可伪造的 Origin/Referer 请求头限制访问。
- **Send 密码存储加固**：客户端提交的密码哈希经随机盐和服务端 KDF 二次处理后保存；旧记录通过读取和可续跑后台任务迁移。Send 密码修改后，已有访问及下载令牌失效。
- **共享、原子化的请求限流**：请求额度使用跨 Cloudflare 节点共享的 D1 原子计数；导入请求保留独立且有限的额度，不能靠导入请求头无限跳过限流。
- **主密码与 TOTP 防猜测额度**：每账户各 5 次/小时（登录后再次验证主密码的敏感操作共享主密码额度；校验成功退还）。密码登录单独按来源 IP 和账户组合限流。
- **令牌与设备信任撤销**：修改主密码、相关两步验证/Passkey 设置时撤销记住设备的令牌；封禁账户会轮换安全戳并撤销刷新令牌和设备信任，避免解封后旧令牌恢复有效。
- **内部身份参数隔离**：剥离客户端提交的内部设备身份请求头和通知路由参数，仅由已验证的身份重新设置内部值。
- **校验与异常处理**：TOTP 令牌签名等敏感校验采用常量时间比较；身份接口的畸形请求返回 400，避免作为未处理异常返回 500。
- **下载与浏览器防护**：清理危险/畸形下载 MIME 类型，增加 `nosniff`；HTTPS 响应增加 HSTS，不强制覆盖子域名。生产页面禁止内联脚本，保留界面需要的内联样式；令牌接口要求 HTTPS，并限制不安全的自定义 WebAuthn 来源。
- **凭据表单清理**：成功登录、锁定和退出时清理相关邮箱、明文密码及验证表单状态；进入两步验证阶段后清理明文密码。浏览器密码管理器自行保存/回填的内容属于浏览器行为，不等同于应用保留表单状态。
- **回归验证**：增加安全修复、安全加固、KDF、表单清理等回归测试，并保留现有审计脚本。测试覆盖可重复验证的行为，不能替代生产环境检查或保证没有漏洞。
- **Deep31440（行为变化）**：保险库/Send 有未保存编辑时点击站内链接会先询问是否丢弃，后台同步也不再清掉正在编辑的草稿；编辑冲突重试在草稿基线 revision 不一致、或期间 Passkey/密码历史被改动时放弃自动重试。新 service worker 接管时会出现常驻提示让你刷新；页面 chunk 加载失败显示刷新按钮而不是白屏。TOTP 条目钳制为 6–8 位、周期 10–300 秒（Steam 仍为 5 字符/30 秒）；短于 32 字节的 Passkey PRF 输出不再用于直接解锁；非规范 base64 的密钥/信封编码会被拒绝。备份恢复警告与远程备份浏览器已本地化，恢复确认按本地时间显示归档导出时间；导入选项以提交时为准（导入中表单控件禁用），备份操作进行中不能切换目的地。`HEAD /config`、`HEAD /api/config`、`HEAD /api/version` 返回与 GET 相同的状态/响应头、空 body。登录、同步与自动填充其余不变。

### 使用前需要了解的边界

- 依赖公开设备查询成功的第三方客户端可能无法登录。部署前请用计划使用的客户端版本验证登录流程。
- 空数据库的首个管理员必须提供部署者预配置的 `ADMIN_SETUP_KEY` Worker Secret。D1 会永久记录已完成初始化；后续账户仅在构建时开启邀请注册（`ENABLE_INVITES=1`，默认关闭）时才能凭邀请码注册，关闭时注册返回 403。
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
| API 密钥 | ✅ | 默认关闭 | `ENABLE_API_KEY=1` 启用个人 CLI 密钥 |
| 登录 2FA | ✅ | ✅ | 支持 TOTP、YubiKey、Passkey |
| 2FA 恢复码 | ✅ | ✅ | 一次性恢复码用于禁用 2FA |
| 实时推送同步 | ✅ | 默认关闭 | 移动推送默认关闭；加 Secret `ENABLE_PUSH_RELAY=1` 并重新部署才开启。登录、同步、自动填充不受影响。各端实测范围见[客户端兼容性](#客户端兼容性) |
| 附件 / Send | ✅ | 附件可用，Send 默认关闭 | 使用 R2 或 KV，`ENABLE_SEND=1` 启用 Send |
| 导入 / 导出 | ✅ | ✅ | 支持 Bitwarden JSON / CSV / **ZIP 导入（包括附件）** |
| **云端备份中心** | ❌ | ✅ | **支持 WebDAV / S3 定时增量备份** |
| 设备管理 | ✅ | ✅ | **删除设备、撤销信任、永久信任** |
| 登录请求 | ✅ | ❌ | 已删除；无跨设备登录审批 |
| **多用户使用** | ✅ | ✅ | 支持邀请码注册（默认关闭，需 `ENABLE_INVITES=1`） |
| 域名规则 | ✅ | ✅ | 自定义等效域名、全局域名排除 |
| Fill-assist | ✅ | ✅ | `GET /fill-assist/manifest.json` 与 `GET /fill-assist/<domain>` 辅助客户端自动填充；不能绕过保险库解锁 |
| 组织 / 集合 / 成员权限 | ✅ | ❌ | 未实现 |
| SSO / SCIM / 企业目录 | ✅ | ❌ | 未实现 |

---

## 可选功能开关

以下功能均**默认关闭**，可以分别启用。在 Cloudflare Worker 的 **Settings → Builds** 中按需添加构建变量。构建命令使用 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`，并设置构建变量 `SKIP_DEPENDENCY_INSTALL=1`，避免依赖在 lockfile/registry 校验之前被自动安装（部署命令只跑本地 lockfile/域名校验；双 tsc 与全测试在 GitHub Actions CI 里跑），部署命令使用 `npm run deploy`。每次修改后都要重新构建并部署。仅在 Worker 运行时的 Variables and Secrets 中添加同名变量无法启用功能。网站图标查询不在这些构建功能之列：只有在 Worker 运行时设置 Secret `DISABLE_ICON_DOWNLOAD=0` 时才会开启。这三个 `ENABLE_*` 构建变量加上 `SKIP_DEPENDENCY_INSTALL=1` 是唯一的明文变量：所有 Worker **运行时**变量（包括带同样前缀的 `ENABLE_PUSH_RELAY`）一律配置为 Cloudflare **Secret**，不要用控制台 Text，也不要写进 Wrangler 配置的明文 `[vars]`。

| 启用所需的构建变量 | 关闭时的行为 |
|---|---|
| `ENABLE_API_KEY=1` | 隐藏个人 API key 设置，禁止创建和轮换。即使已有密钥，也无法通过 `client_credentials` 登录。 |
| `ENABLE_SEND=1` | Send 页面、公开链接和文件传输不可用。`/api/sends` 及其子路径返回 404，拒绝 `send_access`，`/api/sync` 返回 `sends: []`。普通密码库附件照常使用。 |
| `ENABLE_INVITES=1` | 邀请码注册和管理后台的邀请面板不可用。邀请创建返回 404，注册返回 403（已有邀请码的查看/撤销仍可用，方便清理）。首位管理员仍通过预配置的 `ADMIN_SETUP_KEY` 创建。 |

开启邀请后，管理员在管理面板创建一次性邀请码（默认 7 天过期，可设 1 小时至 30 天，最多 100 个有效码）；每个邀请码只能注册一个账户，且只在创建时显示一次。仅当值为 `1` 时才会启用。若在本地部署，请在运行 `npm run deploy` 的终端中设置相应环境变量。直接执行 `wrangler deploy` 会跳过项目的 Worker 开关处理。要关闭功能，请删除对应变量或设为 `0`，再重新构建并部署。关闭操作不会删除已存储的密钥或 Send，不会撤销已登录的会话，也无法收回已下载的副本。重新启用后，仍有效的密钥和链接可能恢复可用。详见[新手部署教程第 4.4 节](./Bitkey-新手部署教程.md#44-可选功能开关)。

## 账户密钥派生（KDF）

**账户设置 → 主密码 → 密钥派生（KDF）** 只读展示固定配置，Argon2id 迭代 6 次、内存 256 MiB、并行度 4。无论邮箱是否注册，两个预登录接口均返回这组参数。注册、登录、离线解锁和实例恢复拒绝其他账户配置。直接修改数据库参数无法重新封装密码库密钥。密码保护的 JSON 文件保留独立的 Argon2id 下限（迭代 6 次、内存 32 MiB、并行度 4），旧导出仍可导入。固定账户参数变更后，旧账户无法登录，需删库重新注册再导入。iOS 自动填充扩展中输入主密码可能因扩展内存上限崩溃；人脸解锁不跑 Argon2id，不受影响。

在可信设备的账户设置中启用离线解锁后，联网重新登录并完成同步。断网时可用主密码解锁已缓存的条目。退出登录或清除站点数据后需重新联网登录。

离线解锁记录和开关使用带随机盐的账户摘要，避免重复保存明文邮箱。锁屏仍需通过独立的会话记录读取邮箱，离线解锁所需的 Argon2id 参数也仍可见。没有到期绑定的旧记录一经发现即被丢弃，永不迁移。关闭离线解锁会删除该记录和开关，锁定密码库则会保留离线能力。

## 本次安全升级与备份兼容性

变量口径统一如下：不用远程备份共 5 个变量——运行时 Secret `ADMIN_SETUP_KEY`、`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`WEBAUTHN_RP_ID`（或改用 `WEBAUTHN_ALLOWED_ORIGINS`，二选一或都设；都设时共 6 个、注册后删 `ADMIN_SETUP_KEY` 剩 5 个），加构建变量 `SKIP_DEPENDENCY_INSTALL=1`；首管理员注册后删除 `ADMIN_SETUP_KEY`，剩 4 个。用远程备份再加 2 个 Secret（`BACKUP_SETTINGS_ENCRYPTION_KEY`、`BACKUP_ALLOWED_HOSTS`）；`BACKUP_ENCRYPTION_KEY` 是本地/远程备份通用的可选内层密钥。部署前在 Worker 的运行时 Secrets 中配置以下独立随机密钥，不要放进仓库或构建变量：

| Secret | 格式与用途 |
|---|---|
| `JWT_SECRET`（必需） | 至少 32 字符的强随机字符串，用于签发令牌和迁移旧版备份连接配置。 |
| `ACCOUNT_ENCRYPTION_KEY`（必需） | 32 个随机字节的标准 Base64（44 字符，末尾为 `=`），加密数据库中的两步验证秘密和恢复码。 |
| `ADMIN_SETUP_KEY`（必需，临时） | 自选的一次性首管理员密钥（强随机字符串）；注册后删除。 |
| `WEBAUTHN_RP_ID`（必需） | 域名的裸主机名，Web Vault Passkey 必需；或改用 `WEBAUTHN_ALLOWED_ORIGINS=https://<您的域名>`（二选一或都设：都设时 RP ID 取 `WEBAUTHN_RP_ID`、允许来源取两者并集）。 |
| `BACKUP_SETTINGS_ENCRYPTION_KEY`（仅远程备份） | 保存或迁移备份连接配置时必需。单独生成 32 个随机字节并使用标准 Base64 编码，用于加密 WebDAV/S3 凭据。 |
| `BACKUP_ALLOWED_HOSTS`（仅远程备份） | 逗号分隔的可信最终主机名白名单。 |
| `BACKUP_ENCRYPTION_KEY`（备份内层，本地/远程都推荐） | 单独生成 32 个随机字节并使用标准 Base64 编码，作备份内层 XAES-256-GCM 加密，对所有备份归档生效（本地下载同样，不是仅远程），恢复时只上传密文；不设置则保持单层备份、恢复上传明文恢复包。产生内层备份后丢失该密钥则无法恢复。 |

**远程备份升级顺序**

1. 先备份 D1、文件存储和原有密钥。保留原 `JWT_SECRET`，添加 `BACKUP_SETTINGS_ENCRYPTION_KEY`。配置 Worker 运行时变量 `BACKUP_ALLOWED_HOSTS`，例如 `dav.example.com,vault.s3.example.com`。只填写可信的最终主机名，S3 虚拟主机模式要包含桶名。仅支持 HTTPS 443，不接受通配符、IP 或跳转，未配置时拒绝远程传输。更换主机需重新输入凭据。

   `BACKUP_ALLOWED_HOSTS` 一律配置为 `Secret`（与所有运行时变量相同；不要用控制台 `Text`，也不要写进明文 `[vars]`——配置校验器会拦截）。保存后，Cloudflare 控制台会隐藏白名单原文。Bitkey 中有权查看备份设置的管理员仍能看到已配置的备份地址。

2. 部署后由管理员打开备份设置，触发旧配置迁移。用下方只读查询确认已有配置返回 `3` 和 `1`，再测试备份与恢复。没有保存过配置时不返回记录。若配置无法解密，请先检查原密钥；备份设置没有恢复层，provider 凭据需手动重填（实例备份也不包含备份设置）。
3. 先完成一次备份导出或读取签名公钥（触发签名私钥的 v1→v2 重封装），确认迁移和恢复验证成功后再单独轮换 `JWT_SECRET`。妥善保管独立的配置密钥。旧 JWT 缺少新声明，客户端需刷新或重新登录，临时上传和下载链接需要重新生成。

备份恢复口令至少 16 位，且必须同时包含大写字母、小写字母、数字和特殊字符。恢复 V4 备份时还需要离线保存的备份签名公钥（`backup-signer-public.json`），详见[新手部署教程](./Bitkey-新手部署教程.md)的“从远程备份还原（本地解密）”一节。恢复 CLI 的 `keygen` 会拒绝覆盖输出目录中已存在的恢复文件（只有明确退役旧钥匙时才加 `--force-overwrite`），私钥文件与解密出的恢复包在 POSIX 系统上均以仅所有者可读写（`0600`）落盘；设了 `BACKUP_ENCRYPTION_KEY` 时 CLI 只解外层 ML-KEM-1024+P-384、产物带内层 `db.inner` 密文由服务端内存解内层，未设时产物是明文包；恢复包还原完成后必须立即删除。

```sql
SELECT json_extract(value, '$.version') AS settings_version,
       length(json_extract(value, '$.runtime.ciphertext')) > 0 AS has_runtime
FROM config WHERE key = 'backup.settings.v1';
```

主机名白名单不会固定实际连接的 IP。只允许 DNS 受信任的域名。需要校验并固定解析地址时，请使用具备该能力的受控出口代理。

已有明文两步验证字段会在首次 API 请求初始化数据库时迁移。缺少账户加密密钥时拒绝迁移，避免悄悄丢失凭据。已有 API key 自动转为哈希，启用功能后才可用于登录，不能再次读取。创建时只显示一次。修改主密码、相关两步验证设置或轮换 API key 会撤销旧 key 或会话。缺少安全戳或绝对期限的旧刷新会话需要重新登录。请分别保管这些密钥，随意更换账户加密密钥会使现有两步验证数据无法读取。

**个人 API key 可用于非交互式登录，登录时无需另输两步验证码。** 解锁密码库仍需主密码或其他解锁方式。凭据迁移只改变存储方式，如怀疑原凭据曾泄露，请更换受影响的凭据。

实例备份为 V4：`db.enc` 用你的 ML-KEM-1024 + P-384 混合恢复公钥加密（XAES-256-GCM 分块），并认证 `manifest.json`；`signature.json` 由实例的 ML-DSA-87 + SLH-DSA-SHA2-256f 双签密钥签署，服务端恢复时会双验。清单本身未加密，附件标识、大小和数量等元数据可见。附件保留客户端加密格式，包含附件时会在签名前写入归档。

Bitkey 自有密码面只用最高 NIST 类别：ML-KEM-1024（与 P-384 混合）+ ML-DSA-87，备份归档双签 ML-DSA-87 + SLH-DSA-SHA2-256f（两腿都必须验过；存量单签归档一律按降级拒绝，需重新做双签备份）。没有降级配置；备份签名声明其他算法一律拒绝。Bitwarden 官方客户端协议（RSA 账户密钥、COSE ML-DSA-44 账户签名）由客户端定义，是独立面。

旧的明文 `db.json` 备份不能直接导入此版本，未签名的归档也会被拒绝。升级前请保留原实例和可信备份，升级后生成 V4 备份并验证恢复。恢复需要离线保存的恢复私钥与签名公钥，两步验证数据会按目标实例的 `ACCOUNT_ENCRYPTION_KEY` 重新加密。

实例备份包含密码库条目、文件夹、附件及部分账户配置，**不包含 Sends、设备、刷新会话、API key、推送服务和全局 Yubico 凭据**。覆盖恢复会清除原实例中未包含的这些运行数据，Sends 应事先单独保留。恢复后的备份目的地需要管理员重新确认并启用计划。备份目的地只接受 HTTPS 且不跟随跳转。恢复前会检查账户数和附件配额。

在网页端信任、deactivate 或删除设备时，需要再次验证主密码并提供 step-up。未发送验证字段的第三方客户端可能无法完成这些操作。离线解锁由用户主动开启，浏览器中保留的加密副本仍允许离线猜测主密码，不能由服务器限流或 2FA 消除。

限流身份只接受 `CF-Connecting-IP`，生产 API 缺少此头会拒绝请求；其他部署环境必须由可信入口覆盖并提供该头。不要直接信任来自互联网的同名请求头。网站图标查询默认关闭（模板不带该变量，代码只在显式设为 `DISABLE_ICON_DOWNLOAD=0` 时才向第三方图标服务查询域名）；只有接受把保险库网站域名发给第三方图标服务时才设 `DISABLE_ICON_DOWNLOAD=0`。Wrangler 配置使用 `keep_vars = true` 保留控制台普通变量；密钥仍应保存为 Secret。

跨设备登录审批与旧 RSA Passkey 解锁已删除，不可开关恢复。网页版新建的直解锁凭据保存 PRF/XAES 直接封装 + ML-KEM-1024+P-384 混合封装；提交旧 RSA 包裹字段会被拒绝。旧 Passkey 用户可先用主密码登录，再到网页账户设置重新启用直接解锁。离线解锁设置不变。RSA 仅剩官方 Bitwarden 协议所需的账户密钥对字段。

## 备份恢复密钥

Backup V4 加密给 ML-KEM-1024 + P-384 混合接收方密钥。生成一次密钥对，把公钥导入 Bitkey，恢复文件离线保存。纯 ML-KEM 备份密钥与归档不接受。

**新手路径（管理员网页 UI）**：以管理员登录，打开**管理设置 → 备份中心 → 备份恢复密钥**，设置恢复通行短语（至少 16 字符，含大写、小写、数字和特殊字符）并生成密钥。全程在浏览器本地完成：私钥从不上传、只显示一次，必须下载并离线保存。然后在面板中重新选择刚下载的 `backup-private-<keyId前8位>.json` 文件并重输恢复通行短语（注册以这次回读校验为门禁，持有证明挑战由重选的文件回答），再输入主密码确认。没有粘贴公钥注册的路径。注册的公钥存在服务端 D1（`backup_public_keys`），不是 Cloudflare Secret，因此可在 UI 轮换与退役。已有恢复文件也可以在同一面板**导入注册**：浏览器在本地导出公钥并回答挑战，私钥不离开设备；只有公钥无法注册。退役激活密钥会先提示并关闭全部远程备份计划，已有备份仍可还原。

下方 CLI 是等效的高级路径，产出兼容的恢复文件格式。

**生成（仓库检出目录，PowerShell 或任何带 Node.js 的 shell）**：

先 `npm ci` 安装锁定版依赖，再用 `npx --no-install` 使用本地 `tsx`，避免从注册表拉取未锁定版本（Node.js 版本须符合 `engines`）：

```powershell
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
npx --no-install tsx scripts/bitkey-recovery.ts keygen --out-dir $HOME\BitkeyRecovery
```

系统会提示输入隐藏的通行短语（至少 16 字符，含大写、小写、数字和特殊字符），并写入：

- `backup-private.bitkey`：通行短语保护的恢复文件，仅所有者可读写（POSIX `0600`）。离线保存。任何人拿到此文件及其通行短语都能解密您的备份。`keygen` 拒绝覆盖输出目录中已存在的恢复文件；换一个新的 `--out-dir`，只有明确退役旧钥匙时才加 `--force-overwrite`。
- `backup-public.json`：公钥，仅供核对指纹——注册导入的是恢复文件，绝不粘贴公钥。
- `fingerprint.txt`：混合 key ID（对长度前缀的 ML-KEM-1024 与 P-384 公钥做 SHA-256）。

**注册**：在网页端打开管理设置 → 备份中心 → 备份恢复密钥 → 注册已有恢复密钥，选择 `$HOME\BitkeyRecovery\backup-private.bitkey`，输入其通行短语在本地验证，再输入主密码（开启 2FA 时加 step-up 验证码）确认。只有公钥无法注册，不要把 `backup-public.json` 粘贴到任何地方。同一时间只能有一个激活密钥；注册替代密钥前先退役旧密钥。

**验证副本**：

```powershell
npx --no-install tsx scripts/bitkey-recovery.ts verify --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey
```

**还原下载的 V4 归档（远程备份同理）**：

先导出备份签名公钥。每份新 V4 归档都由 ML-DSA-87 + SLH-DSA-SHA2-256f 双签，恢复 CLI 没有带两腿的固定签名公钥文件就拒绝解密（升级后重新导出一次；存量单签归档一律拒绝，需重新做双签备份）：

1. 在网页端打开**管理设置 → 备份中心 → 备份签名密钥**，导出签名公钥（`GET /api/admin/backup/signer-public-key`），并在同一面板点**固定刚导出的公钥**（或粘贴离线保存的 `backup-signer-public.json` 后点**固定签名公钥**），输入主密码（及 step-up 验证码）确认。把文件保存为 `$HOME\BitkeyRecovery\backup-signer-public.json`，连同 key ID 与恢复文件一起离线保存。
2. 使用首次配置备份时保存的那份，不要用还原当天从可能已失陷的服务器现下载的。

```powershell
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
npx --no-install tsx scripts/bitkey-recovery.ts decrypt --backup-file .\bitkey_backup_YYYYMMDD_HHMMSS_abcde.zip --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey --signer-key $HOME\BitkeyRecovery\backup-signer-public.json --out-dir .\restored
```

把生成的 `bitkey-restore-*.zip` 在管理设置 → 备份 → 还原备份处导入。服务端永远看不到恢复私钥。备份时设了 `BACKUP_ENCRYPTION_KEY` 的，CLI 只解外层 ML-KEM-1024+P-384，产物仍带内层 `db.inner` 密文，服务端在内存里解内层，明文全程不过网络；未设内层的，解密出的归档是明文保险库数据。两种情况 CLI 都以仅所有者可读写（POSIX `0600`）落盘，还原一完成必须立即删除。远程备份上传后会下载回读并校验哈希，通过后才清理旧备份；备份计划间隔为 1–720 小时：间隔 ≤24 小时时，在所选时区所选时间启动、按所选小时重复、每天从启动时间重置；间隔 >24 小时时按固定锚点日期起算的锚点网格重复（如 48 小时即隔天同一时间），不按天重置。

## 访问地址设置

Bitkey 默认使用 `workers_dev = false` 和 `preview_urls = false`。首次部署后，在 Worker 的 **Settings → Domains & Routes → Add → Custom Domain** 绑定自己的域名。没有自定义域名或其他路由时，部署成功也没有公开访问地址。

`npm run deploy` 先把 [wrangler.kv.toml](./wrangler.kv.toml) 复制为被 gitignore 的 `wrangler.deploy.toml`（复制前先删除已存在的 `wrangler.deploy.toml`，包括符号链接，绝不写穿链接；网页构建同样拒绝符号链接的 `webapp/public/` 条目或 `dist/`），`ensure-kv` 解析出的 KV 命名空间 ID 只写进该副本，部署读取的也是该副本（受跟踪模板不会被改动）；直接使用 `npx --no-install wrangler deploy` 时使用 [wrangler.toml](./wrangler.toml)。同一项设置须在**两份模板** `[build]` 之前同步修改——配置校验器会比较两份模板，不一致直接报错——有本地 `wrangler.my.toml` 时也同步改同一项，然后重新部署。

- 需要默认域名时，在两份模板（及 `wrangler.my.toml`，如有）中设置 `workers_dev = true`，各文件均保留 `preview_urls = false`。
- 支持版本预览地址的 Worker 可设置 `preview_urls = true`。当前 Bitkey 实现了 Durable Objects，Cloudflare 不为此类 Worker 生成版本地址。

详见[新手教程第 5.3 节](./Bitkey-新手部署教程.md#53-设置访问地址)。

## 要求只使用 TLS 1.3

先验证 Worker 自定义域名能登录和同步，再进入该域名所在站点的 **SSL/TLS → Edge Certificates**，启用 TLS 1.3 并将 **Minimum TLS Version** 设为 **TLS 1.3**。该设置覆盖整个 Zone 的代理域名，旧客户端将无法连接。请保持 `workers.dev` 和版本预览地址关闭，并检查其他生产入口。详见[新手教程第 5.6 节](./Bitkey-新手部署教程.md#56-在自定义域名上强制-tls-13)。

## 全实例资源配额

同一 D1 下的所有用户共用以下默认额度，原有的每用户限制仍然生效。部署 2.0 更新时保留原数据库、文件存储和密钥。

| 项目 | 全实例上限 |
| --- | --- |
| 账户总数 | 50 个，包含管理员和停用账户 |
| 附件和文件 Send 合计 | 768 MiB 且最多 3,000 个对象，每用户仍限 256 MiB 和 1,000 个对象 |
| 邀请注册（仅 `ENABLE_INVITES=1` 时，默认关闭） | 每天 20 次，首个管理员初始化单独处理 |
| 密码库条目、文件夹、Send 等常规写入 | 每天 1,000 次请求 |
| 附件和文件 Send 上传 | 每天合计 800 次 |
| 密码库批量导入 | 每天 100 次请求，文件夹和条目合计最多 5,000 项 |
| 管理员本地和远程备份恢复 | 每天合计 10 次 |

每日额度在 UTC 00:00（北京时间 08:00）重置。达到每日额度的 80% 和 100% 时，Worker 会记录 `Instance daily quota threshold` 警告。已预扣的请求即使后续失败也可能计入当日用量。超限会返回 `429` 和 `Retry-After`，批量导入在写入前检查整批额度。读取、同步下载和删除不占常规写入额度。

以上每日额度按 D1 免费版定额（每天 100,000 行写；D1 把索引行也计入行写，一条导入条目约 11 行写、一次常规创建约 18 行写）。正常单人使用不超免费版。大库导入走 Web Vault 分片（每片至多 1,000 条）：每天至多落库 5,000 条，次日重跑同一导入可跨天续传——已落库的条目重放不再扣每日导入额度。官方客户端把一次导入作为单个请求发送，单次超过 5,000 条会被整批拒绝；这么大的库请改走 Web Vault 分片导入。（库容量不变：保险库仍可容纳至多 20,000 条 cipher。）整库恢复、批量删除与恶意请求洪水不在免费额度保证内：万一触顶 D1 当日行写上限，当天剩余时间写入报错，UTC 00:00（北京时间 08:00）恢复。

文件在创建元数据时预留容量，删除对应记录后释放。升级时超额的已有数据会保留，清理后可继续新增。应用按元数据和请求计量，Cloudflare 的实际存储、D1 行读写、流量和费用还需单独监控。默认值见 [limits.ts](./src/config/limits.ts)。账户和文件总量限制也写入了 D1 触发器，修改这些限制时需要同步更新数据库迁移和已有触发器。

## 客户端兼容性

以下结果记录于移除公开设备查询和提高文件 KDF 下限之前。本次变更后尚未重新实测官方客户端。

| 客户端 | 已验证功能 | 验证方式 |
|---|---|---|
| Bitkey 网页密码库 | 登录、打开密码库 | 自托管实例实测 |
| Bitwarden Chrome 扩展 | 登录成功 | 自托管实例实测 |
| Bitwarden Firefox 扩展 | 登录成功 | 自托管实例实测 |
| Bitwarden CLI `2026.11.2` | 新注册及补签账户均可登录、同步、解密并读取测试条目。新账户还验证了密码保护 JSON 的 CLI 自导自入、与网页端双向导入及同步后读取登录项 | 本地集成测试 |

在客户端选择**自托管**，填写 Bitkey 的 HTTPS 根地址。已有 2.0 账户首次补签时，请在隐私窗口用邮箱和主密码登录新版网页，再登录客户端。仅解锁已有会话不会触发补签。详见[新手教程第 6.2 节](./Bitkey-新手部署教程.md#62-方式二bitwarden-客户端连接自建服务)。

Android、iOS 和桌面端尚待实测。浏览器扩展的双向编辑同步、自动填充、离线解锁及附件读写也需分别验证。

---

## 可视化快速部署

本节可独立完成首次部署；[新手教程](./Bitkey-新手部署教程.md)是同一步骤的详细版。

**CI 说明**：本仓库的 GitHub Actions 只是门禁（不持有 Cloudflare 凭据、永不部署，见 `.github/CI.md`）。Cloudflare Workers Builds 在推送生产分支时自动部署、不等 CI，因此推送或同步 fork 前先确认该提交 CI 全绿。

1. Fork [Bitkey 仓库](https://github.com/linuxbt/bitkey)到自己的 GitHub 账号（Cloudflare 看不到仓库时改名，见常见问题）。
2. 进入 [Cloudflare Workers & Pages](https://dash.cloudflare.com/?to=/:account/workers-and-pages/create)，选择 Continue with GitHub 并选择你的仓库。项目名用 `bitkey`；如出现资源选择，D1 创建/选择 `bitkey-db`，KV 创建/选择 `bitkey`。不需要 R2。
3. 构建命令填 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`，部署命令填 `npm run deploy`（默认 KV；`npm run deploy:kv` 等效），根目录 `/`，生产分支 `main`，并设置构建变量 `SKIP_DEPENDENCY_INSTALL=1`，避免 Workers Builds 在 lockfile/registry 校验之前自动安装依赖。若向导在首次安装时不提供构建变量入口，首次安装/部署完成后立刻到 **Settings → Builds** 补设 `SKIP_DEPENDENCY_INSTALL=1`（并核对构建命令），**务必在同步或推送任何更新之前先设好**。先部署一次，让 Worker 存在。注意 cron 触发器首次部署即生效；Secret 设置完成（无 dummy 值、`JWT_SECRET` 足够强）且首管理员注册完成之前，定时备份/清理都是 no-op，但注册前仍须核对绑定（第 6 步），并尽快走完第 4–7 步。
4. 打开 Worker → **Settings → Variables and Secrets**，添加以下**运行时 Secret**（类型选 **Secret**，不是构建变量；各自独立生成、不要复用主密码、离线备份）。不用远程备份只需下面标**必需**的（加上第 3 步的构建变量 `SKIP_DEPENDENCY_INSTALL=1`；`ADMIN_SETUP_KEY` 注册后删除，剩 4 个）；标**仅远程备份需要**的 3 个只在用远程（WebDAV/S3）备份时才加：
   - **必需：**`JWT_SECRET`——至少 32 字符的强随机字符串（建议 64 位十六进制）。
   - **必需：**`ACCOUNT_ENCRYPTION_KEY`——32 个随机字节的标准 Base64（44 字符，末尾 `=`）。
   - **仅远程备份需要：**`BACKUP_SETTINGS_ENCRYPTION_KEY`——只在用远程备份时才需要；另一个独立的 32 字节标准 Base64 值，保存 WebDAV/S3 备份设置前必需。不用远程备份就不要设置。
   - **备份内层（本地/远程都推荐）：**`BACKUP_ENCRYPTION_KEY`——另一个独立的 32 字节标准 Base64 值；备份内层 XAES-256-GCM 加密，对所有备份归档生效（本地下载同样，不是仅远程），恢复只上传密文（不设置保持单层、恢复上传明文恢复包）。产生内层备份后丢失则无法恢复。
   - **必需（临时）：**`ADMIN_SETUP_KEY`——您自选的一次性首管理员密钥（强随机字符串；类型选 **Secret**，不要选 Text）；注册后删除。
   - **必需：**`WEBAUTHN_RP_ID`——填域名的裸主机名（不带协议），Web Vault Passkey 必需；备选 `WEBAUTHN_ALLOWED_ORIGINS` 填 `https://<您的域名>`（不带尾部 `/`）；二选一或都设都可以，都设时允许来源取两者并集。
   - **仅远程备份需要：**`BACKUP_ALLOWED_HOSTS`——逗号分隔的可信最终主机名（类型选 **Secret**）。
   如控制台提示，应用/部署该配置。
5. 给 Worker 一个地址：**Settings → Domains & Routes → Add → Custom Domain** 绑定自定义域名，或在两份 Wrangler 模板（`wrangler.kv.toml` 与 `wrangler.toml`，有 `wrangler.my.toml` 时同步改同一项）中设 `workers_dev = true` 后重新部署（见[访问地址设置](#访问地址设置)）。两者都没有时，部署成功也没有公开地址。
6. 核对 **Bindings**：`DB` → D1 `bitkey-db`，`ATTACHMENTS_KV` → KV `bitkey`（Durable Objects 与 `ASSETS` 来自配置）。然后在本地被 gitignore 的 `wrangler.my.toml` 中固定 D1/KV 的 ID（见下方 CLI 部署说明）。
7. 打开 HTTPS 地址，用 `ADMIN_SETUP_KEY` 注册首位管理员，登录后创建、保存并重新打开一个测试条目。启用 2FA 并保存恢复码。
8. 放入真实数据或启用备份计划前：**管理设置 → 备份中心 → 备份恢复密钥**生成恢复密钥、下载私钥文件离线保存、注册公钥。跑一次备份后，在**备份签名密钥**导出签名公钥、离线保存并点**固定刚导出的公钥**。依赖备份前先在**隔离实例**（独立 Worker/D1/存储/Secret，绝不共用生产绑定）演练一次解密还原——把演练归档恢复回生产会清掉刚建的信任锚（恢复公钥、pinned 签名公钥、目的地凭据），若已发生须重新注册/重新 pin/重填并核对一次新备份（见[备份恢复密钥](#备份恢复密钥)）。

- 页面提示缺少 `JWT_SECRET` 时，多半是加成了构建变量；运行时 Secret 在 **Workers → Settings → Variables and Secrets**。Secret 跨部署保留；两份 Wrangler 模板都设了 `keep_vars = true`，控制台普通明文变量同样会保留；但仍请一律设为 Secret（类型选 **Secret**，不要选 Text），避免在控制台明文可见。
- 如需隐藏 Web Vault，在 Workers 的“设置 → 变量和机密”中添加 Secret（不要用文本变量）`HIDE_WEB_VAULT`，值设为 `1`。启用后服务器前端页面和静态资源返回 `404`，Bitwarden 客户端所需的登录、同步、附件、图标、通知等接口及官方客户端 Passkey connector 仍可用；已安装的 PWA service worker 会被自毁 worker 退役，清缓存并把客户端刷新到 404。删除该变量（或改为 `0`/`false`）即可恢复；其他非空值会 fail-closed 并保持隐藏。
- 分享新实例地址前先完成首管理员初始化：谁先用 `ADMIN_SETUP_KEY` 注册谁就是管理员，之后只要还有账户存在注册就保持关闭。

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
  因为删除 Worker 或重新部署并不会自动删除已经创建的持久化数据。D1 数据库和 KV 命名空间中的用户、邀请码及相关配置仍然存在，因此重新部署后仍会读取原来的数据。邀请注册本身默认关闭（构建时 `ENABLE_INVITES=1` 才开启）；关闭时后续注册返回 403，开启时需要管理员发放的邀请码。  
  如果希望完全重新开始，需要同时删除对应的 **D1 数据库和 KV 命名空间**。

- **我配置了 `JWT_SECRET`，为什么页面仍然提示缺少？**  
  请将 `JWT_SECRET` 配置在 Cloudflare Workers 的 **Settings → Variables and Secrets** 中，并确保它属于 **Runtime variables and secrets**，而不是 **Build variables**。  
  Build 阶段的变量只在项目构建过程中可用，Worker 实际运行时无法通过运行时环境读取，因此即使构建能够正常完成，页面仍可能提示 `JWT_SECRET` 缺失。

- **为什么升级或重新部署后，`JWT_SECRET` 好像消失了？**  
  建议将 `JWT_SECRET` 配置为 **Secret**，而不是普通的明文变量。`JWT_SECRET` 属于敏感的运行时凭据，也不应该出现在代码仓库中。  
  如果部署流程会重新生成或覆盖 Worker 的变量配置，普通变量可能受到影响；使用 Secret 更适合保存这类需要在多次部署之间持续存在的敏感配置。重新部署后如果仍提示缺失，请检查当前 Worker 的 **Variables and Secrets** 中是否仍存在该 Secret。

---

## 更新方法：

- 先确认要部署的提交在 GitHub Actions CI 全绿（CodeQL/Semgrep/Scorecard 门禁、`npm run i18n:validate`、测试、Worker 打包 dry-run；阈值见 `.github/CI.md`）。CI 永不部署，合并到 main 本身也不部署——但 Cloudflare Workers Builds 推送生产分支即自动部署、不等 CI，先推后查等于绕过门禁。定时 CI 变红须在下次部署前处理。
- 手动：打开你 Fork 的 GitHub 仓库，看到顶部同步提示后先审查差异，再点击 `Sync fork` ➜ `Update branch`。保留本地 `wrangler.my.toml` 及其固定的资源 ID（它被 gitignore，同步 fork 不会动它）与 R2 配置。
- 部署后核对绑定、登录、同步与附件上传；CI 全绿不证明您账号的绑定或密钥正确。
- 回滚：只回滚代码（Cloudflare 版本回滚或 Git 撤销）不会撤销数据/schema 变更——回滚涉及数据、绑定或 Secret 的更新前，先看[教程 8.4 回滚矩阵](./Bitkey-新手部署教程.md#84-回滚矩阵现行行为)。
- 行为须知：KV 与 R2 双绑时写 R2、读回退 KV、删两边——对象复制到 R2 并核对无误前保留 KV 绑定，否则旧附件成孤儿；配置漂移检测允许这种双绑（只打印迁移警告、不中止 `deploy:local`）。R2 绑定、`workers_dev`、`preview_urls` 等结构项改动须同步本地 `wrangler.my.toml`，`deploy:local`/`dev:local` 对漂移、文件缺失、或 `database_id`/KV `id` 未固定/仍是占位符直接报错中止。cron 首次部署即生效，但 Secret 设置与管理员初始化完成前定时工作是 no-op。主密码正确后二步验证失败会写审计（采样、不记 token 材料），恢复码剥掉全部因子写 security 级审计，已签名账户密钥对只能与新 account signatures 成套轮换并清掉受信设备/Passkey PRF 的旧包裹。远程备份解压超过 64 MiB 时附件字节存目的地外部 blob（归档不自包含，须从同一目的地恢复），本地导出超限报错；批量移动/归档/软删除、文本 Send 覆写/延后超过 20 次/小时须在 Web Vault 做 step-up。Deep360：外部附件归档可在导入时选 blob 目的地恢复（服务器拉取并校验哈希）或用 CLI 合并（`--external-blobs-dir`）；旧签名 pin 须重新 pin；每用户行数上限（20000/2000/2000）与派生用量计数生效；离线解锁到期绑定在加密 profile 内（绑定前记录须联网登录一次），离线快照带完整性链，reprompt 条目排除在密码健康/重复检测之外，放宽自动锁须主密码证明且不重置空闲计时。Deep480：signer/恢复公钥行带 MAC 认证（升级后须重新注册恢复钥匙一次，此前备份 fail-closed），归档注册表可从目的地重建，外部 blob 验哈希，分块导入保留文件夹，离线快照 MAC 恒带钥匙，临时表硬上限保护尝试预算，lockfile 边绑定 registry 元数据，Web Vault pin 账号签名锚点，pending 文件 Send 不消耗访问计数，push relay 凭据原子写入并自愈。详见[新手部署教程第 12 节](./Bitkey-新手部署教程.md#12-日常使用建议)。

## CLI 部署

前置条件：Node.js 版本符合 `package.json` 的 `engines`、一个 Cloudflare 账号、已克隆本仓库。`npm run deploy` 部署前只跑本地 lockfile/域名校验（几秒）；`npm ci`、双 tsc（服务端 + webapp）、全测试与 registry 联网校验在 GitHub Actions CI 里跑，CI 红的提交不要部署。`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`BACKUP_SETTINGS_ENCRYPTION_KEY`、`BACKUP_ENCRYPTION_KEY`、`ADMIN_SETUP_KEY` 任一为已知 dummy/占位值时全站返回 `500` 且 cron 全部跳过（含定时备份）；`JWT_SECRET` 缺失/太弱或首管理员初始化未完成时 cron 同样是 no-op，尽管触发器首次部署就已生效。务必生成真随机密钥，注册后删除 `ADMIN_SETUP_KEY`，不要留占位。以下顺序可独立完成首次部署；Secret 用 Wrangler 设置，敏感值不进仓库。

```powershell
git clone https://github.com/linuxbt/bitkey.git
cd bitkey
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
npx --no-install wrangler login

# 首次部署（默认 KV；创建/复用 D1 bitkey-db 与 KV bitkey）。
# workers_dev/preview_urls 默认 false：之后在控制台绑定自定义域名，
# 或在 wrangler.kv.toml 与 wrangler.toml 两份模板中都设 workers_dev = true
#（有 wrangler.my.toml 时同步改同一项）；校验器会比较两份模板。
npm run deploy
```

然后设置运行时 Secret（每条命令会提示输入值；各自独立生成并离线备份）。`JWT_SECRET` 为至少 32 字符的强随机字符串；下面各加密密钥均为 32 个随机字节的标准 Base64（44 字符，末尾 `=`）：

```powershell
npx --no-install wrangler secret put JWT_SECRET -c wrangler.kv.toml
npx --no-install wrangler secret put ACCOUNT_ENCRYPTION_KEY -c wrangler.kv.toml
# 仅远程备份需要；保存 WebDAV/S3 备份设置前必需：
npx --no-install wrangler secret put BACKUP_SETTINGS_ENCRYPTION_KEY -c wrangler.kv.toml
# 可选、本地/远程备份都推荐；备份内层加密，产生内层备份后长期保留：
npx --no-install wrangler secret put BACKUP_ENCRYPTION_KEY -c wrangler.kv.toml
# 自选的一次性首管理员密钥；注册后删除：
npx --no-install wrangler secret put ADMIN_SETUP_KEY -c wrangler.kv.toml
# Web Vault Passkey：WEBAUTHN_RP_ID 填裸主机名；或改设
# WEBAUTHN_ALLOWED_ORIGINS=https://<您的域名>（二选一或都设）：
npx --no-install wrangler secret put WEBAUTHN_RP_ID -c wrangler.kv.toml
# 仅远程备份需要：逗号分隔的可信最终主机名：
npx --no-install wrangler secret put BACKUP_ALLOWED_HOSTS -c wrangler.kv.toml
```

重新部署（`npm run deploy`），在控制台核对绑定与地址，用 `ADMIN_SETUP_KEY` 注册首位管理员，然后在启用备份计划前于管理 UI 创建/注册备份恢复密钥并固定签名公钥（见[备份恢复密钥](#备份恢复密钥)）。可选功能开关在运行 `npm run deploy` 的终端里把 `ENABLE_API_KEY` / `ENABLE_SEND` / `ENABLE_INVITES` 设为 `1`（见[可选功能开关](#可选功能开关)）；直接 `wrangler deploy` 会跳过开关处理。

```powershell
# 等效的显式 KV 命令
npm run deploy:kv
```

### 本地开发

本地开发通过 Wrangler 以模拟 D1/KV 运行 Worker，不需要 Cloudflare 账号。密钥来自被 gitignore 的 `.dev.vars` 文件（生产环境用 Cloudflare Secret，绝不要把生产值抄进来）：

```powershell
node scripts/validate-supply-chain.mjs --lockfile
node scripts/validate-supply-chain.mjs --lockfile-registry
npm ci --legacy-peer-deps
Copy-Item .dev.vars.example .dev.vars   # POSIX: cp .dev.vars.example .dev.vars
# 编辑 .dev.vars：把每个 dummy 值换成本地一次性值。
npm run dev:kv
```

然后打开 `https://localhost:8787`（dev 脚本带 `--local-protocol https`，因为 Worker 拒绝明文 HTTP；对 localhost 的自签名证书警告选择继续访问），用 `.dev.vars` 里的 `ADMIN_SETUP_KEY` 注册首位管理员并登录。`npm run dev` 是对 `wrangler.toml` 的等效命令；`npm run dev:local` 使用被 gitignore 的 `wrangler.my.toml`（见下方固定 ID 说明）。功能开关与部署相同，例如 `$env:ENABLE_SEND = '1'; npm run dev:kv`（邀请注册同样需要 `ENABLE_INVITES=1`，默认关闭）。本地开发用 Web Vault Passkey 时，`.dev.vars` 须带确切的开发来源：`WEBAUTHN_ALLOWED_ORIGINS=https://localhost:8787`（不带尾部斜杠；仓库的 `.dev.vars.example` 已包含）——生产域名的值与 localhost 不匹配，Passkey 仪式会失败。

> **首次部署成功后必做（本地部署强制）：** 在**本地、被 gitignore 的**配置中固定真实的 `database_id` 和 KV 命名空间 `id`——任一 ID 缺失或仍是占位符时 `deploy:local`/`dev:local` 直接报错中止————把 `wrangler.kv.toml` 复制为 `wrangler.my.toml`，在其中填好占位 ID 行，用 `npm run deploy:local` 部署。生产 ID 不应被迫写进受跟踪模板或公开 fork。未固定前资源按名称解析：改 Worker 名会新建一个空 KV 命名空间（附件看起来全丢了），同一账号里用默认名部署的第二实例会悄悄连上生产数据库和生产 KV。第二实例必须有独立的 Worker 名、`database_name`/`database_id`、KV `id`、运行时密钥与恢复密钥，绝不能把固定好的生产 ID（或 `wrangler.my.toml`）抄过去。Git 集成（Workers Builds）部署无法 pin ID——供应链校验器拒绝受跟踪模板里固定的生产 ID，私有 fork 也不行——只能按名称解析资源；改名或第二实例时改用本地 `npm run deploy:local` 部署，或明确接受按名称解析的风险。详见[新手部署教程第 9 节](./Bitkey-新手部署教程.md#9-固定资源-id必做改名与第二实例)。

---

## 开源协议

LGPL-3.0 License

---

## 致谢

- `shuaiplus/NodeWarden` - 上游项目、原始实现及贡献者
- [Bitwarden](https://bitwarden.com/) - 原始设计与客户端
- [Vaultwarden](https://github.com/dani-garcia/vaultwarden) - 服务端实现参考
- [Cloudflare Workers](https://workers.cloudflare.com/) - 无服务器平台

---

## 贡献者

<a href="https://github.com/linuxbt/bitkey/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=linuxbt/bitkey" alt="Bitkey 贡献者" />
</a>

## Star History

<a href="https://www.star-history.com/?repos=linuxbt%2Fbitkey&type=timeline&legend=top-left">
 <picture>
   <source media="(prefers-color-scheme: dark)" srcset="https://api.star-history.com/chart?repos=linuxbt/bitkey&type=timeline&theme=dark&legend=top-left" />
   <img alt="Bitkey Star 历史趋势" src="https://api.star-history.com/chart?repos=linuxbt/bitkey&type=timeline&legend=top-left" />
 </picture>
</a>

user key 轮换：设置 → 主密码 →「轮换保险库加密钥匙」（仅紧急止血）
在客户端用新 user key 全量重加密，经
`POST /api/accounts/key-management/rotate-user-key` 原子提交。
全部 session 撤销，设备/Passkey 包裹清除，旧备份须删除重做。
