# Bitkey 新手部署与使用教程

> 适用于 linuxbt/bitkey 2.1（最新已发布版本），按 2026 年 12 月 15 日的项目配置编写；标注处含未发布的 2.2.0 默认分支行为说明。2.2 尚未发布、未打 tag；未发布变更见 [CHANGELOG.md](./CHANGELOG.md)。
> 默认使用 **Cloudflare Workers + D1 + KV**，不需要为附件存储开通 R2。
> Cloudflare 页面名称可能变化；请按本文中的英文选项名称寻找对应入口。

[English guide](./Bitkey-Beginners-Guide.md) | [README 与 2.1 更新记录](./README_ZH.md#版本更新记录)

## 1. 先了解自己要选什么

Bitkey 是可以自行部署的密码管理服务。网页密码库使用 Argon2id 和 XAES-256-GCM。浏览器扩展和 CLI 的历史测试结果见[客户端兼容性](./README_ZH.md#客户端兼容性)。

新建实例或从 2.0 之前的版本切换时，请使用全新的 D1 和空的 KV 或 R2。旧账户和旧密文不会自动迁移。**已有 2.0 实例更新到 2.1 时，保留原数据库、文件存储和长期 Secret（不用远程备份为两把长期 Secret：`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`；用远程备份再加两把：`BACKUP_SETTINGS_ENCRYPTION_KEY` 在保存远程备份设置前必需，`BACKUP_ENCRYPTION_KEY` 为推荐的备份内层加密、产生内层备份后长期保留）。**新的 Passkey 数据库字段会自动添加，不需要手动 SQL 或重建账户。

本文说明两种附件存储方式：

| 项目 | 默认方案：KV | 可选方案：R2 |
|---|---|---|
| 适合谁 | 日常保存密码、少量小附件的新手 | 附件较多、需要存储更大文件的用户 |
| 是否开通 R2 | 不需要 | 需要，按 Cloudflare 提示完成订阅及付款方式设置 |
| 附件与文件 Send | 存在 KV 中 | 存在 R2 中 |
| 密码条目、账户等数据 | 仍保存在 D1 中 | 仍保存在 D1 中 |
| 文件大小 | KV 单个值最高 25 MiB；文件加密等开销也占空间，请留余量 | 项目默认附件/Send 文件上限为 100 MiB，还受上传路径和平台限制 |
| 默认部署命令 | npm run deploy | 按第 7 节修改配置后，仍可用 npm run deploy |

**建议第一次部署先选 KV，完成登录与同步验证再使用。**

个人和团队部署都自动启用[全实例资源配额](./README_ZH.md#全实例资源配额)，无需增加变量。同一 D1 最多 50 个账户，附件与文件 Send 合计最多 768 MiB、3,000 个对象，每个账户最多 256 MiB、1,000 个对象。常规写入每天至多 1,000 次、批量导入每天至多 100 次请求且文件夹与条目合计至多 5,000 项，文件上传、注册和恢复也分别按日限额，每天北京时间 08:00（UTC 00:00）重置。收到 `429` 时请按 `Retry-After` 提示等待。文件容量不足时，先删除不需要的附件或文件 Send。

KV 和 R2 都不是无限免费。KV 免费计划目前有每天 100,000 次读取、1,000 次写入和 1 GB 存储等额度；Workers、D1 也有各自额度。大量导入、附件或备份操作可能增加消耗。额度与价格以 Cloudflare 官方页面为准。

免费版对照表（Cloudflare 额度会变，以官方链接为准）。应用每日配额按 D1 免费版每天 100,000 行写定额（D1 把索引行也计入行写：一条导入条目约 11 行写、一次常规创建约 18 行写，以上额度全部用满约 78,000 行写，留余量给限流、定时任务与审计），正常单人使用不超免费版。大库导入走 Web Vault 分片（每片至多 1,000 条），每天至多落库 5,000 条、次日重跑同一导入跨天续传，已落库条目重放不再扣每日导入额度；官方客户端单次导入超过 5,000 条会被整批拒绝，须改走 Web Vault 分片（库容量不变，仍可容纳至多 20,000 条 cipher）。整库恢复、批量删除与恶意请求洪水不在免费额度保证内：万一触顶 D1 当日行写上限，当天剩余时间写入报错，UTC 午夜（北京时间 08:00）恢复。

| 服务 | 免费版额度（参考） | 本应用消耗 |
|---|---|---|
| Workers | 每天 100,000 请求、每请求 10 ms CPU | 每个 API 调用与 cron；重加密走 Durable Object |
| Durable Objects | 每天 100,000 请求、每请求 30 秒 CPU | 备份签名/传输与恢复 promotion |
| D1 | 每天读 500 万行、写 10 万行、5 GB 存储 | 保险库数据、限流预算、审计日志 |
| KV | 每天读 100,000、写 1,000、1 GB 存储、单值 25 MiB | 附件/Send 文件 blob（默认存储） |
| Cron 触发器 | 含在免费版；模板每 5 分钟一轮 | 定时备份、清理、维护清扫 |

## 2. 部署前准备

**先选好访问地址。** Bitkey 默认关闭 `workers.dev` 和版本预览地址。已有域名的用户可以在首次部署后绑定自定义域名。没有域名的用户可按[第 5.3 节](#53-设置访问地址)开启 `workers.dev`。如果现有实例只通过 `workers.dev` 访问，请在更新前确认新域名可用，或在本次部署中保留 `workers_dev = true`。

准备好：

1. 一个 GitHub 账号。
2. 一个 Cloudflare 账号。
3. 一个浏览器。
4. 一份用于保存部署信息的安全记录，记录 Worker 名称、资源 ID、网址，长期 Secret（不用远程备份为两把长期 Secret：`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`；用远程备份再加 `BACKUP_SETTINGS_ENCRYPTION_KEY` 与 `BACKUP_ENCRYPTION_KEY`）、您的离线备份恢复文件，以及您为首次注册自行设定的一次性 `ADMIN_SETUP_KEY`。

默认 KV 路线主要在网页操作，不需要先安装 Git、Node.js，也不用上传 node_modules。

### 2.1 本文使用的名称

| 项目 | 默认名称/值 | 含义 |
|---|---|---|
| Worker | bitkey | 网站对应的运行服务 |
| D1 数据库 | bitkey-db | 保存账户、密码条目等数据 |
| KV 命名空间 | bitkey | 保存附件和文件 Send |
| KV 绑定名 | ATTACHMENTS_KV | 程序读取 KV 的固定名称 |
| D1 绑定名 | DB | 程序读取数据库的固定名称 |
| 可选 R2 存储桶 | bitkey-attachments | 选择 R2 时使用 |
| R2 绑定名 | ATTACHMENTS | 程序读取 R2 的固定名称 |

**资源名称和绑定名是两回事。** 新手建议直接使用默认名称；DB、ATTACHMENTS_KV、ATTACHMENTS 这些绑定名不能随意改。

Cloudflare 项目名应与 Wrangler 配置里的 name 一致。若改 Worker 名称，请同步修改仓库根目录的 wrangler.toml 和 wrangler.kv.toml，并检查相应资源名。

## 3. 入口一：使用“一键部署”

1. 打开项目仓库：<https://github.com/linuxbt/bitkey>。
2. 点击 README 顶部的“一键部署”或“Deploy to Cloudflare”。
3. 登录 Cloudflare，按向导授权 GitHub，选择代码保存的位置。
4. 如果向导提供创建自己仓库的选项，建议创建到自己的 GitHub 账号下。
5. 项目名使用 bitkey。
6. 如出现资源选择，D1 创建/选择 bitkey-db；KV 创建/选择 bitkey。
7. 本文默认 KV 路线不需要选择 R2。如果页面仍强制要求 R2，请核对是否导入了当前 Bitkey 仓库，而不是旧版本或原 NodeWarden 模板。
8. 构建配置按下面填写，然后部署。

| 选项 | 填写内容 |
|---|---|
| Build command（构建命令） | node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci |
| Build variable（构建变量） | SKIP_DEPENDENCY_INSTALL=1 |
| Deploy command（部署命令） | npm run deploy |
| Root directory（根目录） | / |
| Production branch（生产分支） | main |
| Enable Preview builds（预览构建） | 新手先关闭 |
| Protect with Cloudflare Access | 普通客户端接入场景先关闭，避免额外登录页面挡住 API |

**构建变量 `SKIP_DEPENDENCY_INSTALL=1` 必须设置**，这样 Workers Builds 不会在构建命令运行前先自动安装依赖：上面的构建命令先做 lockfile 本地校验与 registry 校验，通过后才 `npm ci`，最后 `npm run build:ci`。若一键部署向导在首次安装时不提供构建变量入口，首次安装/部署完成后立刻到 **Settings → Builds** 补设 `SKIP_DEPENDENCY_INSTALL=1`（并核对构建命令为上表内容），**务必在同步或推送任何更新之前先设好**。

**注意部署命令：** Cloudflare 页面可能默认显示 npx wrangler deploy。这与 npm run deploy 不同。为了执行项目自带的 KV 查找/创建脚本，请手动改为 **npm run deploy**。

当前项目中 npm run deploy 会执行 npm run deploy:kv，因此填写这两个命令都能走 KV 路线。

向导未显示全部配置时，创建后到 Worker → Settings → Builds 检查。构建成功后，继续第 5 节配置运行时密钥。

**CI 门禁与自动部署的区别**：本仓库的 GitHub Actions 只是门禁——不持有 Cloudflare 凭据、永不部署（见 `.github/CI.md`）。Cloudflare Workers Builds 则在每次推送生产分支时自动部署、不等 CI。推送、同步 fork 或接受上游更新前，先确认该提交 CI 全绿；CI 变红意味着该提交还不能部署。

> “一键部署”表示有引导入口，不表示免除账号授权、资源选择或密钥配置。

个人 API key 和 Send 默认关闭。需要其中任一功能时，请参阅[第 4.4 节](#44-可选功能开关)。

## 4. 入口二：连接自己 GitHub 账号下的仓库

这条路线更方便自己保留修改、查看提交和持续更新。与上一节二选一，不用重复创建 Worker。

### 4.1 Fork 项目

1. 打开 <https://github.com/linuxbt/bitkey>。
2. 点击右上角 Fork。
3. Owner 选择自己的 GitHub 账号，创建仓库。
4. 后续 Cloudflare 连接自己的这个仓库。

### 4.2 在 Cloudflare 创建并连接

1. Cloudflare → Workers & Pages → Create application（创建应用）。
2. 选择创建 Worker，并通过 GitHub 导入仓库；不要创建 Pages 项目。
3. 按提示安装/授权 Cloudflare 的 GitHub 应用。
4. 在仓库授权范围中允许访问刚 Fork 的仓库。
5. 选中仓库，使用第 3 节的构建配置。
6. 创建/选择 D1、KV 资源并部署。

如果仓库列表为空，先检查 GitHub 应用是否被允许访问该仓库，而不是反复创建项目。

### 4.3 已经有 Worker，如何连接仓库

1. Workers & Pages → 现有 bitkey → Settings → Builds。
2. 在 Git repository 区域点击 Connect，选择自己的仓库。
3. Production branch 选择 main。
4. **Disable builds 保持关闭**，意思是不要禁用构建。
5. Build command 填 node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci，并添加构建变量 SKIP_DEPENDENCY_INSTALL=1，避免依赖在构建命令的 lockfile/registry 校验之前被自动安装。
6. Deploy command 填 npm run deploy。
7. Root directory 填 /。
8. 保存配置。

如果顶部出现 This project is disconnected from your Git account，说明授权连接存在问题。点击 Manage 检查 GitHub 应用及仓库权限，按提示恢复连接。保留原来的 Worker、D1 和 KV，不必删掉重建。

### 4.4 可选功能开关

两种部署方式都适用。无需个人 API key、Send 或邀请注册时，将对应变量留空即可。普通登录、密码库同步和附件功能照常使用。

| 构建变量名 | 值 | 启用的功能 |
|---|---|---|
| `ENABLE_API_KEY` | `1` | 个人 API key 设置、创建、轮换和 CLI 的 `client_credentials` 登录。此登录方式无需单独输入两步验证码。 |
| `ENABLE_SEND` | `1` | 文本和文件 Send、公开分享链接、Send 同步。 |
| `ENABLE_INVITES` | `1` | 邀请码注册。默认关闭；首位管理员仍通过预配置的 `ADMIN_SETUP_KEY` 创建。 |

1. 打开 **Workers & Pages → 你的 Worker → Settings → Builds**，按需添加**构建变量**，名称和值分开填写。仅在 Worker 运行时的 Variables and Secrets 中添加同名变量不会生效。这三个功能构建变量加上第 3 节的 `SKIP_DEPENDENCY_INSTALL=1`，是全套配置里唯一的明文变量：5.1 节的所有运行时变量一律用 Secret。
2. 构建命令保持 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`（且 `SKIP_DEPENDENCY_INSTALL=1` 已设置），部署命令保持 `npm run deploy`。保存后，触发一次新的生产构建和部署。直接运行 `wrangler deploy` 会跳过项目的 Worker 开关处理。
3. 刷新网页密码库，按启用的功能检查账户设置中的密钥选项卡或导航栏中的 Send 入口。

本地 PowerShell 部署可参照下面的例子，仅开启 Send（邀请注册保持默认关闭）。如需同时开启个人 API key，将第一行的值改为 `1`；如需邀请注册，将 `ENABLE_INVITES` 改为 `1`。

```powershell
$env:ENABLE_API_KEY = '0'
$env:ENABLE_SEND = '1'
$env:ENABLE_INVITES = '0'
npm run deploy
```

只有值为 `1` 时才会开启。要重新关闭，请删除对应变量或设为 `0`，再重新构建并部署。构建时会严格校验这三个开关只能是 `1`、`0` 或未设置，填 `true` 等其他值会直接构建失败（不会静默关闭）。关闭 Send 后，公开链接无法访问，`/api/sends` 返回 404，同步返回空的 Send 列表。关闭个人 API key 后，已有密钥无法用于新登录。关闭操作保留已存储的数据和已登录的会话，重新开启后仍有效的密钥和链接可能恢复可用。

## 5. 配置运行时密钥并完成首次登录

**顺序很重要——cron 触发器在首次部署时就已生效。** 模板的 `*/5 * * * *` 定时任务在 Worker 存在的那一刻就开始运行，此时你可能还没设置 Secret、没核对绑定、没注册管理员。因此定时工作（定时备份、回收站/过期 Send 清理、维护上限清扫、孤儿 blob 清理）在 Worker 内有闸门：任一服务器密钥为 dummy/占位值、`JWT_SECRET` 未设置或太弱、数据库未初始化、或首管理员注册未完成时，每一轮 cron 都是 no-op；设置完成后的第一轮会把积压清掉。但闸门分不清「你自己的数据库」和「用默认资源名误连的、已注册过的别人的/生产数据库」，所以注册前仍须按 5.2 核对绑定，并尽快走完 5.1–5.4，不要让半配置实例长期绑着生产命名的资源。

### 5.1 添加运行时 Secret

1. 打开 Cloudflare → Workers & Pages → bitkey。
2. Settings → Variables and Secrets。
3. 添加变量，类型选择 **Secret**。
4. 名称填写 **JWT_SECRET**。
5. 值填写自己生成的、至少 32 字符的强随机字符串，建议使用 64 字符的随机十六进制值。
6. 保存，并按页面提示部署/应用配置，使其生效。

这是 **Worker 运行时** 的 Secret，不是 Settings → Builds 中的构建变量。口径统一：**所有** Worker 运行时变量一律用 Secret（类型选 **Secret**，不要用控制台 Text，也不要写进 Wrangler 配置的明文 `[vars]`——配置校验器会拦截已知运行时变量名）；唯一的明文变量是 4.4 节的三个 `ENABLE_API_KEY`/`ENABLE_SEND`/`ENABLE_INVITES` **构建**变量加上第 3 节的 `SKIP_DEPENDENCY_INSTALL=1`（`ENABLE_PUSH_RELAY` 虽带同样前缀，但它是运行时变量，同样用 Secret）。

如果你有 Windows PowerShell，可在自己的电脑运行以下命令生成随机值，然后复制结果到 Secret 中：

~~~powershell
$secretBytes = New-Object byte[] 32
$secretRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $secretRng.GetBytes($secretBytes)
    -join ($secretBytes | ForEach-Object { $_.ToString('x2') })
} finally {
    $secretRng.Dispose()
}
~~~

不要把真实密钥写入公开仓库、截图、聊天记录或 README。请安全保存它，正常更新代码不需要更换。更换 `JWT_SECRET` 只会使已签发的令牌失效，本身不会强制客户端重新登录；要强制重新登录，须删除全部设备以撤销其会话。更换还会影响尚未迁移的旧版备份连接配置。

当前版本需要一个独立的长期运行时 Secret：`ACCOUNT_ENCRYPTION_KEY`（两步验证数据加密），为 32 个随机字节的标准 Base64，不要复用 JWT_SECRET。下面的命令生成该值，保存到对应 Secret：

~~~powershell
$encryptionBytes = New-Object byte[] 32
$encryptionRng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try {
    $encryptionRng.GetBytes($encryptionBytes)
    [Convert]::ToBase64String($encryptionBytes)
} finally {
    $encryptionRng.Dispose()
}
~~~

如果电脑已安装 Node.js，也可以用下面的短命令。为加密密钥运行一次，保留输出末尾的 `=`。

~~~powershell
node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"
~~~

这里的 32 指随机字节数，共 256 位。标准 Base64 编码后有 44 个字符，和上面生成 64 个十六进制字符的 `JWT_SECRET` 使用的随机字节数相同。加密密钥只接受标准 Base64。直接填写 32 个字符或 64 个十六进制字符都无法通过校验。请安全保管两个值，正常升级时保留原值。未经迁移直接更换账户密钥会导致已有两步验证数据无法解密，旧备份也必须用导出时的备份密钥恢复。

**仅远程备份需要** `BACKUP_SETTINGS_ENCRYPTION_KEY`（不用远程备份不要设置）：使用远程备份时，请用上面的命令再单独生成一个 32 字节的标准 Base64 密钥，保存为 Secret `BACKUP_SETTINGS_ENCRYPTION_KEY`。在[备份配置迁移核验](./README_ZH.md#本次安全升级与备份兼容性)通过前，保留原 `JWT_SECRET`。

**备份内层加密（本地/远程备份都推荐）**：`BACKUP_ENCRYPTION_KEY` 对所有备份归档生效，本地下载的备份同样带内层，不是仅远程备份；再单独生成一个 32 字节标准 Base64 密钥，保存为 Secret `BACKUP_ENCRYPTION_KEY`（与其它密钥互不相同）。设置后，备份创建时先用它以 XAES-256-GCM 加密数据库明文（内层），再用您的恢复钥匙 ML-KEM-1024+P-384 加密（外层）；恢复时本地 CLI 只解外层，上传的仍是内层密文（`db.inner`），服务端在内存里解内层，明文全程不过网络。不设置则保持旧单层备份，恢复时上传明文恢复包，备份清单里会有警告。带内层的备份在未设置或设置错 `BACKUP_ENCRYPTION_KEY` 时拒绝恢复；丢失该密钥则带内层的备份无法恢复，须与其它长期 Secret 一起离线备份。旧备份（无内层）不受影响，仍按原方式恢复。

**仅远程备份需要** `BACKUP_ALLOWED_HOSTS`：在 Worker 的 **Settings → Variables and Secrets** 中添加运行时变量 `BACKUP_ALLOWED_HOSTS`，类型选 `Secret`（不要选 `Text`）。直接填写可信的最终主机名，用英文逗号分隔，例如 `dav.example.com,vault.s3.example.com`。S3 虚拟主机模式要包含桶名。

可选变量（同样一律用 **Secret** 类型，不设置即默认）：`WEBAUTHN_RP_NAME` 是 Passkey 提示中显示的名称（默认 `Bitkey`）；`YUBICO_VALIDATION_URLS` 是逗号分隔的 HTTPS Yubico 验证端点（自建镜像），不设置则用 Yubico 默认端点，非 HTTPS/私有/回环地址会被忽略；在设置里保存的凭据优先于旧变量 `YUBICO_VALIDATION_URLS`，该变量只是未保存任何设置时的兜底；在设置里更换 Yubico 客户端凭据时会先向这些端点核验新凭据可用（核验不过拒绝更换、保留旧凭据），更换成功后与其它凭据变更一样会登出现有会话，之后重新登录即可；`HIDE_WEB_VAULT` 设为 `1`/`true`/`yes`/`on` 隐藏服务器托管的 Web Vault 界面/静态资源（客户端 API 与 Passkey connector 不受影响），不设置或设为 `0`/`false`/`no`/`off` 显示，其它非空值 fail-closed（保持隐藏）；`DISABLE_ICON_DOWNLOAD` 只有确切的 `0` 才开启网站图标查询（把保险库网站域名发给第三方图标服务），默认关闭；`ENABLE_PUSH_RELAY=1` 开启移动推送中继（向 Bitwarden 推送服务注册），默认关闭，它是运行时 Secret、不是构建变量。

变量口径：不用远程备份共 5 个——`ADMIN_SETUP_KEY`（临时，注册后删）、`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`WEBAUTHN_RP_ID`（或 `WEBAUTHN_ALLOWED_ORIGINS`，二选一或都设、都设时允许来源取两者并集）和构建变量 `SKIP_DEPENDENCY_INSTALL=1`，注册后剩 4 个；用远程备份再加 2 个仅远程备份需要的（`BACKUP_SETTINGS_ENCRYPTION_KEY`、`BACKUP_ALLOWED_HOSTS`）；`BACKUP_ENCRYPTION_KEY` 是本地/远程通用的可选内层密钥；上面的可选变量不计入、不设置不影响部署。

选 `Secret` 后，Cloudflare 控制台会隐藏白名单原文。Bitkey 中有权查看备份设置的管理员仍能看到已配置的备份地址。

**没有 RSA 兼容开关**

无需增加任何兼容变量。新版网页在为支持 PRF 的 Passkey 开启直接解锁时会生成 PRF/XAES 直接封装 + ML-KEM-1024+P-384 混合封装。基于 RSA 的跨设备登录审批与旧 RSA Passkey 解锁副本已直接删除，没有开关可以恢复。

服务端拒绝旧 RSA Passkey 解锁字段且不再下发。已有封装与历史备份不会被改写。备份不再打包备份服务商凭据，恢复后需手动重填一次。剩余的 RSA 材料只有 Bitwarden 协议的账户密钥对字段。

#### 自行设置一次性 `ADMIN_SETUP_KEY`

首位管理员通过您自己设定的密钥证明部署者身份。构建过程不再生成任何密钥，因此部署日志中永远不会出现它。

1. 在私有终端生成强随机值。Windows PowerShell：

```powershell
$bytes = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($bytes); -join ($bytes | ForEach-Object { $_.ToString('x2') }) } finally { $rng.Dispose() }
```

已安装 Node.js 时也可执行 `node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"`。

2. 打开 **Workers & Pages → 您的 Worker → Settings → Variables and Secrets**，添加 `ADMIN_SETUP_KEY`，粘贴该值，类型选择 **Secret**，保存后控制台将不再显示明文。如提示部署，请重新部署。
3. 注册前请严格保密。在首个账户存在之前，知道该值的人都能抢先注册管理员。

该密钥没有有效期，也不需要重新签发。首次注册成功后，因已有账户注册即关闭，重新部署或恢复变量都不会重新开启。若账户被全部删除（或新部署复用了账户已清空的 D1），管理员初始化会重新开放，仍须凭此密钥。注册完成后可以从 Worker 中删除 `ADMIN_SETUP_KEY`。

如果实例已完成初始化，该密钥会被忽略。如果在注册前丢失了值，在 Variables and Secrets 中设置新的 `ADMIN_SETUP_KEY` 并重新部署即可。

#### Web Vault Passkey 来源（`WEBAUTHN_RP_ID` 或 `WEBAUTHN_ALLOWED_ORIGINS`）

未发布的 2.2 分支起，服务端不再信任请求自身的 origin：Web Vault 中的 Passkey 仪式只按配置的来源列表加官方客户端常量校验。两个变量都不设时，Web Vault 浏览器 Passkey 验不过（官方 Bitwarden 客户端、扩展、桌面端不受影响）。

在 **Settings → Variables and Secrets** 中二选一（或都设），类型选 **Secret**（控制台不显示您的域名；不要选 **Text**）。真实域名不要写进公开仓库的 `wrangler.toml`。已按 Text 设好的照样能用；要转换须先删 Text 条目，再同名加 Secret（同名不能两种类型共存）。

**方式一（推荐）：`WEBAUTHN_RP_ID`**——值填完整主机名、不带协议，如 `vault.example.com`（不要填父域名）。服务端由此推导 `https://vault.example.com` 并把 Passkey RP ID 固定为同一值。

**方式二（备选）：`WEBAUTHN_ALLOWED_ORIGINS`**——值填打开 Web Vault 的确切来源，格式 `https://<您的域名>`（带协议、不带尾部 `/`），多个域名逗号分隔。非 HTTPS 与私有/回环地址会被忽略。

保存后如提示请重新部署，再在 Web Vault 注册一个 Passkey 验证生效。

**变量口径**：不用远程备份共 5 个——`ADMIN_SETUP_KEY`（临时，注册后删除）、`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`WEBAUTHN_RP_ID`（或改用 `WEBAUTHN_ALLOWED_ORIGINS`，或两者都设——都设时共 6 个、注册后剩 5 个；RP ID 取 `WEBAUTHN_RP_ID`，允许来源为两者并集），加第 3 节的构建变量 `SKIP_DEPENDENCY_INSTALL=1`，只设其中一个 WebAuthn 变量时注册后剩 4 个；用远程备份再加 2 个**仅远程备份需要**的：`BACKUP_SETTINGS_ENCRYPTION_KEY`（保存 WebDAV/S3 备份设置前必需）、`BACKUP_ALLOWED_HOSTS`；`BACKUP_ENCRYPTION_KEY` 是本地/远程通用的可选内层密钥（产生内层备份后为长期 Secret）。长期 Secret 都要在实例存续期间保留并离线备份；`ADMIN_SETUP_KEY` 是一次性首管理员密钥，注册后可删，不算长期 Secret。

**占位值会被全站拒绝**：`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`BACKUP_SETTINGS_ENCRYPTION_KEY`、`BACKUP_ENCRYPTION_KEY`、`ADMIN_SETUP_KEY` 任一留着已知 dummy/占位值（含 `.dev.vars.example` 原值），全站请求返回 `500`，且 cron 全部跳过——定时备份、清理、维护清扫都不跑，实例不会自己备份。已设置的钥匙都必须换成真随机值；暂时不用远程备份就不要设置 `BACKUP_SETTINGS_ENCRYPTION_KEY`/`BACKUP_ENCRYPTION_KEY`，注册完成后 `ADMIN_SETUP_KEY` 直接删除，不要留占位。

**顺序检查点**：以上全部在注册前配置。接下来按顺序做 5.2（检查绑定）、5.3（设置访问地址）、5.4（注册管理员）。备份恢复密钥需要已登录的管理员，放在注册后的 5.5——不要跳过，注册完成前也不要启用远程备份计划。

### 5.2 检查绑定

在 Worker → Bindings 中检查：

| 绑定 | 类型 | 默认指向 |
|---|---|---|
| DB | D1 | bitkey-db |
| ATTACHMENTS_KV | KV | bitkey |
| NOTIFICATIONS_HUB | Durable Object | 项目自动部署的 NotificationsHub |
| BACKUP_TRANSFER_RUNNER | Durable Object | 项目自动部署的 BackupTransferRunner |
| ASSETS | 静态资源 | 项目构建产物 |

后面三项由部署配置处理，不需要自己建立同名 KV 或存储桶。项目首次处理请求会自动初始化数据库结构，不需要手动上传 SQL。

**现在就固定资源 ID**（第 9 节）：首次正式使用前把 D1/KV 的 ID 写进本地、被 gitignore 的 `wrangler.my.toml`，改名或第二实例才不会静默连上生产库。这不只是建议、是强制的：`npm run deploy:local` / `dev:local` 会拒绝 `database_id` 或 KV `id` 缺失、或仍是占位符的 `wrangler.my.toml`。

已有资源的情况下，确认绑定指向原来的资源。**不要为了消除错误而删除数据库或创建空数据库替换原数据库。**

### 5.3 设置访问地址

两份 Wrangler 配置都默认关闭以下入口。没有自定义域名或其他路由时，即使显示部署成功，也没有公开访问地址。

```toml
workers_dev = false
preview_urls = false
```

**使用自定义域名**。在 Worker 的 **Settings → Domains & Routes → Add → Custom Domain** 添加自己管理的域名，等待 HTTPS 生效。上面两项保持 `false` 即可。

**使用默认域名**。没有自定义域名时，可按以下步骤单独开启 `workers.dev`。

1. 在自己的 GitHub 仓库中打开两份 Wrangler 模板——[wrangler.kv.toml](./wrangler.kv.toml)（`npm run deploy` 将其复制为被 gitignore 的 `wrangler.deploy.toml` 后使用）与 [wrangler.toml](./wrangler.toml)（直接 `npx wrangler deploy` 使用），逐份点击编辑。配置校验器会比较两份模板，同一项设置在两份文件中必须同值。
2. 在**两份模板**中都找到文件开头、`[build]` 之前的 `workers_dev = false`，改成 `workers_dev = true`；有本地 `wrangler.my.toml` 时同步改同一项。各文件均保留 `preview_urls = false`。这两项是 Wrangler 配置，无需添加 Worker 环境变量。
3. 提交到生产分支，等待自动部署完成。本地部署时运行 `npm run deploy`。在 **Settings → Domains & Routes** 确认 `workers.dev` 已启用，打开列出的 HTTPS 地址。后续使用自定义域名时，确认新地址可用后把两份模板（及 `wrangler.my.toml`，如有）中的 `workers_dev` 改回 `false` 并重新部署。

改 `workers_dev` / `preview_urls`（及 R2 绑定等结构项）时，两份 Wrangler 模板（`wrangler.kv.toml` 与 `wrangler.toml`，校验器会比较两份模板）与本地 `wrangler.my.toml`（第 9 节）必须同步改同一项；`npm run deploy:local` / `dev:local` 有配置漂移检测，会一并比较 `workers_dev` 与 `preview_urls`，`wrangler.my.toml` 缺失、与模板结构不一致、或没固定资源 ID 都会报错中止。

支持版本预览地址（Version URLs）的 Worker 可设置 `preview_urls = true` 并重新部署。当前 Bitkey 实现了 Durable Objects，Cloudflare 不为这类 Worker 生成版本地址。此项与 **Settings → Builds** 中的预览构建开关相互独立。

### 5.4 注册管理员

1. 使用第 5.3 节确认的 HTTPS 地址。
2. 打开网址，选择注册。
3. 填写邮箱和主密码，在 `ADMIN_SETUP_KEY` 输入框中粘贴您在第 5.1 节配置的密钥，完成注册。
4. 登录后确认可以创建、保存、再次打开一个测试条目。

首次注册前，网页静态资源、初始化信息、注册入口、跨域预检，以及官方客户端登录前会调用的公开 config/version 探针（`GET`/`HEAD /config`、`/api/config`、`/api/version`，为静态响应、不含账户数据）可用，其余 API 返回 403（`Administrator setup required`）；因此仅 `/api/version` 返回 200 并不代表初始化已完成。首次注册成功时，系统在同一个 D1 事务中创建管理员并写入初始化标记。只要还有账户存在，首管理员初始化就保持关闭，重新部署也不会重新开启；只有账户被全部删除后初始化才会重新开放，且仍须凭 `ADMIN_SETUP_KEY`（注册后按建议删除了该变量的，先重新设置一把新的）。主密码至少 16 位，须含小写、大写、数字、符号四类，字符种类足够，且不含常见片段或邮箱身份子串；注册与改密时浏览器还会做可选的 Pwned Passwords 泄露检查（k-匿名：只有 SHA-1 前 5 个十六进制字符离开设备），已知泄露的密码会被拒绝。后续用户仅在构建时开启邀请注册（`ENABLE_INVITES=1`，默认关闭）时才能凭邀请码注册；关闭时注册返回 403，也没有邀请面板。

主密码用于解密保险库，请自己牢记。不要把“服务器密钥 JWT_SECRET”和“账户主密码”当成同一个东西。

### 5.5 创建备份恢复密钥并固定签名公钥

> 此时应已用 5.4 注册的管理员登录。恢复密钥注册并下载之前不要启用远程备份计划——没有激活的密钥时服务端会拒绝启用。注册需要用私钥在本地回答持有证明（PoP）挑战（按提示重输恢复通行短语），公钥贴错不会静默把所有备份加密给没人持有的钥匙。

实例备份使用 ML-KEM-1024 + P-384 混合加密（Backup V4）。Worker 只接收备份**公钥**；私有恢复密钥留在您的设备上。

您可以通过以下两种方式创建恢复密钥：

**方法一：管理后台浏览器本地创建（推荐新手，无需命令行）**

1. 完成部署并以管理员身份登录 Bitkey 管理后台。
2. 进入 **管理设置 → 备份中心 → 备份恢复密钥** 面板（点击“显示恢复密钥”展开）。
3. 设置恢复通行短语（至少 16 字符，且同时包含大写字母、小写字母、数字和特殊字符，首尾不能有空白），确认后点击 **生成恢复密钥**。
   - 整个过程在浏览器本地完成，私钥**绝不上传**到服务器或 Cloudflare。
   - 生成的私钥文件（`backup-private-<keyId前8位>.json`）只显示一次，**请立即下载并离线保存**。
4. 在面板中**重新选择刚下载的文件**并**重输恢复通行短语**：注册以这次回读校验为门禁，持有证明挑战由重选的文件回答、不用内存中的材料——下载静默失败时不会把没人持有的钥匙注册进去。然后在 **注册公钥** 区域输入主密码（开启 2FA 时再加 step-up 验证码）确认。没有粘贴公钥注册的路径。
5. 注册成功后，面板会显示当前激活的密钥 ID。

> ⚠ **重要**：私钥文件和通行短语请分开保存，两者缺一不可。私钥文件只显示一次，无法找回。

**方法二：CLI 本地创建（适合密码极客/开发者）**

1. 在私有终端中，从本仓库检出目录运行（Node.js 版本须符合 `package.json` 的 `engines`）。先 `npm ci` 安装锁定版依赖，再用 `npx --no-install` 使用本地 `tsx`，避免从注册表拉取未锁定版本：

   ~~~powershell
   node scripts/validate-supply-chain.mjs --lockfile
   node scripts/validate-supply-chain.mjs --lockfile-registry
   npm ci --legacy-peer-deps
   npx --no-install tsx scripts/bitkey-recovery.ts keygen --out-dir $HOME\BitkeyRecovery
   npx --no-install tsx scripts/bitkey-recovery.ts verify --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey
   ~~~

2. 系统会要求您输入一个保护恢复文件的通行短语。至少 16 字符，且同时包含大写字母、小写字母、数字和特殊字符，首尾不能有空白。请使用长且唯一的短语，并与文件分开保存。
3. 将 `backup-private.bitkey` 离线存放在安全位置。任何拥有此文件及其通行短语的人都可以解密您的备份。CLI 会拒绝覆盖输出目录中已存在的恢复文件（覆盖掉就等于销毁旧公钥对应备份的唯一解密钥匙）；请换一个新的 `--out-dir`，只有明确要退役旧钥匙时才加 `--force-overwrite`。POSIX 系统上私钥文件以仅所有者可读写（`0600`）落盘。
4. 部署后，以管理员身份登录，打开**管理设置 → 备份中心 → 备份恢复密钥 → 注册已有恢复密钥**，选择 `$HOME\BitkeyRecovery\backup-private.bitkey`，输入其通行短语在本地验证，再输入主密码（开启 2FA 时加 step-up 验证码）确认。**不要**把 `backup-public.json` 粘贴到任何地方：只有公钥无法注册，这是设计。同一时间只能有一个激活的密钥。在注册新密钥前，请先停用旧密钥。

**导入已有恢复文件注册**：如果您已有恢复文件（例如 CLI 生成的、或旧实例的），在同一**备份恢复密钥**面板导入该文件并输入其通行短语。浏览器在本地导出公钥并回答持有证明挑战，私钥与通行短语不离开设备。只粘贴公钥、没有恢复文件无法注册——这是有意设计。

**退役密钥**：退役当前激活的恢复密钥会关闭全部远程备份计划，面板会在确认前明确提示。已有备份仍可用退役密钥的恢复文件还原，但新备份要等注册替代密钥并重新启用计划后才能跑。只要还有用该密钥做的备份，就保留其恢复文件。

两种方法生成的恢复文件格式完全兼容（均为 `bitkey-recovery-private` 格式、Argon2id `argon2id-v1-64m-t3-p4` 参数），可相互验证。此前的 `p1` 参数文件需要重新生成恢复密钥。

在注册公钥之前，实例导出会失败并提示 `No active backup public key`。

**恢复演练要在隔离实例做，顺序是：** 注册恢复密钥 → 跑一次备份 → 导出签名公钥、离线保存并 pin → 在**隔离实例**（独立 Worker、独立 D1、独立 KV/R2、独立运行时 Secret，绝不共用生产绑定；第二实例隔离见 9.2）演练解密还原。不要把演练归档恢复回刚建好信任锚的生产实例：恢复会清掉备份信任锚（已注册恢复公钥、pinned 签名公钥、实例 signer、备份目的地凭据），包括几分钟前刚建的那些，之后导出 fail-closed，必须重做。若不得不在生产恢复（真恢复，或已经演练过了），恢复后须重新注册恢复公钥、重新 pin 签名公钥、重填目的地凭据，再跑一次新备份并核对无误，才可继续依赖该实例。

#### 从远程备份还原（本地解密）

远程备份（WebDAV / S3）里下载到的 ZIP 是用混合恢复钥匙 ML-KEM-1024+P-384 加密的 V4 归档，服务器无法解密外层，必须在自己的设备上用恢复私钥解密后再导入。备份时设了 `BACKUP_ENCRYPTION_KEY` 的，解密产物仍带内层 `db.inner` 密文，服务端在内存里解内层，明文全程不过网络；未设内层的，产物是明文包。

1. 在管理后台 **备份中心** 下载远程备份 ZIP（文件名形如 `bitkey_backup_20261219_030000_xxxx.zip`），或直接在 WebDAV / S3 里取同名文件。
2. 在管理后台 **备份中心 → 备份签名密钥 → 导出签名公钥** 下载签名公钥 JSON 并保存为 `$HOME\BitkeyRecovery\backup-signer-public.json`（与恢复文件同目录）（若提示尚无 signer，先跑一次备份）。同一数据也可从 `GET /api/admin/backup/signer-public-key` 取得。签名校验是强制的，没有它无法解密 V4 归档。建议把它和恢复私钥一起离线保存，并在同一面板固定到实例（见下方“固定签名公钥”）。
3. 在项目文件夹运行：

   ~~~powershell
   node scripts/validate-supply-chain.mjs --lockfile
   node scripts/validate-supply-chain.mjs --lockfile-registry
   npm ci --legacy-peer-deps
   npx --no-install tsx scripts/bitkey-recovery.ts decrypt --backup-file .\bitkey_backup_xxx.zip --recovery-file $HOME\BitkeyRecovery\backup-private.bitkey --signer-key $HOME\BitkeyRecovery\backup-signer-public.json --out-dir .\restored
   ~~~

4. 输入恢复通行短语。成功后 `restored` 目录会生成 `bitkey-restore-<时间戳>.zip`；带内层时它仍含 `db.inner` 密文，未带内层时它是明文保险库数据，POSIX 系统上以仅所有者可读写（`0600`）落盘。
5. 回到管理后台 **备份中心 → 还原**，上传这个 ZIP 完成还原。还原一完成就删掉恢复包，绝不要提交到仓库（`.gitignore` 已覆盖 `bitkey-restore*.zip`，但那只是兜底，不是存放方式）。

没有签名或没有提供 `--signer-key` 的归档会被直接拒绝；旧版无签名备份必须先在新版本上重新导出。

上传恢复包 ZIP 时，服务端也会再次校验 `signature.json`。信任语义是双腿 AND、且 pin 优先：只要固定了签名公钥，归档的**每一腿**签名都必须对上对应的 pinned 公钥（ML-DSA-87 腿对 pinned ML-DSA 公钥**且** SLH-DSA 腿对 pinned SLH-DSA 公钥），本实例自己的 signer 不再参与校验——新实例即使已生成自己的 signer，也能恢复由 pinned 公钥签署的旧档；pin 存在期间，Cloudflare 侧 signer 被替换也不能为伪造归档背书。没有 pin 时，归档必须通过本实例 signer 的验签。未签名或被篡改的归档会在写入任何数据之前被拒绝。

**说明**：文件名里的校验和（`bitkey_backup_..._xxxxx.zip` 后缀）只作为“下载完整性提示”，缺少后缀或开启 `allowChecksumMismatch` 时可跳过，它不是来源认证边界。真正的来源认证是强制的 `signature.json` 双签验签（ML-DSA-87 + SLH-DSA-SHA2-256f，见下）：没有签名或签名与受信任公钥不匹配的归档会被直接拒绝。

**双签（ML-DSA-87 + SLH-DSA-SHA2-256f）**：新备份由两把独立签名钥匙共同签名——原有的 ML-DSA-87 加一把哈希型 SLH-DSA-SHA2-256f（不同算法族，一族被攻破也伪造不了备份）。两个签名都必须验过，缺任一腿或任一腿被篡改的归档一律拒绝。SLH-DSA 钥匙在升级后第一次备份时自动生成，无需手动重置、不加新设置。导出的签名公钥文件现在同时带两腿（`keyId`/`publicKey` 加 `slhKeyId`/`slhPublicKey`）；面板固定时一次固定两腿，恢复 CLI 解新归档需要这份双腿文件（升级后重新导出一次）。**存量单签旧备份不再可恢复**：所有恢复路径（服务端导入、远程恢复、预检、恢复 CLI）一律拒绝，因为放行等于让伪造的 ML-DSA 腿绕过第二签名。请重新做一份双签备份并保留新备份。若升级前已固定 ML-DSA 腿，第一次双签备份会要求先把新的 SLH-DSA 腿也固定（导出+固定一次）才继续——这是为了避免产出在“只认 pin”验签下永远恢复不了的归档。回滚到旧代码后，新双签备份在旧代码上不可读（fail-closed）。重置签名钥匙会同时轮换两腿。

**远程备份配置清单**：新建目的地默认**计划关闭、且不含附件**——不含附件的备份恢复不了附件文件。要真正依赖远程备份：(1) 注册恢复密钥并下载恢复文件（5.5）；(2) 设置 `BACKUP_SETTINGS_ENCRYPTION_KEY` 与 `BACKUP_ALLOWED_HOSTS`，并设置内层密钥 `BACKUP_ENCRYPTION_KEY`；(3) 添加目的地，需要恢复附件文件时显式开启**包含附件**；(4) 开启计划并设置间隔、开始时间、**时区**与保留份数（默认 30；最旧的一份已登记归档始终作为永久锚点额外保留，实际保留 = 份数 +1，锚点会活过 90 天，不要手动删除它，删掉后下一份最老归档成为新锚点、年龄清零；保留锚点对应的旧 signer pin 与恢复文件）；(5) 手动跑一次备份，再在隔离实例完整演练一次恢复，之后才依赖计划。Pin 是首次信任（TOFU）：第一次固定的签名公钥即成为信任锚，须固定设置时导出并离线保存的那份、带外核对指纹——绝不要在恢复当天固定由可能已被攻陷的服务器首次出示的公钥。

**重置签名钥匙（仅当 signer 解不开时，例如轮换 `ACCOUNT_ENCRYPTION_KEY` 后）**：打开**管理设置 → 备份中心 → 备份签名钥匙**，选择重置，用主密码加 step-up 确认。重置会生成全新的 ML-DSA-87 与 SLH-DSA 两腿，且不会自动 pin 旧 signer。之后导出并固定新的签名公钥文件；旧归档仍需验签时保留旧 pin；再跑一次新备份并演练恢复。旧归档始终用其原始 pinned 公钥验签。

**备份密钥派生（HKDF-SHA512）与封存上下文绑定**：新备份容器（formatVersion 3，套件 `ML-KEM-1024+P-384+XAES-256-GCM+HKDF-SHA512`）全部密钥改用 HKDF-SHA512 派生；存量 HKDF-SHA256 备份照常恢复，把容器冒充另一格式会被拒绝。回滚旧代码后新容器在旧代码上不可读。服务端封存（签名私钥、备份设置）另加 AAD 上下文绑定，下次读写时懒迁移——无需任何操作、不改设置。P-384 是混合 KEM 的经典半边，按 NIST 过渡时间表将在计划禁用（2032 年底后）之前迁移——带版本号的套件标识正是为这次升级预留的。


固定公钥的语义（双腿 AND）：有 pin 时每一腿都必须对上对应 pinned 公钥、无需本实例 signer 参与；无 pin 时必须由本实例 signer 验签通过。因此即使 Cloudflare 侧的签名密钥被替换，管理员离线保存的 pinned 公钥仍能挡住伪造归档。推荐只固定你亲自离线保存的那把公钥。

**固定签名公钥（推荐），在网页 UI 完成**：打开**管理设置 → 备份中心 → 备份签名密钥**。可以直接在该面板导出签名公钥后点**固定刚导出的公钥**，也可以把离线保存的 `backup-signer-public.json` 内容粘贴到固定框，点**固定签名公钥**。输入主密码（开启 2FA 时再加 step-up 验证码）确认。已固定的公钥列在同一面板，**移除固定**经同样验证后删除。请固定首次配置备份时离线保存的那一份，不要用还原当天从可能已失陷的服务器现下载的。等效管理 API 是 `POST /api/admin/backup/trusted-signer-keys`（`{ keyId, publicKey, slhKeyId, slhPublicKey, masterPasswordHash }`）；UI 是受支持的路径，无需自己处理访问令牌或主密码哈希。

`GET /api/admin/backup/trusted-signer-keys` 可查看已固定的公钥，`DELETE` 同一路径并传入 `{ "keyId": "...", "masterPasswordHash": "..." }`（或 `userVerificationToken`）可移除。添加和删除都需要主密码（开启 2FA 时再加 step-up 验证码）或通行密钥验证，并会写入审计日志。`keyId` 必须是 64 位十六进制指纹，`publicKey` 必须是合法的 ML-DSA-87 公钥（base64url，2592 字节），`slhPublicKey`（如提供）必须是合法的 SLH-DSA-SHA2-256f 公钥（base64url，64 字节）；其他参数集一律拒绝，无兼容模式。固定接口 `POST /api/admin/backup/trusted-signer-keys` 可在同一次请求带 `slhKeyId`/`slhPublicKey` 一并固定第二腿。

#### 行为说明（近期加固）

- 定时备份错过时槽（cron 延迟、长手动备份或恢复占用租约）会在下一个 tick 补跑，不再静默跳过；每个时槽仍只尝试一次。
- 导入密码原样保留，包括首尾空格；导入 0 条或有跳过时会明示，不再假报成功。删源文件前先看跳过计数。
- 一个标签页锁定/登出，其他标签页同步锁定。离线解锁记录与离线快照 30 天过期，过期后联网在线登录一次续期。
- 并发编辑带版本校验：会回滚新改动的陈旧编辑被拒绝（409），刷新后重试。
- 删除条目一律是软删进回收站，官方客户端的 `DELETE` 也不例外；永久删除只能对已在回收站中的条目执行。回收站条目 30 天后自动清理，还需要的请在此之前恢复。
- 恢复备份会清掉现有设备与待处理邀请（连同 Sends、会话、API key）：恢复后各设备需重新登录，邀请需重新发放。
- 导出有就绪门禁：保险库数据未加载/同步完成、条目未全部就绪可解密时，导出不会启动，避免把不完整保险库当完整导出。等同步完成再重试。
- 锁定保险库会取消进行中的异步操作：锁定后才返回的结果会被丢弃，不会写回、也不会把已锁定状态“复活”。解锁后重新执行该操作即可。
- 备份完整性：每份归档 manifest 现在带每个附件的 SHA-256（被归档签名绑定），远程上传会下载回读并校验哈希，通过后才清理旧备份——同大小的损坏上传再也不能替换掉最后一份好备份。代价是每次远程备份多一次全量下载。不再被任何保留归档引用的远程附件 blob 也会被清理（旧归档无引用记录，等其轮出后自动生效）。
- 恢复会回滚备份信任锚：实例 signer、pinned 签名公钥、已注册恢复公钥都会清掉（归档里没有这些状态；例外：恢复 promotion 中途失败时信任锚保留，重跑同一次恢复即可完成）。恢复后须重新注册恢复公钥（在此之前导出 fail-closed）、重新 pin 签名公钥、重填备份目的地凭据。
- 备份目的地路径含 `..` 段会被拒绝；请在桶内用专属文件夹/前缀。
- 永久删除与回收站清理是条件删除：条目已被恢复时删除会被拒绝（409），不会删掉活条目。遗留 auth-request 行会在启动/每小时自动清理。
- 管理员可删除自己的账号（主密码 + step-up + 输入本人邮箱）。这是销毁不是重置：若删的是最后一个账户，首管理员初始化会对持有 `ADMIN_SETUP_KEY` 的人重新开放（这也是注册后应删除该变量、只在确需重新注册时才重新设置的原因）；唯一管理员在还有其他用户时不能自删。通过 setKeys 换账号钥匙会撤销会话与受信任设备。导出不含 Sends 与回收站——迁移后 Sends 须重建，现有 Send 链接在删除/过期前继续有效。
- 导入保真：CSV 密码/TOTP 逐字节保留（公式中和只对非秘密列；不要用电子表格打开 CSV 导出）。源端已删除/已归档条目保持该状态或跳过并计数，不会复活。第二个密码字段保留为隐藏自定义字段，历史截断与丢弃的 passkey/历史/附件都有计数警告，长隐藏字段保持隐藏、不降级进明文备注。
- 任一标签页锁定优先于其他标签页进行中的解锁；401 强制登出会清确认框、缓存与离线记录。离线 30 天时钟只由全量在线校验续期，增量补丁不续期。
- CI 是门禁、不是部署流水线：GitHub Actions 不持有 Cloudflare 凭据、不会自动部署，合并到 main 不等于已部署。部署前确认 CI 全绿（CodeQL/Semgrep/Scorecard 门禁、测试与 Worker 打包 dry-run）再手动部署，部署后仍须核对绑定/登录/同步。扫描器每周自动复扫，定时任务变红须在下次部署前处理。门禁阈值见 `.github/CI.md`。默认部署为 Workers + D1 + KV，R2 非必需。
- 恢复文件导入注册：已有恢复文件可在备份恢复密钥面板导入，通行短语在本地输入以回答持有证明挑战，私钥不离开设备；只有公钥无法注册。
- 下载回读验证：远程备份上传后会下载回读并校验哈希，通过后才清理旧备份，同大小的损坏上传不能替换最后一份好备份（每次远程备份多一次全量下载）。
- 退役激活恢复密钥会先提示并关闭全部远程备份计划；已有备份仍可还原，新备份等替代密钥注册。
- V4 远程恢复是本地解密再导入：服务端无法解密 V4 归档的外层 ML-KEM-1024+P-384。下载后用恢复 CLI 以恢复文件+固定签名公钥在本地解密，再导入恢复包并立即删除。设了 `BACKUP_ENCRYPTION_KEY` 时恢复包仍带内层 `db.inner` 密文、服务端在内存里解内层，明文不过网络；未设时恢复包是明文包。
- 备份间隔语义：间隔范围 1–720 小时。间隔 ≤24 小时时，计划在所选时区的所选时间启动、按所选小时数重复、每天从该启动时间重置；间隔 >24 小时时按固定锚点日期起算的锚点网格重复（如 48 小时即隔天同一时间），不按天重置。错过的时槽在下一个 tick 补跑、每槽只尝试一次。
- CSV 保真：CSV 密码/TOTP 逐字节保留，公式中和只对非秘密列；不要用电子表格打开 CSV 导出。
- bfcache 锁定回读：通过前进/后退缓存回到标签页（或解冻/重新可见）时会回读已存的锁定状态，在其他标签页锁定的保险库不会以未锁定状态从缓存页复活。
- CI 门禁：GitHub Actions（含 `npm run i18n:validate`）是门禁、不是部署流水线——不持有 Cloudflare 凭据，合并到 main 不部署。Cloudflare Workers Builds 则在推送生产分支时自动部署、不等 CI：推送或同步 fork 前先确认该提交 CI 全绿，定时任务变红须在下次部署前处理（见 `.github/CI.md`）。
- 前端离线锁定：锁定保险库（手动、超时、或在其他标签页锁定）同时锁住离线副本——已锁定的保险库不能在离线状态下免主密码重新打开，锁定状态在刷新与前进/后退缓存恢复后依然有效。离线解锁记录仍在上次全量在线校验 30 天后过期，过期后联网在线登录一次续期；登出会彻底清除离线记录。
- 导出默认加密：保险库导出默认是口令加密导出；明文 JSON/CSV 必须显式选择并确认警告。任何明文导出都等同保险库本身——离线保存、用完即删（`.gitignore` 覆盖常见导出文件名，但那只是兜底，不是存放方式）。
- 配额预扣与预检：每日写入/上传/导入/恢复额度在执行前预扣（失败的请求也可能计数），超限返回 `429` 与 `Retry-After`；批量导入/恢复在写入前先把整批对账户与实例配额做预检。按提示的重试时间等待，不要反复猛刷；删除不需要的附件/文件 Send 可释放文件容量。保险库数据配额（每账户 24 MiB、单行 1 MiB）是另一项：超限返回 `413`，导入若会超限会在写入任何数据、扣除每日导入额度之前整批拒绝——先删减保险库条目再重试。
- 恢复预检：注册恢复密钥时先在本地验证重选的恢复文件与通行短语、通过后才发送任何数据；还原归档时先预检签名、manifest 与配额、全部通过才开始写入——预检失败不改变任何现有数据。按报错原因处理（文件/短语不对、签名公钥未 pin、配额不足）后重试，不要靠关闭校验绕过预检。
- prune 登记：远程备份清理只删除已登记为被替代、且替代上传已下载回读并校验哈希通过的归档/blob；未登记或仍被引用的 blob 会保留。若远程附件索引读不到或已损坏（例如目标端返回 403、或 JSON 损坏），该轮清理整段跳过并以 prune 错误上报，索引文件原样保留、绝不当作空索引——保留中的旧归档所引用的附件 blob 不会被当孤儿删掉。备份归档照常上传（附件 blob 会重新上传），但索引恢复可读之前不清理任何东西：先修好目标端权限，或修复/删除损坏的索引文件，再重新跑一次备份。只有确认索引不存在（首次备份到该目标）才从空索引开始。遗留 auth-request 行在启动/每小时清理，回收站条目 30 天后清理——还需要的请在此之前恢复。

### 5.6 在自定义域名上强制 TLS 1.3

1. 在 Worker 的 **Settings → Domains & Routes → Add → Custom Domain** 绑定自己的域名。先确认网页和客户端能用新 HTTPS 根地址登录、同步。换域名时备好主密码和两步验证方式。新域名可能需要重新注册 Passkey 并重新启用离线解锁。
2. 打开 Cloudflare 中该域名所属的站点，进入 **SSL/TLS → Edge Certificates**。打开 **TLS 1.3**，并将 **Minimum TLS Version** 设为 **TLS 1.3**。单独打开 TLS 1.3 仍允许较旧的版本。免费版可按整个 Zone 设置，影响所有由 Cloudflare 代理的主机名。单独限制某个子域名需要 Advanced Certificate Manager 和主机名设置 API。
3. `workers.dev` 不受你站点的最低 TLS 版本设置约束。确认自定义域名可用后，保持第 5.3 节的两个开关为 `false`。如果此前开启过，改回 `false` 并重新部署。在 **Settings → Domains & Routes** 核对所有生产入口，关闭不用的入口，对保留的域名执行同一 TLS 要求。

在支持 TLS 1.3 的设备上用 PowerShell 验证自己的域名。请替换示例域名。

```powershell
curl.exe -I --tlsv1.3 --tls-max 1.3 https://vault.example.com/
curl.exe -I --tlsv1.2 --tls-max 1.2 https://vault.example.com/
```

第一条应收到 HTTP 响应，第二条应在 TLS 握手阶段失败。第二条即使收到 HTTP 403 也表示握手成功。若工具本身不支持指定的协议，测试结果无效。此设置只覆盖客户端与 Cloudflare 之间的连接。外部备份服务会单独协商 TLS。

参考 Cloudflare 官方文档中的[最低 TLS 版本](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/minimum-tls/)、[TLS 1.3](https://developers.cloudflare.com/ssl/edge-certificates/additional-options/tls-13/)、[默认域名](https://developers.cloudflare.com/workers/configuration/routing/workers-dev/)及[版本地址](https://developers.cloudflare.com/workers/versions-and-deployments/version-urls/)。

## 6. 两种连接使用方式

### 6.1 方式一：浏览器直接使用

打开部署后的 HTTPS 网站，使用刚注册的账户登录即可。

例如：

~~~text
https://vault.example.com
~~~

可在支持的浏览器中按“安装应用/添加到主屏幕”将网页作为应用使用。持久化离线解锁为手动开启（opt-in）：离线副本虽经加密，仍可被离线猜测主密码，只应在可信设备上启用。网站配置更新后，如果安装的旧应用仍显示旧界面，先确认部署版本，再尝试关闭后重新打开。

网站图标查询默认关闭（无需设置变量）；只有显式设为 `DISABLE_ICON_DOWNLOAD=0` 才会把保险库网站域名发给第三方图标服务（先 favicon.im，后 icons.bitwarden.net）。另一个选项 `HIDE_WEB_VAULT=1`（设为 Secret，不要用文本变量）隐藏服务器前端页面/静态资源、保留客户端 API；已安装的 PWA service worker 会被自毁 worker 退役，清缓存并把客户端刷新到 404。

### 6.2 方式二：Bitwarden 客户端连接自建服务

公开设备查询已移除。未登录时访问 `GET /api/devices/knowndevice` 会返回 `401`。登录后仍可管理本人的设备。如果客户端依赖这项查询而无法登录，可直接使用网页密码库。[客户端测试记录](./README_ZH.md#客户端兼容性)来自本次变更之前的版本。

**已有 2.0 账户升级后**，请先在浏览器隐私窗口打开新版 Bitkey 网页，用邮箱和主密码完整登录一次，补齐缺失的 V2 账户签名。仅解锁已登录的网页不会触发补签。新注册的账户可以直接连接。

1. 安装官方 Bitwarden 客户端。
2. 在登录前找到“服务器”“登录到”或服务器环境选择。
3. 选择 **Self-hosted / 自托管**。
4. Server URL 填 Bitkey 的 HTTPS 根地址。
5. 保存服务器设置。
6. 使用在 **自己的 Bitkey 网站注册** 的邮箱和主密码登录。
7. 在客户端新建一条测试记录，同步后在网页端打开它。再从网页端修改这条记录，同步后确认客户端能读到修改的内容。

示例：

~~~text
https://vault.example.com
~~~

不要填 GitHub 仓库地址、Cloudflare 控制台地址，也不要自行追加 /login、/vault 或 /api。一般只设置 Server URL，其他高级接口地址留给客户端根据根地址生成。

跨设备登录审批已删除，无开关可恢复。旧 `/api/auth-requests` 路径只剩兼容官方客户端的存根：创建/批准/查询返回 403，列表接口返回空列表，客户端里“在其他设备上批准”必然失败——请在每台设备上用主密码或账号 Passkey 登录。仅有旧 RSA 解锁材料的 Passkey 暂时不能直解锁；请先用主密码登录，再从新版 Bitkey 网页的账户设置重新启用 Passkey 直解锁。

Bitwarden 官方云上的账户与自建 Bitkey 的账户分别保存。两边即使填写相同邮箱，也不是同一个保险库。

邀请注册默认关闭（构建时 `ENABLE_INVITES=1` 才开启）；开启且需要邀请码时，先到 Bitkey 网页完成注册，再返回客户端登录。

## 7. 可选：改用 R2 存储附件

**不使用 R2 的用户跳过本节。** 当前项目默认没有 R2 配置，不存在 npm run deploy:r2 命令，也没有随仓库提供 wrangler.r2.toml。

下面采用最容易持续维护的方式：保留默认部署命令，在现有配置中加入 R2 绑定。

### 7.1 先确认是否已经有文件

- 新实例、还没有附件和文件 Send：可以按下面步骤配置 R2。
- 已经使用 KV 保存文件：先阅读第 7.5 节，完成备份与迁移计划，再切换。

### 7.2 开通 R2 并创建存储桶

1. 登录 Cloudflare，选择部署 Worker 的同一个账号。
2. 左侧 Storage & databases → R2 / R2 Object Storage → Overview。
3. 如果要求开通 R2，按页面提示完成订阅和付款方式设置。
4. 点击 Create bucket。
5. 名称填 **bitkey-attachments**。
6. 按页面选择存储位置；没有特定需求可采用默认位置，存储类别选择 Standard。
7. 创建存储桶。

存储桶保持私有，不要启用公开访问、r2.dev 公开地址或公开自定义域名。附件由 Bitkey Worker 的接口读取，无需把桶公开给互联网。

本部署使用 Worker 原生 R2 绑定，不需要为它生成 S3 Access Key 或把 S3 密钥填入代码。

R2 有免费额度，但不代表无限免费；开通前请查看定价和账单设置。

### 7.3 修改自己仓库中的两个配置文件

在自己 GitHub 仓库中打开根目录的 **wrangler.kv.toml**，点击编辑，在文件末尾新增：

~~~toml
[[r2_buckets]]
binding = "ATTACHMENTS"
bucket_name = "bitkey-attachments"
~~~

然后对根目录的 **wrangler.toml** 做同样修改。

注意：

- 不要把这段写进已有 [[kv_namespaces]] 块内部；作为新的独立块追加即可。
- 不要重复添加第二个相同的 ATTACHMENTS 绑定。
- 如果使用自定义桶名，bucket_name 必须与实际创建的桶名一致。
- DB 和原有 Durable Object 配置保持不变。
- 两个文件都修改，是为了让默认脚本和直接读取 wrangler.toml 的部署路径配置一致。
- 如果已有本地 `wrangler.my.toml`（第 9 节），把同样的 R2 绑定同步加进去；`deploy:local`/`dev:local` 的漂移检测会对结构不一致报错，缺失 `wrangler.my.toml` 时也会直接报错。

### 7.4 提交配置并部署

将修改提交到自己的 main 分支。Cloudflare 构建设置仍为：

~~~text
Build command: node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci
Build variable: SKIP_DEPENDENCY_INSTALL=1
Deploy command: npm run deploy
~~~

该命令虽然经过 deploy:kv 脚本，但它先把你修改后的 wrangler.kv.toml 复制为被 gitignore 的 wrangler.deploy.toml，最终读取的是该副本，新增的 R2 绑定也会一起部署；`ensure-kv` 解析出的 KV 命名空间 ID 只写进该被 gitignore 的副本，绝不写进受跟踪的模板。

迁移期间**必须保留** ATTACHMENTS_KV 绑定：双绑时新文件写入 R2，读取先查 R2、未命中回退 KV，删除两边都删，并在日志警告。旧 KV 文件因此继续可读；复制到 R2 并核对无误前删掉 KV 绑定，旧附件会成孤儿（见 7.5）。

部署成功后：

1. Worker → Bindings，确认 ATTACHMENTS 类型为 R2，指向 bitkey-attachments。
2. 在 Bitkey 新建一个测试条目，上传小附件。
3. 下载并打开该附件。
4. 回到 R2 存储桶，确认出现对象。
5. 如使用文件 Send，也测试一次上传、分享链接和下载。

**不要只在控制台手动添加 R2 然后忽略仓库配置。** 后续代码部署以配置文件为依据，必须把绑定纳入自己的仓库才能持续维护。

### 7.5 已经有 KV 文件，切换前怎么处理

双绑时读取会回退 KV（见 7.4），但实现不会自动把文件从 KV 搬到 R2。危险动作是复制完成前就删 KV 绑定：旧附件字节还在原 KV 命名空间里、Worker 够不着，变成孤儿（把同一命名空间重新绑回可恢复）。双绑期间孤儿清理只扫 R2，不会替你清 KV 残留。

已有数据时按以下顺序切换，不要跳步：

1. 先保存能够恢复的完整备份，确认是否包含附件和 Send 文件。只有密码条目的 JSON/CSV 不能替代附件备份。
2. 按 7.3 加 R2 绑定（两个模板文件及本地 `wrangler.my.toml` 同步），**保留** KV 绑定，部署。此时新文件写 R2，旧文件经回退仍可读，删除两边都删。
3. 把 KV 中的文件原始字节复制到 R2，**对象键名保持完全一致**，并正确处理原 KV 元数据。不要把解密后的文件直接替换原加密对象。复制期间暂停新增、修改和删除附件/文件 Send，避免产生不同版本。
4. 核对文件数量、大小，抽查旧附件、新上传文件和旧文件 Send 的下载。
5. 验证和恢复演练都通过后，才从所有 Wrangler 配置（含 `wrangler.my.toml`）删掉 `ATTACHMENTS_KV` 绑定并重新部署；原 KV 命名空间本身再保留一段时间，不要立即清空。

本文不提供一键迁移脚本。不要在没有核验备份的情况下，直接对正在使用的保险库试切换。

同理，R2 再换回 KV 也不会自动搬文件；大于 KV 限制的文件不能原样迁入 KV。

## 8. 后续更新：推送后自动部署

### 8.1 先检查自动构建配置

Worker → Settings → Builds：

- 仓库是自己的正确仓库。
- Production branch 为 main。
- Disable builds 为关闭。
- Build command 为 node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci，且构建变量 SKIP_DEPENDENCY_INSTALL=1 已设置。
- Deploy command 为 npm run deploy。
- 没有 Git 账号连接断开的提示。

如果希望只修改说明文档时不触发 Worker 重建，可以在同一页找到 **Build watch paths**，设置为：

| 项目 | 内容 |
|---|---|
| Include paths（包含路径） | `*` |
| Exclude paths（排除路径） | `*.md`、`*.txt`，分别添加为两条规则 |

这样，单独提交 README、教程或其他 Markdown/TXT 文件时会跳过构建；同一次提交只要还修改了 `src/`、`webapp/`、`package.json` 或其他代码/部署配置，仍会正常构建。Cloudflare 会先应用排除规则，再检查包含规则；空提交，以及一次推送包含大量文件或提交时，平台可能绕过路径过滤并执行构建。页面名称和行为以 Cloudflare 当前界面为准，参考文档见本文末尾的 Workers 自动构建链接。

部署后的项目使用的是自己仓库的代码。上游 Bitkey 更新，不会自动变成自己 Fork 的更新；需要在 GitHub 检查 Sync fork，并先审查差异。若自己改过 R2 配置，更新时保留这些改动。

### 8.2 如何确认触发

1. 先确认要部署的提交在 GitHub Actions CI 全绿（CodeQL/Semgrep/Scorecard 门禁、i18n 校验、测试、Worker 打包 dry-run；见 `.github/CI.md`）。Workers Builds 推送即部署、不等 CI，先推后查等于绕过门禁。
2. 提交或推送修改到 main。
3. Cloudflare → bitkey → Deployments。
4. 找构建历史，必要时点击 View build history。
5. 核对最新提交的说明和提交号。
6. 等待构建及部署成功，再打开网址检查。

Queued 表示排队，Building 表示构建，Deploying 表示发布。没有对应提交的新记录，就不能认定已经触发。

连接仓库前已经推送过的代码，不要依赖恢复连接自动补跑。如果没有新构建记录，可在本地克隆仓库后用空提交触发：

~~~powershell
# 先进入你实际克隆的项目文件夹
cd D:\你的项目目录\bitkey
git commit --allow-empty -m "Trigger Cloudflare deployment"
git push origin main
~~~

不要直接复制示例目录，先换成自己的真实路径。部署失败时查看日志，不要反复删除 Worker、数据库或存储资源。

### 8.3 从旧版本切换到 2.0，以及准备回退

1. 在 Cloudflare 部署历史中记录当前线上版本的 Git 提交号。若 `v1.0` 标签之后还有更新，回退时使用实际部署的提交号。
2. 升级前保存同一时间点的 D1 数据库、当前使用的 KV/R2 文件，以及资源 ID、绑定和运行时密钥。将备份放在仓库之外，并验证恢复方法；只导出条目 JSON/CSV 不等于保存了实例和附件。
3. 从旧算法版本切换时，请为新实例绑定空的 D1 和文件存储，按第 5 节重新注册。不要将旧版实例备份覆盖到新实例。后续同格式更新则保留原绑定和永久运行时密钥。
4. 部署 2.0 后，测试登录、离线解锁、两步验证、条目同步、附件和 Send。注册备份公钥（见 5.5 节），生成格式 4 备份，并用恢复文件在本地演练解密。实例备份不包含 Sends、设备、邀请、会话等，覆盖恢复会清掉这些现有记录，不能单独作为完整回退快照。
5. 若必须回退，先暂停写入，准备匹配的旧代码、D1、文件存储及配置。仅在 Cloudflare 回滚代码或执行 Git 撤销，不会恢复数据；恢复旧快照会丢失快照之后的变更。

2.0 无法直接恢复旧密码库，即使 1.0 的备份也使用格式 3。需要回退时请保留旧版恢复环境，避免在唯一的生产数据库上来回切换。具体兼容性见 [README](./README_ZH.md#本次安全升级与备份兼容性)。

### 8.4 回滚矩阵（现行行为）

| 回滚动作 | 会回退什么 | **不会**回退什么 | 配套步骤 |
|---|---|---|---|
| Cloudflare 版本回滚 / Git 撤销后重新部署（只回滚代码） | Worker 代码与前端资源 | D1 数据与 schema 版本、KV/R2 对象、控制台 Secret、绑定、路由/自定义域名、cron 触发器 | 回滚前确认旧代码能容忍新代码写入的数据/schema；回滚后验证登录、同步与附件。 |
| 撤销 Wrangler 配置（模板或 `wrangler.my.toml`） | 下次部署时的部署形态 | 已部署的任何东西；控制台侧绑定/Secret/路由 | 结构项改动同步两份模板（及 `wrangler.my.toml`）；必须重新部署——只改文件不影响线上。 |
| 关闭 `ENABLE_*` 构建功能 | 重新构建并部署后的功能可用性 | 已存 API key/Send/邀请、现有会话、已下载副本 | 重新构建并部署；仍有效的密钥/链接在重新启用后可继续用。 |
| 还原实例备份归档 | 归档内的保险库/账户数据 | 归档之后的变更；Sends、设备、邀请、会话与 API key 会被**清掉**，备份信任锚被清掉，出站计划在重新激活前保持停用 | V4 先在本地解密；还原后重新注册恢复公钥、重新 pin 签名公钥、重填目的地凭据、重新激活计划，各设备重新登录。演练在隔离实例做，不要在生产做。 |
| 还原 D1 + KV/R2 快照 | 数据库与文件存储回到快照时点 | 快照之后写入的一切；Secret/绑定（除非另行还原） | 还原同一时点、同一实例的匹配集合；切换期间暂停写入。 |
| 回滚 Secret 变更 | 该 Secret 的令牌签名/解密行为 | 用另一值加密的数据 | 没有匹配数据时不要回滚 `ACCOUNT_ENCRYPTION_KEY`/`BACKUP_SETTINGS_ENCRYPTION_KEY`；更换 `JWT_SECRET` 只使已签令牌失效，本身不强制重新登录；须强制重登时删除全部设备以撤销会话。 |
| 回到 2.0 之前/旧格式版本 | 不会自动回退任何东西 | 现行格式数据旧版读不了，旧归档也不能还原进 2.0+ | 保留可信的旧版恢复环境及其独立 D1/存储；不要在生产数据库上来回切换。 |

## 9. 固定资源 ID（必做）、改名与第二实例

仓库自带的配置是**按名称解析资源**的：D1 按 `database_name` 找，KV 由 `scripts/ensure-kv.cjs` 按 Worker 的 `name` 找。按名称解析只适用于首次部署。**首次部署成功后，把固定 ID 写进配置是必做步骤，不是可选的加固建议**——但要写进**本地、被 gitignore 的配置**，不是受跟踪的模板：生产资源 ID 指向你的真实数据库与命名空间，没人应该被迫把它提交进（可能公开的）fork 才能安全部署。

1. 复制模板：PowerShell 用 `Copy-Item wrangler.kv.toml wrangler.my.toml`，POSIX 用 `cp wrangler.kv.toml wrangler.my.toml`。`wrangler.my.toml` 已在 `.gitignore` 中。
2. 在 Cloudflare 控制台记录 D1 Database ID 和 KV Namespace ID，修改 `wrangler.my.toml` 中已有的绑定块（取消模板预留占位行的注释并填入真实 ID）：

~~~toml
[[d1_databases]]
binding = "DB"
database_name = "bitkey-db"
database_id = "替换为你现有数据库的真实ID"

[[kv_namespaces]]
binding = "ATTACHMENTS_KV"
id = "替换为你现有KV命名空间的真实ID"
~~~

3. 用 `npm run deploy:local` 部署（先对 `wrangler.my.toml` 跑 `ensure-kv`，再以 `-c wrangler.my.toml` 部署）；本地开发用同一文件的 `npm run dev:local`。把 `wrangler.my.toml` 与其他恢复材料一起离线备份——它故意不进 git。`npm run deploy:local` / `dev:local` 部署前先跑配置漂移检测：`wrangler.my.toml` 缺失直接报错，其中 `database_id` / KV `id` 缺失或仍是占位符也直接报错（本地部署强制固定 ID），改 R2 绑定、`workers_dev`、`preview_urls` 等结构项只改一份模板（`wrangler.kv.toml` 与 `wrangler.toml` 必须同值，校验器会比较两份模板）或没同步 `wrangler.my.toml`（或反之）也会报错中止——按报错把两边对齐，不要绕过检测。唯一刻意的例外是 KV→R2 迁移期：双绑是允许的，漂移检测只打印迁移警告、不中止，这样 7.5 的「加 R2、保留 KV」顺序用 `deploy:local` 也走得通。

这是修改原来的对应块，不是再追加一套重复绑定；发布前检查 ID 对应的确实是当前在用的数据。已有 KV ID 时项目脚本直接使用它，不再按名称选择；没有固定 ID 时，脚本每次按名称复用或新建命名空间都会打印警告——看到警告先核对，别默认这次部署连的是对的数据。普通 `npm run deploy` 路径下，`ensure-kv` 只把解析出的 ID 写进 `wrangler.deploy.toml`——即为本次部署复制的、被 gitignore 的 `wrangler.kv.toml` 副本——受跟踪模板不会被改动，该副本也不要提交；本地部署仍按上文把 ID 固定到 `wrangler.my.toml`。

资源 ID 是定位资源的标识，不能代替账号授权，但生产 ID 不要提交进任何 fork（私有、公开都不行）：供应链校验器会拒绝受跟踪模板里固定的生产 ID，所以 Cloudflare Workers Builds（Git 集成）部署根本无法 pin ID——构建只能看到仓库、只能按名称解析资源。改名（Worker/资源）或部署第二实例时，把该 Worker 改为本地 `npm run deploy:local` 部署（ID 固定在被 gitignore 的 `wrangler.my.toml` 里），或明确接受按名称解析的风险（改名会新建一个空 KV 命名空间；用默认名的第二实例会悄悄连上生产数据库和生产 KV）。

### 9.1 改名（Worker 或资源改名）

改名正是未固定 ID、按名称解析最容易出事的地方：

- **没有固定 KV `id` 就改 Worker 名，部署脚本会按新名字新建一个空的 KV 命名空间。** 部署会成功、保险库能打开，但所有附件看起来全没了——文件还在旧命名空间里，只是被晾在一边。改名前先在 `wrangler.my.toml` 固定现有 KV `id`（和 `database_id`）；已经中招的，把旧命名空间的 ID 固定回去重新部署即可重新挂上。
- 只改 `database_name` 而不写 `database_id`，同样会让 Worker 连到另一个（新建的或别人的）数据库，而不是存着你保险库的那个。
- 只在控制台改名也不够：下一次部署会用部署所用 Wrangler 文件里的 `name` 覆盖。在 `wrangler.my.toml` 里改名、改之前 ID 已固定，并用 `npm run deploy:local` 部署；Git 集成构建无法 pin ID（见上），在 Git 集成下改名会按新名字解析 KV——先切到 `deploy:local`，或明确接受按名称解析的风险。

### 9.2 在同一账号部署第二实例

测试、预发、给家人单独开一个实例等第二实例，只要在同一个 Cloudflare 账号里，就**不能**复用生产的名字或 ID：

- 用默认名（`bitkey` / `bitkey-db`）且不固定 ID 时，第二实例按 `database_name` 解析 D1、按 Worker 名解析 KV——**会悄悄连上生产数据库和生产附件命名空间**。之后在“测试”实例里的写入、还原、管理操作，动的都是线上真实数据。
- 把已经固定好生产 ID 的配置整份复制过去同样危险：复制品按 ID 直连生产。绝不要把 `wrangler.my.toml`（或固定的生产 ID）抄进另一个实例。第二实例要用**单独一份仓库 checkout**，在那份 checkout 里从干净模板另起：把 `wrangler.kv.toml` 复制为 `wrangler.my.toml`，并在其中固定第二实例自己的 ID。不要在生产 checkout 里另起一个不同文件名的本地配置——`deploy:local` / `dev:local` 与配置漂移检测只认 `wrangler.my.toml`，换名的文件要么根本不会被部署、要么绕过检测，看起来配好了其实没生效。
- 第二实例要有自己独立的 Worker `name`、独立的 `database_name` **和** `database_id`、独立的 KV 命名空间 `id`（写在它自己那份 checkout 的 `wrangler.my.toml` 里），并从那份 checkout 用 `npm run deploy:local` 部署（漂移检测会校验该实例固定的 ID 与模板是否一致），运行时密钥（`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`BACKUP_SETTINGS_ENCRYPTION_KEY`、`ADMIN_SETUP_KEY`）和备份恢复密钥也全部独立。注册它的第一个管理员之前，先在 Bindings 页面核对指向的确实是新资源。

## 10. 常见问题

### 一直提示 JWT_SECRET 缺失

检查是否添加到了 Worker 运行时 Variables and Secrets，并选择 Secret。不要只加到 Build variables。保存后应用/部署配置。

### R2 bucket not found / code 10085

桶不存在、账号不一致或 bucket_name 拼写不一致。默认 KV 用户应检查是否误加了 R2 绑定；选择 R2 的用户先创建对应桶，再部署。

### 部署日志出现 KV 命名空间重复 / code 10014

先确认部署命令使用 npm run deploy 或 npm run deploy:kv，而不是绕过项目脚本。已有 KV 时，核对命名空间名称、所属账号和 ID；必要时按第 9 节固定正确 ID。

### 没有产生 KV 命名空间

从零部署后应有三样东西：Worker、D1 数据库 `bitkey-db`、绑定为 `ATTACHMENTS_KV` 的 KV 命名空间 `bitkey`。如果只有 Worker 和 D1，说明 KV 创建步骤没跑或没权限。先查 Workers Builds 设置：Build command 填 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` 且构建变量 `SKIP_DEPENDENCY_INSTALL=1` 已设置，Deploy command 填 `npm run deploy`（不要填 `npx wrangler deploy`，那会绕过负责创建/绑定 KV 的 `scripts/ensure-kv.cjs`）。构建日志应出现 `[ensure-kv] created namespace` 或 `reusing existing namespace`；若出现 `[ensure-kv] FAILED`，给 Workers Builds 的 API Token 加 Workers KV Storage Edit 权限。手动创建：Cloudflare 控制台 → Storage & databases → KV → 创建名为 `bitkey`（或你的 Worker 名）的命名空间 → 打开 Worker → Settings → Bindings → 添加 KV namespace 绑定，绑定名 `ATTACHMENTS_KV`，指向该命名空间 → 重新部署。之后按第 9 节固定命名空间 ID。

### 构建报 Node 版本不符合要求

仓库 package.json 的 engines 是实际依据。2.2.0 的 engines 为 Node `^22.23.4 || ^24.22.1 || ^26.12.1`（例如可选择 Node 24.22.1 或兼容的后续 24.x 版本；不要使用更低的 24.x）。Cloudflare 支持构建环境版本配置，可按其界面/文档设置 NODE_VERSION 后重新构建。不要为了消除提示把 engines 随意删掉。

### 推送了，Cloudflare 没更新

检查 GitHub 是否真有新提交、连接是否正常、生产分支是否为 main、Disable builds 是否关闭，以及构建历史是否出现对应提交。只改本地文件没有 push，不会触发云端部署。

### 部署成功，但浏览器仍是旧 Logo 或旧页面

先核对当前生效部署是否对应最新提交，再尝试 Ctrl + F5 或无痕窗口。安装为应用/PWA 的用户可先关闭后重新打开。不要一开始就清除全部站点数据，因为其中可能有离线数据；确认在线可登录及同步后再排查缓存。

### 后续注册为什么要求邀请码

只要还有账户存在，首管理员初始化就保持关闭。重新部署 Worker 不会清空 D1，也不会重新开启首次注册；只有账户被全部删除后初始化才会重新开放，且仍须凭 `ADMIN_SETUP_KEY`。若已开启邀请注册（`ENABLE_INVITES=1`，默认关闭），后续用户凭管理员发放的邀请码注册；未开启时注册一律 403，这是默认状态，不是故障。

### 备份端点重定向或使用 HTTP

直接配置最终的 HTTPS 地址。Bitkey 2.0 拒绝重定向以及私有或本地备份目的地。仅靠 URL 检查无法完全防止 DNS 重绑定。

### GitHub 提示 main 分支未保护

它不是部署错误。个人维护可设置保护 main 的规则，启用限制删除和禁止强制推送；不强制 PR 的情况下仍可正常推送更新。

### node_modules、.git、.wrangler 要上传吗

- node_modules：不上传，由构建环境安装依赖。
- .git：不用通过网页上传，它是本地 Git 元数据。
- .wrangler：不上传，是本地运行状态。
- .github、.gitignore 等：可能是项目必须文件，不能因为以点开头就全部删除。
- 密钥文件、.env、真实备份与数据库文件：不要上传到公开仓库。

## 11. 泄露止血：user key 疑似泄露时怎么办

**user key** 是真正加密保险库条目的钥匙；主密码只是把它的一个副本包起来（加密封装）。这个区别决定了泄露后什么有用、什么没用：

- **改主密码不等于轮换 user key。** 改密码只是用新密码重新封装*同一把* user key。已经拿到泄露 user key 的人，只要再有任意一份密文副本（客户端同步缓存、导出文件、旧备份），照样能解密，改多少次密码都没用。
- **先原地轮换 user key。** 设置 → 主密码 →「轮换保险库加密钥匙」（见本教程文末「轮换保险库加密钥匙（仅紧急时）」）会生成全新的 user key 并全量重加密、原子提交；所有设备登出，旧备份作废。已被复制走的旧密文仍能用泄露的钥匙解密，所以轮换止的是未来、不是过去——下面步骤照样要做。只有轮换跑不了时（例如有直接用旧钥匙加密的 legacy 附件挡住且无法先移除），才退回迁到新账号（新账号会生成新的 user key）。

止血步骤，按顺序：

1. **原地轮换保险库加密钥匙**（见上），然后在可信设备上重新登录并立即重新备份。
2. **切断在线访问。** 改主密码、撤销会话与受信设备、轮换或删除个人 API key、重置二步验证与恢复码。这能挡住新的登录，但消除不了泄露本身。
3. **按全部条目已泄露处理。** 到各服务源头轮换凭据本身——先邮箱和金融账号，再其余全部：密码、TOTP 种子、Passkey、API key、SSH 密钥。只改保险库里存的那份没有任何作用。
4. **销毁旧密文。** 删除旧 user key 下生成的所有备份与导出；旧归档用泄露的钥匙永远能解。若暴露范围可能包括备份恢复私钥或 signer 材料，一并生成新的恢复密钥、重新 pin 签名公钥、重新做备份。
5. **若实例本身被攻破**，还要轮换 `JWT_SECRET`——轮换本身只使已签令牌失效、不强制重新登录，须删除全部设备以撤销会话（先完成一次备份导出或读取签名公钥，触发 signer 重封装，见 README 升级步骤），并按同一假设审查 `ACCOUNT_ENCRYPTION_KEY` / `BACKUP_SETTINGS_ENCRYPTION_KEY`：它们保护过的东西要重新签发，而不是只换封装。

服务端密钥轮换矩阵（轮换后什么失效、要重做什么）：

| 轮换的钥匙 | 立即影响 | 必须跟进 |
|---|---|---|
| `JWT_SECRET` | 已签令牌失效；signer/设置封装可能需重封装 | 跑一次备份导出或读取签名公钥触发重封装；各设备重新登录 |
| `ACCOUNT_ENCRYPTION_KEY` | 已封装的 signer/设置/恢复行可能解不开 | 重置签名钥匙（两腿）、重新注册恢复密钥、重新 pin、重填目的地凭据、新备份+演练 |
| `BACKUP_SETTINGS_ENCRYPTION_KEY` | 已保存的目的地凭据解不开 | 重填目的地凭据并验证一次备份 |
| `BACKUP_ENCRYPTION_KEY` | 用旧钥匙做的内层备份无法恢复 | 只要那些备份还在，旧钥匙就离线保留；新备份用新钥匙 |
| `ADMIN_SETUP_KEY` | 仅首管理员注册前使用 | 注册后删除；确需重开 setup 时才设新的 |

不要因为“已经改过密码”就继续用旧 user key——本节防的正是这种情况。

## 12. 日常使用建议

- 首次部署后立即注册管理员，并启用可用的两步验证，安全保存恢复码。
- 定期备份，并实际测试恢复。不要把“Cloudflare 有数据”和“自己有可恢复备份”混为一谈。
- 所有账户统一使用 Argon2id，固定迭代 6 次、内存 256 MiB、并行度 4。设置页只读，预登录对所有邮箱返回相同的 KDF 参数。其他账户参数无法用于登录或实例恢复。参数变更后旧账户需删库重新注册再导入。iOS 自动填充扩展中输入主密码可能因扩展内存上限崩溃；人脸解锁不跑 Argon2id，不受影响。
- 密码保护的 JSON 及 ZIP 中的加密 JSON 使用 Argon2id 时，要求迭代 6 至 10 次、内存 32 至 256 MiB、并行度 4 至 16。参数过低或使用旧版 Bitkey 盐值的文件无法导入，请从来源密码库重新导出。输入文件密码时请保留首尾空格。
- 在可信设备的账户设置中勾选“在此设备启用离线解锁”，联网重新登录并完成同步。锁定后断网测试能否打开已同步条目。退出登录、清除浏览器数据或首次在新设备上使用时需要联网。
- 修改主密码或两步验证后，按提示重新登录各客户端。若启用了个人 API key，轮换密钥会撤销会话。
- 不要向陌生人提供主密码、JWT_SECRET、Cloudflare API Token 或浏览器完整登录令牌。
- 使用公共仓库时，发布教程和配置示例即可，真实敏感值只放运行时 Secret 或自己的安全记录中。
- 移动推送默认关闭：服务器不再自动向 Bitwarden 注册 installation，也不再中继同步通知；登录、同步、自动填充不受影响，手机打开 App 时拉取。需要推送时加 Secret（不要用文本变量）`ENABLE_PUSH_RELAY=1`（且已设 `ACCOUNT_ENCRYPTION_KEY` Secret）后重新部署；已有 installation 凭据会自动加密迁移。
- 恢复备份必须确认归档导出时间（exportedAt），超过 7 天的旧档有回滚警告。注册备份恢复公钥必须用恢复私钥应答挑战（面板里重输恢复口令）。轮换 `ACCOUNT_ENCRYPTION_KEY`/`JWT_SECRET` 后备份 signer 解不开时，用 step-up 保护的 signer reset 端点恢复。pin 的 signer keyId 必须等于公钥 SHA-256 指纹。
- 恢复码用于 step-up 后立即轮换，务必保存新码；停用全部二步验证后旧码作废；无因子时不能预生成恢复码；启用首个因子时发放新码。
- 明文导入现在真正导入密码历史（每条最多 100 条）；源附件无法携带时弹窗警告计数，需手动迁移。明文导出遇任一字段解密失败整单中止，不再混入密文；损坏条目改用账号加密导出。导入失败直接重试安全、不翻倍；官方客户端重复导入同一文件为 no-op。
- 变更设备信任材料须主密码（有二步验证还需 step-up）；deactivate 或删除单个设备须主密码加 step-up。两者都在 Web Vault 操作。无变更的设备重注册不受影响。设备 identifier 上限 128 字符且限字符集，每用户最多 100 台设备（重注册已有设备永远可以；达上限时全新设备仍可登录同步，但不会建设备行、也没有信任材料，删掉一台后恢复）。改设备名/类型必须由该设备本身发起，唯 Web Vault 给其他设备改备注名走主密码 + step-up。设备列表分页上限 500，超出用 continuation token 翻页。WebDAV 凭据按 UTF-8 Basic auth 发送，非 ASCII 用户名/密码可用；WebDAV 用户名不得含冒号，保存时会被拒绝。撤销设备信任（单个或全部）、批量 untrust、清除设备推送 token、删除全部设备，同样须在 Web Vault 提供主密码 + step-up；官方客户端不带 proof 会被拒绝（登录、同步、自动填充与本地登出不受影响）。整实例恢复进行期间，所有写请求一律返回 `503`（读请求照常，仅恢复端点本身豁免），定时回收站/过期 Send 清理也会暂停——等恢复完成后再重试，不要把 `503` 当数据丢失。
- 永久删除（回收站单条或批量）、删除已完成附件、改写已有附件的加密文件名/密钥（经 metadata 端点或 cipher 更新内嵌元数据；原样回传已存值仍只需 session）、删除 Send（单条或批量）、把 Send 删除日期提前、去掉或更改 Send 的密码/auth 保护、重新启用已停用的 Send 或放宽其访问限制（调高 maxAccessCount 或清除为无限、延长或清除 expirationDate）、删除文件夹（单条或批量）、关闭条目的主密码二次确认（reprompt 1→0）、改写 cipher 或 Send 的 key、揭示 Send 已隐藏的创建者邮箱（hideEmail true→false/null），须主密码（有二步验证还需 step-up）——在 Web Vault 操作，界面会索取证明（批量一次证明覆盖整批，空批量为 no-op）。官方 Bitwarden 客户端无法在这几个端点提供证明，会被拒绝并提示改用 Web Vault；仅凭被盗 session 不再能不可逆销毁条目或 Send、清空文件夹组织、剥掉条目的 reprompt 保护、剥掉 Send 密码、揭示其创建者邮箱、或复活你已围起来的 Send。软删除、恢复、普通编辑（含不改 Send 密码、或延长 Send 删除日期的编辑）、回滚尚未完成的附件上传，仍只需 session，登录/同步/自动填充不受影响。附件删除先删元数据行、后删存储 blob，失败可重试。Web Vault 下载发现旧版附件格式时，会先索取该证明再修复附件元数据；取消仍可下载文件，并提示修复已延后，之后再次下载可收集证明补完修复。Send 删除日期在创建与更新时都必须是未来时间（过去日期直接拒绝，不当作立即删除）；创建时选近日期没问题，但把已有 Send 的删除日期提前按删除处理、须同一套证明——在 Web Vault 编辑时缩短删除天数，界面会索取证明。放宽 Send 访问限制（重新启用、调高或取消 maxAccessCount 上限、延长或清除过期日期）同理：界面仅在编辑实际放宽访问时索取证明，收紧或不改限制仍只需 session，未改动的过期日期按已存值原样回传、不会被误判为延长。打开 reprompt/hideEmail、原样回传已存 reprompt/hideEmail/key、或省略这些字段，同样只需 session；Web Vault 编辑 Send 时把已存 hideEmail 原样回传，关闭 reprompt 或首次保存展开的 sealed 旧条目（会改写其 key）时界面索取证明——该次保存与删除附件各需一次一次性证明，请分开保存。Send 文件上传共用 D1 一次性 claim（登录后与签名 token 两条路线、KV 与 R2 皆然），并发上传不会互相覆盖，已完成或升级前创建的文件 Send 不能再覆盖已存 blob；升级前请先完成正在进行的文件 Send 上传，跨版本未完成的需删掉重建。备份中心列远程备份须输入主密码（POST 携带、永不放 URL；浏览不消耗 step-up 码，下载/删除/恢复仍须 step-up），邀请码审计只记 SHA-256 邀请 id、永不记明文码。
- Card/Identity 字段与附件文件名/密钥必须是加密串，明文会被拒绝（官方客户端无影响）。Send 过删除日期后被清理、不可编辑复活，延长须在到期前改。文件 Send 最大访问次数 N 恰好可下载 N 次。

- 备份/恢复加固：恢复 promotion 中途失败时，备份信任锚保留不清掉，重跑同一次恢复即可完成——不要先重新注册密钥。D1 读失败时写请求返回 `503`，不在残缺状态上写入，稍后重试。旧的无签名远程附件索引不被信任：首次备份会全量重传附件 blob 并跳过一轮 prune，签名索引之前的旧归档不再自动清理，须到目的地手动删除。备份运行中退役恢复钥匙、改备份目的地或关计划会中止并报错；等本轮跑完再重试。无签名哈希的 legacy 外部附件恢复时只做 size-only 校验并给出警告，请自行核对。远程恢复内存有界（流式处理），大归档无需装进 Worker 内存。
- 恢复码与设备：deactivate 或删除单个设备须主密码加 step-up，在 Web Vault 操作（官方客户端会被拒绝；登录/同步/自动填充不受影响）。批量移除所选设备时 step-up 码为一次性、一个码覆盖不了多台，前端会直接拒绝——逐台删除或用删除全部设备。2FA 恢复剥掉全部因子后不发新恢复码；下一首因子绑定时才铸新码。`recover-2fa` 受账号预算限制，5 次/小时。TOTP 验证收紧：登录与 step-up 的 TOTP 猜测预算 5 次/小时（成功退还，主密码预算同为 5 次/小时），窗口为当前 30 秒 ±1 步，容忍验证器与服务器的小幅时钟偏差。条目内容改写超过 20 次/小时须主密码 + step-up（Web Vault 会弹窗索取并重试一次；官方客户端被拒，改用 Web Vault）。设备注册并发冲突返回 `409`，重试注册即可。
- 部署/CI：`npm run deploy`（及 `deploy:kv`）部署前跑本地 lockfile/域名/双模板配置校验（几秒，不要求 `wrangler.my.toml`；明文 `[vars]` 密钥、未知 section、双模板不一致会被拦下），`deploy:local` 另跑含本地副本的配置漂移检测；双 tsc、全测试与 registry 联网校验在 GitHub Actions CI 里跑，CI 红的提交不要部署，也不要用裸 `wrangler deploy` 绕过。域名同步 job 因上游大改动失败时，须人工核对上游 diff 后本地加 `--allow-large-change` 重跑。`package-lock.json` 中的 npm alias（`foo: npm:bar`）会被供应链校验拒绝，请用真实包名。
- 导入导出：导入到单个文件夹不再自动归档条目。组织导出导入时 collections 变为文件夹（组织条目及其附件一并包含）。文件内完全重复条目默认跳过（取消勾选则全部导入）；库内已有重复不检测，重复导入同一文件会产生新副本。大导入自动分片，每片至多 1000 条、4 MiB。长笔记上限放宽至约 75KB 明文。加密 ZIP 的 KDF 弱（ZIP 格式固定 PBKDF2-HMAC-SHA1、1000 次）且文件名明文可见：用长且唯一的 ZIP 密码，或优先密码保护 JSON。Dashlane/NordPass 的字段（备注、额外字段、分类）在格式携带时予以保留。
- 配置：已知 dummy/占位密钥会被服务端拒绝（fail-closed），须生成真随机密钥，绝不要把 `.dev.vars.example` 的值部署上线。KV 与 R2 双绑时写 R2、读回退 KV、删两边并给出警告；迁移完成后删掉旧绑定。`HIDE_WEB_VAULT=1` 只隐藏 Web Vault 界面，不影响官方客户端的 Passkey connector。CSV 公式中和有一个例外：密码与 TOTP 列永不中和（逐字节保留以便再导入），所以绝不要用电子表格打开 CSV 导出。新绑 TOTP 注册密钥至少 16 个 base32 字符。锁屏后 Send/invite 链接不再写入剪贴板。

- 存储迁移与本地配置：KV 与 R2 双绑时新文件写 R2、读取先查 R2 未命中回退 KV、删除两边都删，并在日志警告——这是迁移期状态，不是终态。正确顺序：先做可恢复备份 → 加 R2 绑定但**保留** KV 绑定部署 → 把 KV 对象按相同键名复制到 R2（正确处理原 KV 元数据）→ 核对数量、大小并抽查旧附件与文件 Send 下载 → 确认无误后才从所有 Wrangler 配置（含 `wrangler.my.toml`）删掉 `ATTACHMENTS_KV` 绑定再部署。复制完成前就删 KV 绑定，旧附件会成孤儿：字节还在原 KV 命名空间里、Worker 够不着，把同一命名空间重新绑回即可恢复；双绑期间孤儿清理只扫 R2，不会替你清 KV 残留。改 R2 绑定、`workers_dev` 等结构项时，两份 Wrangler 模板与本地 `wrangler.my.toml` 必须同步改同一项；`npm run deploy:local` / `dev:local` 先跑配置漂移检测，`wrangler.my.toml` 缺失或与模板结构不一致会直接报错中止——按报错补齐，不要绕过检测。Workers Builds 的 Build command 填 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci` 并设置构建变量 `SKIP_DEPENDENCY_INSTALL=1`，不要再填 `npm run build` 或裸 `npm run build:ci`。
- 占位密钥：`JWT_SECRET`、`ACCOUNT_ENCRYPTION_KEY`、`BACKUP_SETTINGS_ENCRYPTION_KEY`、`BACKUP_ENCRYPTION_KEY`、`ADMIN_SETUP_KEY` 任一为已知 dummy/占位值（含 `.dev.vars.example` 原值），全站请求返回 `500`，且 cron 全部跳过——定时备份、回收站/过期 Send 清理、维护清扫都不跑，实例不会自己备份。占位值必须换成真随机值；暂时不用远程备份就不要设置 `BACKUP_SETTINGS_ENCRYPTION_KEY`/`BACKUP_ENCRYPTION_KEY`，注册完成后 `ADMIN_SETUP_KEY` 直接删除，不要留占位。看到全站 `500` 先查这几把钥匙，不要先怀疑数据库。
- 部署/CI 门禁：GitHub Actions CI 跑 `npm ci` + 供应链/registry 校验 + 双 tsc（服务端 + webapp）+ 全测试；Workers Builds 设构建变量 `SKIP_DEPENDENCY_INSTALL=1`、构建命令为 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry && npm ci --legacy-peer-deps && npm run build:ci`，即 lockfile 先做本地与 registry 双校验、通过后才 `npm ci`，再由 `npm run build:ci` 跑本地 lockfile/域名/双模板配置校验（不要求 `wrangler.my.toml`）并构建前端资源；`npm run deploy` 同样先跑这三项本地校验。CI 红的提交不要部署，也不要用裸 `wrangler deploy` 绕过。从零部署第一次访问会直接进管理员注册页（Secret 还没设也一样）——先设好 Secret 再注册，没设好提交会被服务端拒绝。是否已注册只看 D1（是否还有账户），与 KV 绑定无关，重新添加 KV 变量不会改变注册判定；若停在登录页，打开 `/api/web-bootstrap` 看返回：未注册应为 `registrationInviteRequired:false`，返回 500 是通用数据库初始化失败提示（具体原因只记服务端日志，不回给未登录调用者），先查四把钥匙与 D1 绑定，不要反复改 KV。
- 备份/恢复补充：恢复进行期间，长写操作的写点若落在恢复窗口内会返回 `503`，等恢复完成后重试，不要当数据丢失。远程备份归档预计解压超过 64 MiB（以附件为主）时，附件字节改存备份目的地的外部 blob，归档本身不自包含：只拷走归档文件恢复不了附件，必须从同一目的地恢复，或用恢复 CLI 合并 blob（`--external-blobs-dir`，见下 Deep360 说明）；只保留归档文件会丢附件。本地导出超过上限直接报错——改用远程备份（走外部 blob）或导出不含附件的版本。会话、审计、trusted 等表有硬上限，cron 维护清扫自动裁剪；没有元数据行的孤儿附件 blob 由 cron 自动删除（双绑时只扫 R2，见上）。审计日志保留选「永久保留」或「不限制条数」仍受该硬上限约束：每位操作者最多保留最新 50,000 条。
- 导入补充：大导入分片按字节切，不只按条数，单片不会过大。NodeWarden JSON 导入上限 256 MiB，超大改用 ZIP 导入。文件内重复条目被跳过时，其附件挂到保留的那份副本上，不再随重复条目一起丢。超长文件夹名在导入前预检警告，先改名再导入可避免中途失败。约 8 KB 的笔记不再误报超限。
- 认证与界面补充：删除 YubiKey 只停用 YubiKey 本身，TOTP、Passkey 等其他二步因子不受影响，不会被连带关掉。批量移动/归档/软删除一小时内受影响条目超过 20 个须 step-up；文本 Send 覆写内容、延后删除日期一小时超过 20 次须 step-up。官方客户端超限会被拒，改用 Web Vault 完成（界面会索取证明）；登录、同步、自动填充不受影响。界面语言缺某个翻译键时回退英文显示，不会空白或显示键名。Web Vault 登录表单有可选 TOTP 验证码框：已启用 TOTP 时可与主密码一次提交，省一轮两步验证请求；填错或过期仍会进入原两步验证流程，不填则与旧流程相同。
- 安全完善（IP 分类 / Passkey 二步 UV / 资源 ID）：备份目的地、图标代理、WebAuthn 允许源与 DNS 解析结果共用同一套 IP 分类——回环、私网、链路本地、CGNAT、文档/基准/特殊用途段、IPv4-mapped/compatible、NAT64 与 6to4 内嵌地址一律拒绝，IPv6 只放行全球单播 2000::/3 内的正常地址，无法解析的 IP 形式默认拒绝；正常公网备份端点与域名不受影响。Passkey 二步验证现在强制用户验证（UV）：注册与登录断言都要求 PIN/指纹/人脸，服务端同时校验 userVerified，只支持触摸的老式 FIDO 密钥将无法再用于 Passkey 二步验证（主密码、TOTP、YubiKey 不受影响，官方客户端的 PIN/生物识别照常）。生产 D1/KV 资源 ID 固定方式不变：写进本地被 gitignore 的 `wrangler.my.toml` 并用 `npm run deploy:local` 部署（缺失/占位 ID 会中止）；Git 集成构建无法 pin ID（校验器拒绝受跟踪模板里固定的生产 ID）、只能按名称解析——改名或第二实例时切到本地 `npm run deploy:local`，或明确接受按名称解析的风险；生产 ID 不要提交进任何 fork，也不要填假 ID。
- deep840 校验收紧：备份目的地改账号或路径时需重新输入凭据（只改显示名等不影响）；条目 type/name、文件夹空名、Send 日期与密码迭代次数、TOTP 密钥长度等非法值会被拒绝，正常客户端不受影响。网站图标变量已从模板移除（默认关闭不变）。

- Deep360（配置/CI/认证残余）：cron 触发器首次部署即生效，但定时备份、回收站/过期 Send 清理、维护上限清扫与孤儿 blob 清理在「无 dummy 密钥、`JWT_SECRET` 已设置且足够强、首管理员注册完成」之前都是 no-op——注册前仍须核对绑定，因为闸门分不清你的数据库与用默认名误连的已注册数据库。配置漂移检测现在会比较 `workers_dev`/`preview_urls`、强制 `wrangler.my.toml` 固定 `database_id`/KV `id`（缺失或占位符会中止 `deploy:local`/`dev:local`），并允许 KV+R2 双绑迁移状态（只警告不中止；两个都不绑仍报错；本地删掉模板仍有的绑定算漂移）。Lockfile 校验把 peer 依赖绑定到其声明范围：只经 peer 边可达的包不能再以任意版本入图，非 optional 的 peer 缺失报错，optional peer 只要存在也必须满足范围。备份恢复演练在隔离实例做（独立 Worker/D1/存储/Secret）；把演练归档恢复回生产会清掉刚建的信任锚，之后须重新注册恢复公钥、重新 pin 签名公钥、重填目的地凭据并核对一次新备份。已签名的账户密钥对可与针对新密钥对的新 account signatures（新签名）成套原子轮换（只换密钥对或包裹 user key、保留旧签名会被拒绝）；任何密钥轮换还会清掉受信设备与账户 Passkey PRF 副本里旧 user key 的包裹，轮换后须重新信任设备、重新启用 Passkey 直接解锁——Passkey 凭据本身登录/二步验证仍有效。主密码正确后二步验证失败（TOTP/YubiKey/Passkey/恢复码/remember token）现在会写审计日志（采样、只记 provider 与原因、永不记提交的 token），用恢复码剥掉全部因子也会写一条 security 级审计事件。

- Deep360（备份/恢复）：外部附件归档（附件字节以 blob 形式存在目的地）现在有两条完整恢复路径——用恢复 CLI 解密后，在备份中心导入解密归档时选好存放 blob 的目的地（服务器拉取并校验哈希；远程检查会在恢复前展示这条指引），或用 CLI 合并下载的 `attachments/` blob（`--external-blobs-dir`）再导入合并后的归档。不选目的地直接导入未合并归档会被拒绝并给出指引，不再静默恢复成无附件。签名 pin 现在带 MAC 认证：旧 pin 或被注入的 pin 不受信任，须重新 pin（先带外核对签名公钥）。远程附件索引若未通过认证（旧版未签名、被篡改、未知签名者、目的地不符或被回滚），会按当前状态重建、重新上传 blob，并且本轮跳过保留期 prune——旧归档此后不会被自动 prune，须在目的地手动删除。定时备份每次 cron 调用只跑一遍（积压靠后续 tick 消化，不在单次调用里循环）。同步跳过现在会对目的地已有 blob 逐个 stat 验证，附件多的备份远程 stat 请求约翻倍——运行更慢、WebDAV/S3 请求更多，换取永不跳过缺失或被替换的 blob。
- Deep360（导入）：UTF-16 CSV（有无 BOM 均可）可正确解码，无效文本会明确报错而不是导入乱码。URI 去重在 scheme/host 之后大小写敏感，且永不截断长 URI。条目只能住一个文件夹之外的额外标签/文件夹/集合全部保留为自定义字段，并在导入汇总中计数。登录设置（加载时自动填充、HTTP 认证标记、密码修订日期）经明文 JSON/CSV 导出再导入可往返保留。默认去重保留放在不同文件夹的相同内容。只能靠 id 模糊匹配的 ZIP 附件会让导入失败，而不是猜一个条目挂上去。Proton Pass 的 `extraFields` 对笔记、卡片、身份条目也保留，不再只有登录条目。
- Deep360（配额/生命周期）：每用户行数上限与字节配额同时生效（条目 20000、文件夹 2000、Send 2000；用量计数是派生状态，schema 启动时对账，缩小行永远允许）。单条软删除/归档与批量操作共用同一量预算：一小时内受影响条目超过 20 条须在 Web Vault 输入主密码加 step-up。孤儿 blob 清扫只在完成初始化、保险库非空、且（KV 无上传时间时）有年龄证据时才运行——空保险库指向旧 blob 后端不会删任何东西。废弃的 pending/claimed 附件与 Send 上传在 2 小时后回收（deep19440；正常上传分钟级完成）。账户尝试预算窗口是锚定的（失败不会滑动窗口），已认证的证明尝试（主密码验证、step-up）与未认证登录猜测分开计数，两边互不锁死对方。
- Deep360（Web Vault）：离线解锁到期时间绑定在加密的离线 profile 内——改本地存的到期时间不能再续 30 天窗口，此绑定之前的离线记录（含旧 v1）会被丢弃，须联网登录一次重新保存。离线保险库快照带密钥完整性链：篡改（包括翻 reprompt 标记或改 saved-at 时钟）、回滚到旧快照、或绑定前的旧快照都会清缓存并要求联网同步；轮换保险库密钥同样使旧快照失效。`HIDE_WEB_VAULT=1` 现在还会退役已安装的 PWA service worker（自毁 worker 清缓存并把客户端刷新到隐藏的 404），不再让缓存外壳继续提供界面。Reprompt 条目被排除在密码健康报告与重复检测之外，两者都不能用来探测受门控的密码。放宽自动锁——延长超时（尤其是「永不」）或把超时动作从退出登录改成锁定——须输入主密码证明（收紧不需要），且更改设置不会重置空闲计时。

- Deep480（备份信任）：自有 signer 钥匙与恢复公钥行现在与 signer pin 一样带 MAC 认证。升级后备份会先 fail-closed，须用同一把恢复钥匙重新注册一次（主密码+step-up+持有证明），或退役后注册新钥匙；自有 signer 行靠密封私钥自证，无需操作。轮换 `ACCOUNT_ENCRYPTION_KEY` 同样须重新注册恢复钥匙、重新 pin 或 reset signer。远程索引丢失或目的地凭据轮换后，归档注册表靠扫描目的地并逐个验签名重建（伪造/损坏归档永不注册）；仅轮换凭据不再使索引失效。外部 blob 跳过前验哈希、上传后回读验证（目的地带宽增加；同尺寸损坏 blob 会重传而非静默保留）。定时备份与 purge 在同一租约下串行，purge 期间手动备份可能得 `409`，重试即可。
- Deep480（导入/Web Vault）：分块导入会在每个含其条目的 chunk 重复带上被引用文件夹（大导入可能建多个同名文件夹，每 chunk 一个；条目不再丢文件夹）。越界的捆绑附件索引计入失败附件。Keeper 额外文件夹与 Passman 额外标签保留为自定义字段并计数。离线快照 MAC 恒以保险库加密钥匙为键：v2 之前的快照首次加载即清除、联网同步一次重建；service worker 只缓存路径/类型校验通过的 shell 与静态资源（未知文件导航离线返回 503）。敏感 Settings 弹窗跨锁定未提交会被丢弃，不会在锁定后落盘。
- Deep480（配额/CI/认证）：未认证临时表有硬行数上限，且永不驱逐活的账号/Send 尝试预算或锁定行；维护上限扫描改每小时/每日（过期删除仍即时）；multipart 上传按声明大小流式封顶（超限在缓冲前 `400`/`413`）。CI 把 lockfile 传递边绑定到 registry 元数据（`--lockfile-registry`，已含在默认校验运行中），`ensure-kv` 在顶层 Worker `name` 解析不了时 fail-closed（单引号名字可解析）。经条目全量更新归档计入 20 次/小时批量预算。Web Vault 按浏览器 pin 账号签名锚点：锚点变化会带指纹弹确认、锚点被剥离直接拒绝、清站点数据后下次登录重新 pin。上传仍 pending/claimed 的文件 Send 不可访问且不消耗 `maxAccessCount`。Push relay 凭据原子写入，错位的旧凭据对会在下次推送/设备注册时自动重注册自愈。

- Deep600（备份信任）：签名归档的复制/改名副本不再计入保留份数，无法挤掉真实历史；注册表重建验不过的伪造归档会被负缓存退避，不再每轮重复下载。信任锚行带 MAC 绑定的 epoch：重放旧 signer/恢复钥匙/pin 行不能撤销 reset、退役或 unpin。若备份 signer 解不开（如轮换 `ACCOUNT_ENCRYPTION_KEY` 后），signer reset 不再自动 pin 旧 signer——须带外确认其公钥后经 trusted-signer 手动 pin，旧归档才恢复可验。含重复 ZIP 条目的归档会被拒绝。
- Deep600（Web Vault/导入）：离线快照 MAC 在所有路径都由保险库加密钥匙派生；旧版本存的快照会被清除，联网同步一次重建。账号签名锚 pin 绑稳定账号 id（改 email 不再重开首次 pin；升级后下次登录重新 pin 一次，pin 不符阻断登录）。导入中过长文件夹名只跳过该文件夹（其条目无文件夹导入并在汇总计数），不再整批中止。
- Deep600（配额/CI/其他）：孤儿 blob 清扫覆盖无引用 Send 文件与超过 7 天的 restore-staging。会跑 `npm ci` 的部署/CI 路径先做 lockfile registry 校验。Yubico 校验 URL 必须是 https。等效域名把公共/多租户后缀（如 `github.io`、`atlassian.net`）当后缀，永不当共享可注册域名。

- 登录 KDF 提速（行为变化）：Web Vault 主密钥派生改用 WebAssembly 版 Argon2id，参数与账户配置一致（迭代 6 次、256 MiB、并行度 4）、输出逐字节一致，WebAssembly 不可用时自动回退纯 JS 版。CSP `script-src` 增加 `'wasm-unsafe-eval'`（仅允许编译 WebAssembly，`eval()` 仍被拦截）。密码、保险库与兼容性无变化。
- 首次登录提速与剪贴板（行为变化）：Web Vault 登录不再先发 prelogin 请求（账号 KDF 参数固定，本地直接派生，参数与强度不变），Argon2id 让出主线程的间隔放宽，服务端登录的独立数据库操作并行执行，PWA 首次安装不再并行预缓存全部语言包（只缓存实际用到的语言，首次访问后离线打开可能先显示英文、联网打开一次后恢复）。复制的密钥定时清除剪贴板时不再主动读取剪贴板触发浏览器授权弹窗：仅在已授予剪贴板读取权限时才核对清除，未授予时延后到锁定/登出/关页时无条件清空（best-effort：关页时浏览器未必让异步剪贴板写入完成，关页不保证密钥已清除）。

- Deep1080（行为变化）：备份归档文件名恒用 UTC 时间戳（旧本地时间名仍可恢复，过渡期列表可能混排）。Send 过期日期不得晚于删除日期（创建与更新均校验，Web Vault 先行检查）。文件夹名必须加密后发送（EncString），明文文件夹名被拒绝。已禁用账号的 client-credentials 登录返回与凭据错误相同的通用错误。明文密码 Send 以 600k 次 PBKDF2 哈希（客户端哈希 Send 保持 Bitwarden 兼容的 100k）。已知 admin/backup 路径用错 method 返回 405。远程附件索引 destination binding 改 HMAC，升级后索引自动重建一次。

- Deep1200 认证（行为变化）：配置了多个 Yubico 校验 URL 时，YubiKey 校验成功后还会把该 OTP 在其余镜像上标记已用；任一镜像报告 OTP 已重放即直接拒绝——每个不同镜像只列一次（重复 URL 会自动去重；默认单 URL 不变）。`recover-2fa` 失败会写审计日志（采样、只记原因）。登录与 prelogin 对超长 email/密码哈希直接以通用凭据错误拒绝。TOTP 注册令牌不再携带 TOTP 密钥，升级前签发的令牌（10 分钟有效期）须重新走注册流程签发。Step-up 证明改为 fail-closed：校验查询出错时敏感操作会被拒绝、重试即可。

- Deep1200（前端/CI/文档）：供应链校验新增 install script 与 `bin` 白名单（新依赖带 postinstall 或 CLI 会让 CI 失败，须经审查加入白名单；registry 元数据绑定还能抓出在 lockfile 里藏起 `hasInstallScript` 的情况），wrangler 配置只允许已知 section（注入的 routes/service binding 等未知 section 会让漂移检测失败——若你在 `wrangler.my.toml` 里加过自定义 section，请移除，否则 `deploy:local` 会中止），`.gitignore` 补齐更多凭据文件形态（SSH 密钥、`.netrc`、service-account/private-key/secret/token 数据文件、keystore、dump），且不误杀源码。Web Vault 中 reprompt 条目在列表只显示类型名与通用图标（不露用户名/URI、卡品牌/尾号、银行或证件片段，不查 favicon），退出登录可靠清除远程备份浏览缓存，敏感文本框关闭拼写检查。首管理员初始化的说明已按代码实况修正：只有账户被全部删除后才重新开放，且仍须凭 `ADMIN_SETUP_KEY`。

- Deep1200（导入/导出/备份）：导入条目只按已知字段重建——未知嵌套字段直接丢弃不再入库；畸形条目或明文/空文件夹名只跳过该条目/文件夹（计入导入汇总，其条目无文件夹导入），不再整批失败；`ciphers`/`folders` 非数组返回 `400`。ZIP 导出附件名做解压安全清洗（`..`、Windows 非法字符、`CON` 等保留名会被改写，正常名字不变）。下载远程备份归档或备份附件 blob 现在与备份导出一样写审计日志。空备份路径被拒绝（列目的地根目录仍可）。本地恢复按签名 manifest 复检附件大小/SHA-256；恢复 CLI 在解压前先从中央目录校验 ZIP 边界（条目数、大小、重复/穿越文件名）；V4 解密逐 chunk 按已认证 manifest 验哈希。

- Deep1440（行为变化）：永久信任设备只延长该设备最新的一枚 remember token 并删除旧的（该设备其他会话如被要求请重新登录）。Passkey 注册只提供 Ed25519/ES256。回收站条目只读：编辑或加附件前先恢复；条目类型不能再通过更新改变。导入忽略内嵌的附件元数据（附件仍如以前在导入后单独上传），不完整的 SSH 密钥/FIDO2 条目记为 skipped。附件文件名/key 超过 2048 字符会被拒绝，除非与已存储值相同。布尔变量（`HIDE_WEB_VAULT`、`ENABLE_PUSH_RELAY`）接受 `1/true/yes/on` 与 `0/false/no/off`；其他非空值一律 fail-closed（隐藏保险库、关闭推送中继）。（`DISABLE_ICON_DOWNLOAD` 在 Deep1440 时属此布尔族；Deep1800 起只有确切的 `0` 才开启图标，见下。）——恢复隐藏的保险库请设 `HIDE_WEB_VAULT=0` 或删除该变量。邀请删除只接受不透明的 invite id。Yubico secret key 改为密封存储，旧明文自动迁移。Send 对未知授权类型 fail-closed。ZIP 导出在浏览器内拒绝附件总量超过 128 MiB，备份导出/本地恢复文件上限 64 MiB。

- Deep1560（行为变化）：Passkey 认证挑战有效期由 17 分钟缩短为 5 分钟（创建与 key-set 更新不变），请及时完成仪式或重新发起。Send 创建/更新时 password/notes 传非字符串值会被拒绝（`400`），不再静默丢弃，避免 Send 意外变成无保护。旧版每周/每月备份计划（168/720 小时）可再次保存，间隔上限改为 720 小时。原样回传附件已存元数据不再刷新保险库 revision，文件夹名存入前会 trim，畸形同步响应不再能把缓存保险库覆盖成空快照。恢复 CLI 拒绝重复 option，不再静默取最后一个。
- Deep1680（行为变化）：Send 的 name/notes/key/text/file-name 与条目的 `data` 字段现在必须是加密/密封值——新写入的明文会被拒绝（`400`），原样回显旧存量值仍允许，旧行保持可编辑。被封禁（banned）的设备在登录、刷新令牌和已有访问令牌上都会被拒绝。同步不再列出已过删除日期的 Send（已过期但未到删除日期的仍显示，可继续编辑），回收站条目在恢复前也拒绝改 favorite。Passkey 登录只为 Web Vault 会话签发备份设置用的 user-verification token。恢复 CLI 现在要求 pinned signer 文件带 `keyId` 并按公钥重算指纹——旧文件没有 keyId 的请重新导出 signer 公钥。
- Deep1800（行为变化）：被封禁用户的公开 Send 不再可访问（与过期 Send 相同的不可用响应），账号恢复 active 后才恢复。网站图标只由确切的 `DISABLE_ICON_DOWNLOAD=0` 开启——`false`/`no`/`off` 不再开启，与本教程一致。`HIDE_WEB_VAULT=1` 时官方客户端的 Passkey connector 页面可再次正常加载。用声明了非默认 `digits`/`period`（非 6/30）的 `otpauth://` URI 注册验证器会被拒绝。旧版 Web Vault 按邮箱存下的签名钥匙 pin 会在下次登录时自动迁移；若服务器随后出示不同的钥匙，会像任何钥匙变更一样要求你确认。

- Deep2040（行为变化）：邀请链接改用 hash 形式（`/#/register?invite=…`），邀请码不再出现在发往服务器的请求行里——旧的 query 形式链接仍可用，打开时会被清理。路径形式的 Send 链接（`/send/<id>/<key>`）打开时自动改写为 hash 形式。签发新的 2FA remember token 会退役同一设备的旧 token（永久信任的到期时间会继承）。ZIP/JSON 导出遇到附件文件缺失（404）时跳过并提示数量，不再整单中止。等价域名更新若 domains 字段不是数组，会在消耗一步验证代码之前以 `400` 拒绝。应用外壳与 service worker 每次加载都会重新验证，长时间打开的标签页每小时检查新的 service worker。
- Deep3240（行为变化）：原样重交 YubiKey/TOTP 设置不再回显 Yubico secret 且计入 step-up 预算；有 TOTP/YubiKey 时可删唯一 WebAuthn 二步凭证；登录 Passkey 注册期间因子状态变化须重走。导入保留源 creationDate（钳制），type/reprompt 非整数或 favorite 非布尔的条目跳过并报告。Send 密码上限对齐公开访问的 1024 字符，文件 Send 更新改名生效或明确报错，Send 列表不再显示已到删除日期的行。CSV 导出在秘密单元格可能被当作表格公式时警告（永不转义原值）。轮换恢复码提示不再自动消失，打印 Web Vault 不输出内容，恢复 CLI 私钥文件最后写。`npm ci` 前先跑 `node scripts/validate-supply-chain.mjs --lockfile && node scripts/validate-supply-chain.mjs --lockfile-registry`（上方命令片段已包含；deep4080 补 registry 绑定校验，堵伪造 lockfile 的 install script）。
- Deep3480（行为变化）：停用不存在的设备不再消耗一次性 step-up 码；备份保留数留空（保留全部）时仍会清理孤儿附件 blob；本地恢复 CLI 外部 blob 合并上限改为 64 MiB（更大归档请用选目的地导入）；配置校验拒绝明文 [vars] 中以 _KEY 结尾的键（请用 Secret）。生成器强度按实际词表熵计算。
- Deep3360（行为变化）：无目标的设备信任撤销、管理员同状态封禁/解封不再消耗一次性 step-up 码；域名规则保存超存储配额在验码前以 413 拒绝，多个备份操作目标无效时同样先拒。条目创建/更新要求 reprompt 为整数 0/1、autofillOnPageLoad 为布尔（官方客户端本就如此发送）。WebDAV 备份目录超过 10000 项时 listing 直接报错，不再静默截断。所有 Cloudflare 运行时变量都应设为 Secret（不要用明文 Text；功能开关是构建变量，见 4.4/5.1 节）。Web Vault 的 reprompt 输入框不再接受浏览器自动填充。
- Deep3600（行为变化）：登录竞态加了守卫，陈旧的登录响应不能把已锁定/已登出的会话复活；编辑文本 Send 时未改动的文本字段不再被清空；编辑进行中条目 selection 冻结，后台同步不能把保存目标换掉；附件配额检查放行不增长的替换，不再在上限处一律拒绝；sync 缓存键包含应用版本，升级部署后不会再喂陈旧的缓存同步；配置校验器现在拦截明文 `[vars]` 中的已知运行时变量（`WEBAUTHN_*`、`BACKUP_ALLOWED_HOSTS`、`HIDE_WEB_VAULT`、`DISABLE_ICON_DOWNLOAD`、`ENABLE_PUSH_RELAY`、`YUBICO_VALIDATION_URLS`）——请按 5.1 节配置为 Secret。正常登录、同步与自动填充其余不变。

- Deep5040（行为变化）：编辑 Send 时，未保存的修改在切换条目、新建、取消、移动端返回或刷新前会先询问是否丢弃，与保险库编辑器一致；文本 Send 创建时保留首尾空白，与更新一致。密码生成器的自定义词表少于两个不同词时会暂停并提示，不再静默改用 EFF 词表。`.private`/`.ip`/`.mail`/`.domain` 与 `*.fritz.box` 主机不再抓取网站图标；等效域名新增几个多租户后缀（`r.appspot.com`、`pages.gitlab.io`、`convex.cloud`、`okta-emea.com`、`vf.force.com`、`content.force.com`）作为公共后缀。注册要求真实的 RSA SPKI 公钥，Passkey 的 ML-KEM 密钥材料在写入时做形状校验（已存材料不受影响）。`wrangler.my.toml` 里占位的 KV `preview_id` 或 R2 `preview_bucket_name` 现在会让配置校验失败——填真实预览资源或删掉该行。
- Deep5280（行为变化）：用其他用途凭据（如 2FA Passkey）的 id 删除登录 Passkey 现在返回 404，不再假成功（已删除的 id 仍幂等成功）。Untrust/丢失信任因并发变化未能清掉信任材料时返回 409 提示重试。导入摘要现在会扣减并警告服务器跳过的文件夹与文件夹归属。Send 列表分页会越过已到删除日期的行凑满一页；批量永久删除若全部条目已被并发恢复则返回 409；Send 创建/更新时同一字段大小写两种拼写值冲突返回 400。备份导出删除过期 pending 附件时会 bump 并通知其所有者，本地导出与恢复 CLI 会警告 pending 附件被跳过；CLI 只在 64 MiB ZIP / 10000 条目上限内才称归档可单独导入。推送 relay 注册失败不再落存新 token，下次登录/注册会自动重试（登录本身不会因此失败）。定时清理邀请只删过期 active 邀请；used 邀请历史保留，直到管理员显式删除 invalid 邀请。

- Deep5520（行为变化）：手动远程备份现在会在成功消息旁报告保留期修剪失败与大小警告，不再隐藏；恢复后的警告（旧版仅大小附件 blob、pending 暂存取回）也会显示。撤销单个或全部设备的 2FA 信任时，若并发变化导致 remember token 仍在，返回 409 提示重试；设备信任重裹输给并发更新时返回 409，不再假成功。批量恢复/移动/归档/取消归档/软删中途失败时，已落地的分块会 bump 同步 revision。Send 删除/过期日期必须是 ISO 时间戳，自由格式日期字符串会被拒绝。锁库前排队的复制不会在锁定后落到剪贴板；系统时钟回拨不会拉长自动锁定时间。审计日志现在会记录此前已发出但被吞掉的资料/设备/恢复元数据。

- **Deep31440（行为变化）**：保险库/Send 有未保存编辑时点击站内链接会先询问是否丢弃，后台同步也不再清掉正在编辑的草稿；编辑冲突重试在草稿基线 revision 不一致、或期间 Passkey/密码历史被改动时放弃自动重试。新 service worker 接管时会出现常驻提示让你刷新；页面 chunk 加载失败显示刷新按钮而不是白屏。TOTP 条目钳制为 6–8 位、周期 10–300 秒（Steam 仍为 5 字符/30 秒）；短于 32 字节的 Passkey PRF 输出不再用于直接解锁；非规范 base64 的密钥/信封编码会被拒绝。备份恢复警告与远程备份浏览器已本地化，恢复确认按本地时间显示归档导出时间；导入选项以提交时为准（导入中表单控件禁用），备份操作进行中不能切换目的地。`HEAD /config`、`HEAD /api/config`、`HEAD /api/version` 返回与 GET 相同的状态/响应头、空 body。登录、同步与自动填充其余不变。

- Deep117840（行为变化）：密码生成器的自定义词表（口令短语与用户名）不再保存在浏览器存储中——只在本次访问内有效，下次需重新输入；生成器其余设置仍会保存，此前已保存的词表会在下次访问时从存储中清除。CSV 导出提示已更正：Passkey 和密码历史只保存在 Bitkey 扩展列中（其他密码管理器导入时不会读取），附件和空文件夹不会导出。鼠标滚轮阅读现在计入自动锁定活动，锁定或登出时会终止保险库解密 worker。

## 13. 官方参考资料

以下链接用于核对平台界面、额度和客户端入口；Bitkey 项目行为以当前仓库代码为准。

- Bitkey 仓库：<https://github.com/linuxbt/bitkey>
- Cloudflare Workers 自动构建：<https://developers.cloudflare.com/workers/ci-cd/builds/>
- Workers 构建配置：<https://developers.cloudflare.com/workers/ci-cd/builds/configuration/>
- Workers 构建环境：<https://developers.cloudflare.com/workers/ci-cd/builds/build-image/>
- R2 开通说明：<https://developers.cloudflare.com/r2/get-started/>
- R2 Worker 绑定：<https://developers.cloudflare.com/r2/api/workers/workers-api-usage/>
- R2 定价：<https://developers.cloudflare.com/r2/pricing/>
- KV 限制：<https://developers.cloudflare.com/kv/platform/limits/>
- Bitwarden 自托管客户端连接：<https://bitwarden.com/help/change-client-environment/>

## 轮换保险库加密钥匙（仅紧急时）

设置 → 主密码 →「轮换保险库加密钥匙」会在浏览器内生成全新保险库
（user）钥匙并全量重加密，然后原子提交。仅在怀疑钥匙泄露时使用，
平时不要轮换。轮换后所有设备须重新登录，生物识别/Passkey 解锁与
设备信任须重建，离线缓存作废，且**旧备份作废**：恢复旧备份会带回
旧钥匙，轮换后请删除旧备份并立即重新备份。

约束：轮换须在 Web Vault 用主密码加 step-up（2FA）确认，轮换后所有设备登出；个人 API key 会被清掉、须重建；Send 随保险库一并重加密（已有 Send 链接在客户端重新同步后继续可用，不确定就重新分享）；父条目没有 item key 的 legacy 附件（直接用旧 user key 加密）会挡住轮换，须先修复或删除；大库在浏览器内全量重加密、一次请求提交，请用桌面浏览器与稳定网络，轮换中途不要关标签页。
