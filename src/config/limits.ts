export const LIMITS = {
  auth: {
    // Access token lifetime in seconds.
    // 访问令牌有效期（秒）。
    accessTokenTtlSeconds: 7200,
    // Refresh sessions use a reusable opaque token with a sliding idle lifetime.
    // 刷新会话使用可复用的随机令牌，并按客户端采用滑动空闲期限。
    refreshTokenWebSlidingTtlMs: 30 * 24 * 60 * 60 * 1000,
    refreshTokenDefaultSlidingTtlMs: 30 * 24 * 60 * 60 * 1000,
    refreshTokenMobileSlidingTtlMs: 90 * 24 * 60 * 60 * 1000,
    // Hard upper bound for one login session, regardless of sliding refreshes.
    // 单次登录会话的绝对最长寿命，不因滑动续期突破该上限。
    refreshTokenAbsoluteTtlMs: 365 * 24 * 60 * 60 * 1000,
    // Refresh token random byte length.
    // 刷新令牌随机字节长度。
    refreshTokenRandomBytes: 32,
    // Attachment download token lifetime in seconds.
    // 附件下载令牌有效期（秒）。
    fileDownloadTokenTtlSeconds: 300,
    // Send access token lifetime in seconds.
    // Send 访问令牌有效期（秒）。
    sendAccessTokenTtlSeconds: 300,
    // Minimum required JWT secret length.
    // JWT 密钥最小长度要求。
    jwtSecretMinLength: 32,
    // clientSecret length
    // clientSecret 长度
    clientSecretLength: 30,
  },
  rateLimit: {
    // Max failed login attempts before temporary lock.
    // 触发临时锁定前允许的最大登录失败次数。
    loginMaxAttempts: 10,
    // Login lock duration in minutes.
    // 登录锁定时长（分钟）。
    loginLockoutMinutes: 2,
    // Cross-IP per-account failed-login budget per hour. The IP+account
    // lockout above can be diluted by rotating source IPs; this budget
    // follows the account. Exceeding it returns 429 until the hour window
    // since the last failure passes (no permanent lock).
    accountLoginMaxAttemptsPerHour: 5,
    // TOTP guess budget per account per hour, same cap as the
    // master-password budget above: a 6-digit code has only 1e6
    // values and, with the ±1-step window, three valid codes at a
    // time. Success refunds its slot. The login surface
    // (account:totp:...) and the step-up proof surface
    // (account:stepup:...) each get this full budget separately —
    // 5/hour on each side, not 5/hour shared between them.
    totpMaxAttemptsPerHour: 5,
    // Authenticated API request budget per user per minute (all reads & writes combined).
    // 认证 API 每用户每分钟请求配额（读写合计）。
    apiRequestsPerMinute: 200,
    // Bulk imports and their attachments have a separate, finite user budget.
    importRequestsPerMinute: 2000,
    // Public (unauthenticated) request budget per IP per minute.
    // 公开（未认证）接口每 IP 每分钟请求配额。
    publicRequestsPerMinute: 60,
    // Public read-only request budget per IP per minute.
    // 公开只读接口每 IP 每分钟请求配额。
    publicReadRequestsPerMinute: 120,
    // Public website icon proxy budget per IP per minute.
    // 公开网站图标代理每 IP 每分钟请求配额。
    publicIconRequestsPerMinute: 500,
    // Sensitive public/auth request budget per IP per minute.
    // 敏感公开/认证接口每 IP 每分钟请求配额。
    sensitivePublicRequestsPerMinute: 30,
    // Password hint lookup budget per IP per minute.
    // 密码提示查询接口每 IP 每分钟请求配额。
    passwordHintRequestsPerMinute: 1,
    // Password hint lookup budget per IP per hour.
    // 密码提示查询接口每 IP 每小时请求配额。
    passwordHintRequestsPerHour: 3,
    // Register endpoint budget per IP per minute.
    // 注册接口每 IP 每分钟请求配额。
    registerRequestsPerMinute: 5,
    // Send-access grant (OAuth send_access) budget per IP per minute.
    // send_access 授权每 IP 每分钟请求配额。
    sendAccessGrantPerMinute: 15,
    // Password-protected Send access endpoints budget per IP per minute.
    // 受密码保护的 Send 访问接口每 IP 每分钟请求配额。
    sendAccessRequestsPerMinute: 10,
    // Refresh-token grant budget per IP per minute.
    // refresh_token 授权每 IP 每分钟请求配额。
    refreshTokenRequestsPerMinute: 30,
    // Coarser IP budget; the per-session budget above remains the primary guard.
    // 更宽松的 IP 总预算；主要保护仍由每个 refresh session 的预算承担。
    refreshTokenRequestsPerIpMinute: 300,
    // Fixed window size for API rate limiting in seconds.
    // API 限流固定窗口大小（秒）。
    apiWindowSeconds: 60,
    // Probability to run low-frequency cleanup on request path.
    // 在请求路径中触发低频清理的概率。
    cleanupProbability: 0.05,
    // Minimum interval between login-attempt cleanup runs.
    // 登录尝试表清理的最小间隔。
    loginIpCleanupIntervalMs: 10 * 60 * 1000,
    // Retention window for login IP records.
    // 登录 IP 记录保留时长。
    loginIpRetentionMs: 7 * 24 * 60 * 60 * 1000,
  },
  cleanup: {
    // Minimum interval between refresh-token cleanup runs.
    // refresh_token 表清理最小间隔。
    refreshTokenCleanupIntervalMs: 30 * 60 * 1000,
    // Minimum interval between used attachment token cleanup runs.
    // 已使用附件令牌表清理最小间隔。
    attachmentTokenCleanupIntervalMs: 10 * 60 * 1000,
    // Probability to trigger cleanup during requests.
    // 请求过程中触发清理的概率。
    cleanupProbability: 0.05,
  },
  attachment: {
    // Max attachment upload size in bytes.
    // 附件上传大小上限（字节）。
    maxFileSizeBytes: 100 * 1024 * 1024,
  },
  // Shared by all users of this D1 database. Fixed windows reset at UTC midnight.
  // Sized against the D1 free plan's 100,000 rows written/day. D1 counts
  // every table row AND every index row as a row written, so one cipher
  // insert costs ~11 rows written (1 table row + 9 indexes on ciphers +
  // 1 usage-counter trigger write), and one regular single-item create
  // costs ~18 rows written once the revision bump, rate-limit bucket and
  // audit rows are included. Fully consuming every daily budget below
  // therefore costs roughly:
  //   importItems   5,000 x 11 = 55,000
  //   vaultWrites   1,000 x 18 = 18,000
  //   fileUploads     800 x  6 =  4,800
  //   registrations    20 x 25 =    500
  //   total                      ~78,300 rows written/day
  // leaving ~20k of headroom for rate-limit buckets, cron sweeps and
  // audit logs. Do NOT raise vaultWrites/importItems back to
  // 10,000/20,000: that combination alone converts to ~400k rows
  // written/day, several times the free allowance, so the application
  // quotas would stop protecting the free plan. Whole-vault restores,
  // bulk deletes and hostile floods are outside this guarantee; if the
  // D1 daily write cap is hit anyway, writes error until UTC midnight.
  // scripts/d1-write-budget.test.ts pins this arithmetic and the cipher
  // index count. Note the per-request import cap
  // (performance.importItemLimit) and the vault capacity
  // (storage.maxUserCipherRows) stay at 20,000: only how much may land
  // per day shrank, not how large a vault may be.
  // 同一 D1 下所有用户共用，固定窗口 UTC 午夜重置。按 D1 免费版每天
  // 100,000 行写定额：D1 把表行与每个索引行都计为一行写，一条 cipher
  // 插入 ≈11 行写（表 1 + ciphers 上 9 个索引 + 用量触发器 1），常规
  // 单条创建加上 revision bump、限流桶与审计行 ≈18 行写。以上每日额度
  // 全部用满折算 ≈78,300 行写/天（导入 5,000×11 + 常规写 1,000×18 +
  // 上传 800×6 + 注册 20×25），留约 2 万余量给限流桶/cron/审计。
  // 不要把 vaultWrites/importItems 改回 10,000/20,000：仅这两项就折算
  // 约 40 万行写/天，数倍于免费额度，应用配额将不再保护免费版。
  // 整库恢复/批量删除/恶意洪水不在此保证内；万一触顶 D1 当日行写上限，
  // 写入报错至 UTC 午夜恢复。scripts/d1-write-budget.test.ts 钉住此
  // 算术与 cipher 索引数。单请求导入上限（performance.importItemLimit）
  // 与库容量（storage.maxUserCipherRows）保持 20,000 不变：缩小的只是
  // 单日落库量，不是库能有多大。
  instanceDaily: {
    vaultWrites: 1000,
    fileUploads: 800,
    imports: 100,
    importItems: 5000,
    registrations: 20,
    restores: 10,
  },
  storage: {
    maxUserFileBytes: 256 * 1024 * 1024,
    maxUserFileObjects: 1000,
    maxInstanceFileBytes: 768 * 1024 * 1024,
    maxInstanceFileObjects: 3000,
    maxInstanceUsers: 50,
    // Vault row data (ciphers/folders/sends/domain settings) per user.
    // Kept below the 32 MiB backup db.json restore limit so a legal vault
    // can always be backed up and restored.
    maxUserVaultDataBytes: 24 * 1024 * 1024,
    // Any single vault row (data+name+notes+key) cap.
    maxVaultRowBytes: 1024 * 1024,
    // Per-user vault row-count caps (deep360 #25): byte quotas alone let
    // millions of tiny rows bloat sync/backup/D1. Sized for a single
    // owner: cipher cap matches the 20000-id bulk-operation ceiling.
    // Existing over-cap vaults keep working; only growth is refused,
    // shrinking/deleting always stays allowed.
    maxUserCipherRows: 20000,
    maxUserFolderRows: 2000,
    maxUserSendRows: 2000,
    // Abandoned pending/claimed upload rows (attachment + file Send)
    // are reclaimed by the cron sweep once older than this, releasing
    // their file-quota reservation (deep360 #24). deep19440: 2h, not
    // 24h — a normal upload claims within minutes of the metadata
    // create (upload token lives 5 minutes; renew reissues the token
    // but never resets the pending clock), and no import/restore flow
    // parks a pending row, so 24h only let abandoned reservations
    // hold the file quota a day longer.
    pendingUploadTtlMs: 2 * 60 * 60 * 1000,
    // Hard row caps for unauthenticated temporary tables.
    maxUnauthenticatedTempRows: 100000,
  },
  send: {
    // Max file size allowed for Send file uploads.
    // Send 文件上传大小上限。
    maxFileSizeBytes: 100 * 1024 * 1024,
    // Max days allowed between now and deletion date.
    // 允许的最远删除日期（距当前天数）。
    maxDeletionDays: 31,
  },
  device: {
    // Device identifiers are client-generated UUIDs; anything longer or
    // outside this charset is not a device this server will register.
    maxIdentifierLength: 128,
    // Hard per-user device-row cap. Re-registering an existing device is
    // always allowed; only minting a new row past the cap is refused.
    maxDevicesPerUser: 100,
    // deep1200: per-field caps for device trust material and push
    // tokens. Real values are far smaller (RSA-wrapped user key /
    // SPKI / EncString-wrapped private key are each well under
    // 4 KiB; APNs/FCM tokens are a few hundred chars), so these
    // only stop megabyte junk from landing in D1/sync/backups.
    maxTrustKeyLength: 8192,
    maxPushTokenLength: 2048,
  },
  pagination: {
    // Default page size when client does not specify pageSize.
    // 客户端未传 pageSize 时的默认分页大小。
    defaultPageSize: 100,
    // Hard maximum page size accepted by server.
    // 服务端允许的最大分页大小。
    maxPageSize: 500,
  },
  cors: {
    // Browser preflight cache max age in seconds.
    // 浏览器预检请求缓存时长（秒）。
    preflightMaxAgeSeconds: 86400,
  },
  cache: {
    // Icon proxy cache TTL in seconds.
    // 图标代理缓存时长（秒）。
    iconTtlSeconds: 604800,
  },
  performance: {
    // Max IDs per SQL batch when moving ciphers in bulk.
    // 批量移动密码项时每批 SQL 的最大 ID 数量。
    bulkMoveChunkSize: 200,
    // Max total items (folders + ciphers) allowed in a single import
    // request. Larger files are split by the client into sequential
    // chunks under this limit (chunkImportPayload), so this caps one
    // request, not one file.
    // 单次导入请求允许的最大条目数（文件夹 + 密码项合计）；更大的文件由
    // 客户端分片顺序导入，此上限只约束单个请求，不约束单个文件。
    importItemLimit: 20000,
    // Small fixed concurrency for blob/attachment batch cleanup work.
    // 附件 / blob 批量清理时的保守并发数。
    attachmentDeleteConcurrency: 4,
  },
  request: {
    // Hard body size limit for JSON API endpoints (bytes). File upload paths are exempt.
    // JSON 接口请求 body 大小上限（字节），文件上传接口除外。
    maxBodyBytes: 25 * 1024 * 1024,
    // Structural quotas for nested cipher arrays. Length checks alone allow a
    // small body to carry thousands of tiny encrypted entries, each of which
    // is decrypted in the client, so element counts are bounded separately.
    // Cipher 嵌套数组的结构配额：仅限制字节长度时，小体积 body 仍可携带
    // 数千个微小加密条目并在客户端逐个解密，因此单独限制元素数量。
    cipherMaxUris: 100,
    cipherMaxFido2Credentials: 50,
    cipherMaxFields: 200,
    cipherMaxPasswordHistory: 100,
    cipherMaxAttachments: 100,
    // Total serialized size cap for one cipher (data + name/notes/key).
    // Unknown/opaque fields are stored verbatim, so without a total cap a
    // single item could carry megabytes of junk into sync and backups.
    cipherMaxTotalBytes: 1024 * 1024,
    // Per-field caps for the remaining large encrypted strings. Values are
    // EncStrings, so the caps sit well above any real plaintext while
    // keeping a single field from carrying megabytes into sync/backups.
    // 其余大加密字符串的单字段上限：远高于真实明文，又不让单字段塞入 MB 级数据。
    // Per-field EncString caps, sized from plaintext: base64 expands
    // plaintext by 4/3 plus ~72 chars of IV/MAC overhead, so a
    // 10000-char EncString cap rejects notes over ~7.4 KB plaintext.
    // The notes/field-value caps below allow ~75 KB plaintext notes
    // while staying far under cipherMaxTotalBytes. ciphers.ts reads
    // these constants so long notes import instead of being skipped.
    // 按明文估算的单字段 EncString 上限：base64 膨胀 4/3 加约 72 字符
    // IV/MAC 开销，10000 字符上限实际只容约 7.4KB 明文笔记。以下上限
    // 容约 75KB 明文，仍远低于 cipherMaxTotalBytes。ciphers.ts 读
    // 此处常量，长笔记才不会被跳过。
    cipherNameMaxEncLength: 1000,
    cipherNotesMaxEncLength: 100000,
    cipherFieldNameMaxEncLength: 1000,
    cipherFieldValueMaxEncLength: 100000,
    loginUsernameMaxEncLength: 1000,
    loginPasswordMaxEncLength: 5000,
    loginTotpMaxEncLength: 1000,
    folderNameMaxLength: 1000,
    cipherKeyMaxLength: 10000,
    attachmentFileNameMaxLength: 2048,
    attachmentKeyMaxLength: 2048,
    sendNameMaxLength: 1000,
    sendNotesMaxLength: 10000,
    sendKeyMaxLength: 10000,
    // deep3240: aligned with the public-access candidate cap (1024);
    // a longer plaintext password could be created but never verified.
    sendPasswordMaxLength: 1024,
    // Serialized Send text/file data cap (encrypted text payload included).
    // Send text/file 数据序列化上限（含加密文本载荷）。
    sendDataMaxBytes: 512 * 1024,
  },
  compatibility: {
    // Single source of truth for /config.version and /api/version.
    // /config.version 与 /api/version 的统一版本号来源。
    // Vaultwarden 1.37.0 advertises 2026.6.0 after aligning its API response
    // with the response contract required by Bitwarden 2026.7.x clients.
    bitwardenServerVersion: '2026.6.0',
    // Official 2026.4.x clients need this flag to receive and use cipher.key.
    // Hiding existing item keys makes item-key encrypted vault data unreadable.
    // 官方 2026.4.x 客户端需要该开关来接收并使用 cipher.key。
    // 隐藏已有逐项密钥会导致逐项密钥加密的密码库数据无法解密。
    cipherKeyEncryptionFeatureEnabled: true,
  },
} as const;

export function getRefreshTokenSlidingTtlMs(clientType?: string | null): number {
  const normalized = String(clientType || '').trim().toLowerCase();
  if (normalized === 'web') return LIMITS.auth.refreshTokenWebSlidingTtlMs;
  if (normalized === 'mobile') return LIMITS.auth.refreshTokenMobileSlidingTtlMs;
  return LIMITS.auth.refreshTokenDefaultSlidingTtlMs;
}
