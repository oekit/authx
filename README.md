# kitx（2027-01-01 自 authx 改回 kitx；2026-11-23 曾自 kitx 改名 authx）

> 标识与校验——Snowflake / ULID / UUID / 随机串 + 非密码学哈希助手 + go-playground/validator 门面 + JWT（RS256 非对称 / HS256 对称共享密钥）+ 认证原语三件套（authz 状态面 / auth 认证流编排 / pwd 密码策略）+ identity 协议中立身份契约（#269，打通 middleware 身份栈）

> 🌐 项目主页：**https://oekit.github.io/** · 名称由来：**O**pen **E**asy **Kit**（开源 · 易用 · 工具集合）
> 🤖 AI Agent：本仓规范与硬规则见 [AGENTS.md](AGENTS.md)；机器可读索引见 [llms.txt](https://oekit.github.io/llms.txt)（接口签名以源码为准）。

## 安装

```bash
go get github.com/oekit/kitx@v0.27.1
```

## 这个仓库做什么

`kitx` 是 **标识与校验** 工具仓（自 `oekit/pkg` v0.10.0 拆出，pkg 本体自此零第三方依赖）：

- `hash` —— 非密码学哈希助手：`Md5Hex`/`Md5Bytes`（缓存键/幂等键/短唯一 code；格式稳定承诺，禁用凭据/签名，pkg#10 收编）
- `uidgen` —— 分布式唯一 ID 与随机串：Snowflake（全局单例 + Extract 元数据提取）、
  RFC 4122 v4 UUID（**标准库手写，零第三方依赖**，语义与 google/uuid 对齐）、
  ULID（26 字符，**字典序 = 时间序**，同毫秒内严格递增，面向文本主键 + range scan）、
  crypto/rand 随机串（RandomHex / 拒绝采样 RandomString，无 mod 偏置；
  RandomString 按 rune 采样，多字节 alphabet 产出合法 UTF-8，n<=0/空 alphabet/>256 字符 panic；
  RandomHexE/RandomStringE error 返回变体——请求路径 rand 故障可降级不必 panic；
  RandomHexFrom/RandomStringFrom(io.Reader) 显式随机源变体——测试注入确定性/必然失败随机源）
- `validator` —— go-playground/validator 的接口化门面：struct tag 校验、
  自定义规则注册、`ValidationError`（`Unwrap` 为 `pkg/errors` BizError 400，
  `middleware.Fail` 自动映射 HTTP 400）
- `jwt` —— JWT 签发与校验，RS256（非对称密钥对）与 HS256（对称共享密钥）两种
  主流形态共享同一套 SignOption/ParseOption/Claims 与校验语义，每入口固定算法
  白名单关死 alg 混淆：header 缺省只含 `{"alg":"..."}` 不带 typ（与 Nimbus/既有
  消费方互通），`WithKeyID` 显式追加 kid（OIDC id_token/JWKS 多钥场景必需）、
  解析侧 `Claims.Header`/`Claims.KeyID` + `WithKeyIDResolver`/
  `WithSymmetricKeyIDResolver` 支持按 kid 多钥轮换、业务声明经 `WithClaim`
  平铺 / `Claims.Extra` 收集、PEM 密钥对（PKCS#1/PKCS#8 私钥，PKIX/PKCS#1/
  X.509 证书公钥）、HS256 secret ≥32 字节构造期 fail-fast（RFC 7518 §3.2）
- `authz` —— 双 token **状态面**：`TokenHash`（sha256hex，键空间唯一产出口）+
  撤销黑名单（token 级 / 用户级截断，`Revoker` 接口化存储 + `MemRevoker` 内存
  实现）+ 在线会话注册表（设备/会话维度 `Session`，Register / ListByUser /
  Kick 双 hash 拉黑+删键的原子认领 / KickUser 强踢全会话）；`SessionStore`
  8 方法小接口 + `StoreRegistry` 编排层（#196：下游 Redis 适配器约 10 行即可
  替换 `MemRegistry`，不必重写索引语义）+ `MemRegistry`/`MemSessionStore`
  内存实现 + 可选批量能力面 `MGetter`（批量读）/`Batcher`（批量原语，含原子比较
  删除 `DelIfEqual`，#357；StoreRegistry 在 store 实现时收口互不依赖原语组、未
  实现逐条回退）+ `authz/authztest` 契约测试套件（下游 store 实现跑同一组
  用例，实现可选能力时自动追加对应契约）——与 `jwt` 校验面组合消费
- `auth` —— 认证流**编排**：`Flow.IssuePair` 签发尾段（签发+会话登记一次落地）、
  `Flow.RotateRefresh` refresh 轮换+防重放（旧 refresh 单次使用，旧令牌二次
  使用恒 `ErrReplayed`）、`Flow.Logout` 登出双 token 撤销、`Flow.ParseAccess`
  资源侧消费面、改密吊销钩子 `RevokeUser`（落到 authz 用户级黑名单+强踢）；
  错误分型 401/500 单点（`ErrUnauthorized` BizError 401 / `ErrReplayed` /
  `ErrUserNotFound`），下游只留 `UserRepo` 仓储适配器
- `identity` —— 协议中立**身份契约**（#269，治理审计 §4.1）：`Subject`
  （UserID/Roles/Claims，纯身份不带路由数据）+ `RequestInfo`（Method/Path
  路由投影）+ `Authorizer` / `TokenVerifier` 接口与 `AuthorizerFunc` /
  `TokenVerifierFunc` 闭包形态 + `ErrInvalidToken`/`ErrForbidden` 401/403
  语义哨兵——零框架依赖（不 import 任何 HTTP/RPC 框架类型），kitx 生态
  实现面向它编程，middleware 经薄适配壳接入
- `pwd` —— 密码策略与改密陈旧判定（纯 Go 零依赖）：`Policy.Check`（长度/复杂度/
  常见弱口令拒绝面）、`CheckMinLength`、`HistoryCheck` 历史防复用（fail-closed：
  历史查询失败≠放行）、`ApplyExpiryOnLogin` 登录期过期轮换判定、
  `TokenStaleBefore` 秒截断陈旧比较（iat 与改密时间同秒不判陈旧）；违规
  `Violation` Unwrap 为 BizError 400

## 组成

| 包 | import 路径 | 做什么 |
|---|---|---|
| `hash` | `github.com/oekit/kitx/hash` | `Md5Hex(s)`（32 位小写 hex）/ `Md5Bytes(b)`（16 字节）——非密码学场景专用（缓存键/幂等键/短唯一 code），输出格式稳定承诺永不更换；密码学摘要用 pkg/encoding Sha256Hex |
| `jwt` | `github.com/oekit/kitx/jwt` | RS256：`Sign(kp, opts...)` / `Parse(token, pub, opts...)`；HS256 对称共享密钥（#86）：`NewSymmetric(secret)`（≥32 字节构造期 fail-fast）/ `SymmetricSigner.Sign(opts...)` / `ParseSymmetric(token, secret, opts...)`——两形态共享 `WithIssuer/Subject/JTI/KeyID/TTL/NoExpiry/NotBefore/Claim` 签发选项与 `WithLeeway/WithAudience/WithExpectedIssuer/WithKeyIDResolver/WithSymmetricKeyIDResolver` 解析选项，header 缺省只含 alg 不带 typ、`WithKeyID` 追加 kid（OIDC id_token/JWKS 必需），入口绑定算法（RS256 入口只认 RS256、HS256 入口只认 HS256）关死 alg 混淆；解析产物 `Claims.Header`/`Claims.KeyID` 暴露 header 快照，claims 经 `Extra` 平铺收集；`KeyPair`/`GenerateKeyPair`/`MarshalKeyPairPEM`/`ParsePrivateKey`/`ParsePublicKey`（含 X.509 证书公钥） |
| `jwt/jwks` | `github.com/oekit/kitx/jwt/jwks` | JWKS 拉取/缓存/轮换验签助手（#343，Experimental）：`NewJWKSVerifier(url, WithHTTPClient/WithCacheTTL/WithMinRefreshInterval/WithClock)` 从 IdP `jwks_uri` 拉取并解析 kty=RSA 的 JWK（n/e/kid，base64url 无 padding）；`ResolveKey(kid)` 签名与 `jwt.WithKeyIDResolver` 直接兼容——缓存 TTL 刷新（缺省 10 分钟）+ 未知 kid 限流刷新（缺省最小间隔 30s，防令牌洪峰放大成对 IdP 的请求风暴），拉取失败且无缓存 fail-closed / 有旧缓存 stale-if-error（取舍见 godoc）；错误哨兵 `ErrUnknownKeyID`/`ErrFetchFailed`（错误链可与 `jwt.ErrInvalidToken` 同时 `errors.Is`）；`Refresh()` 显式预热/运维拉取 |
| `uidgen` | `github.com/oekit/kitx/uidgen` | `InitSnowflake(machineID) error`（fail-closed：machineID 越界/重复初始化返 error）/ `SnowflakeID()`（不返错，auto-init 兜底）+ `ExtractSnowflake*` 元数据；`UUID`/`ShortUUID`/`UUIDToUpper`/`ShortUUIDToUpper`/`UUIDWithHyphen`（手写 v4，零第三方）；`ULID()`/`ULIDFromTime(t)`/`ParseULID(s)`（26 字符 ULID，Crockford Base32，字典序 = 时间序，同毫秒严格递增，与 oklog/ulid 位兼容）；`RandomHex(n)` / `RandomString(alphabet, n)`（crypto/rand，拒绝采样；RandomString 按 rune 采样产合法 UTF-8，非法入参 panic——n<=0、空 alphabet、alphabet>256 字符）+ `RandomHexE`/`RandomStringE` error 返回变体（入参防呆不变，rand 读取失败返 error）+ `RandomHexFrom`/`RandomStringFrom(io.Reader)` 显式随机源变体（nil reader panic，io.ReadFull 短读循环读满） |
| `validator` | `github.com/oekit/kitx/validator` | `Validate(obj)` / `ValidateVar(field, tag)` / `ValidateVarNamed(field, fieldName, tag)`（struct tag；单变量校验用 Named 变体带字段名，`ValidateVarNamed` 是 `Validator` 接口必需方法；`ValidateVar` 的字段名退化为兜底主语 "value"）；`RegisterValidation`（⚠️ 仅限 init 阶段，底层注册非并发安全）；`ValidationError.Errors()/Map()/Len()` 结构化字段错误；`SetDefault`/`Default` 可替换实现（atomic.Pointer 并发安全） |
| `authz` | `github.com/oekit/kitx/authz` | `TokenHash(token)`（sha256hex，黑名单/会话键空间唯一产出口）；`Revoker`（Revoke/Revoked/RevokeUser/RevokedUser——token 级 + 用户级截断）+ `MemRevoker`；`Session`/`SessionRegistry`（`Register(ctx, s, ttl)` TTL=refresh 剩余寿命 / `GetByRefreshHash` 轮换认领键 / `ListByUser` 管理端枚举 / `Kick(id)` 双 hash 拉黑+删键的**原子认领**（三态返回）/ `KickUser` 强踢全会话）；#196 存储适配层：`SessionStore`（Get/SetNX/Del/SAdd/SRem/SMembers/Expire/TTL 8 方法，原子性与 TTL 语义见接口注释）+ `StoreRegistry` 编排实现（`WithStorePrefix`，键布局/操作锁文档化）+ `MemSessionStore`/`MemRegistry` 内存实现 + `authz/authztest` 契约测试套件（`authztest.Run` 下游 store 同组用例）；`RevokeToken`/`RevokedToken` 原始令牌助手；无后台 goroutine，过期惰性出清 + `Sweep` |
| `auth` | `github.com/oekit/kitx/auth` | `NewFlow(m, sessions, revoker, WithTTL/WithRolesClaim/WithClock/WithSignOptions/WithParseOptions)`；`Flow.IssuePair(ctx, u, meta)` 签发尾段（签发+会话登记一次落地）；`Flow.RotateRefresh(ctx, repo, refresh, meta)` 轮换+防重放（先原子认领后签发，旧 refresh 单次使用，败方 `ErrReplayed`）；`Flow.Logout(ctx, access, refresh)` 双 token 撤销；`Flow.ParseAccess(ctx, access)` 资源侧消费面（分型校验+双层撤销判定）；`RevokeUser`/`Flow.RevokeUser` 改密吊销钩子（用户级截断+全会话强踢）；`IsRevoked` 组合判定；`UserRepo`（GetByID 错误分型 401/500、TouchLogin 尽力而为）；哨兵 `ErrUnauthorized`（BizError 401）/`ErrReplayed`/`ErrUserNotFound` |
| `pwd` | `github.com/oekit/kitx/pwd` | `Policy{MinLength,MaxLength,RequireUpper/Lower/Digit/Special}.Check`（长度 rune 口径 + 复杂度 + 常见弱口令拒绝面：内嵌表/leet 归一/弱核心子串/结构性弱模式）；`CheckMinLength(pwd, min, msgFormat)`；`HistoryCheck{Count,Fetch,Match}.Check` 历史防复用（**fail-closed**，比对器注入不绑 bcrypt）；`ApplyExpiryOnLogin(ctx, days, mustChange, changedAt, persist)` 登录期过期轮换判定；`TokenStaleBefore(iat, changedAt)` 秒截断陈旧比较；违规 `Violation`（Kind 分类，Unwrap BizError 400） |
| `identity` | `github.com/oekit/kitx/identity` | 协议中立身份契约（#269）：`Subject{UserID,Roles,Claims}`（纯身份，路由数据不进身份结构）+ `RequestInfo{Method,Path}` + `Authorizer.Authorize(ctx, sub, req)` / `TokenVerifier.Verify(ctx, req, token)` 接口（401/403/500 错误分型契约注释在接口上）+ `AuthorizerFunc`/`TokenVerifierFunc` 闭包形态 + 哨兵 `ErrInvalidToken`（401）/`ErrForbidden`（403）——零框架依赖，middleware 侧 `mw.NewAuthxAuthorizer`/`mw.NewAuthxTokenVerifier` 薄适配接入 |

## 快速使用

```go
import (
    "github.com/oekit/kitx/uidgen"
    "github.com/oekit/kitx/validator"
)

// 唯一 ID
if err := uidgen.InitSnowflake(7); err != nil { // 一次性初始化, machineID ∈ [0, 1023]
	log.Fatal(err)
}
id := uidgen.SnowflakeID()       // int64
uid := uidgen.UUID()             // 32 位无连字符 v4 UUID
secret := uidgen.RandomHex(32)   // 64 字符高熵随机串

// 文本主键 + 按 ID 做时间序 range scan：26 字符 ULID（字典序 == 时间序）
uid2 := uidgen.ULID()                            // 同毫秒内严格递增
uid3 := uidgen.ULIDFromTime(order.PaidAt)        // 按业务时间回填
ts, entropy, err := uidgen.ParseULID(uid2)       // 解回时间戳与 80 bit 熵

// 参数校验
type CreateUserReq struct {
    Name  string `json:"name" validate:"required,min=1,max=100"`
    Email string `json:"email" validate:"required,email"`
}
if err := validator.Validate(&req); err != nil {
    var ve *validator.ValidationError
    if errors.As(err, &ve) {
        // ve.Map() → field→message，直接喂 JSON 响应
    }
}
```

### OIDC RP 验 id_token（JWKS，#343）

discovery 与换票可继续用 `go-oidc` 等库，仅 id_token 验签收敛到 oekit——
`jwt/jwks` 负责 JWKS 拉取/缓存/kid 轮换选钥，签名/exp/leeway 校验复用
`jwt.Parse`：

```go
import (
    "github.com/oekit/kitx/jwt"
    "github.com/oekit/kitx/jwt/jwks"
)

// jwks_uri 取自 IdP discovery 文档（.well-known/openid-configuration）
v, err := jwks.NewJWKSVerifier("https://idp.example.com/.well-known/jwks.json")
if err != nil {
    log.Fatal(err)
}
// id_token 由 OIDC 换票流程（如 go-oidc）取得
claims, err := jwt.Parse(idToken, nil,
    jwt.WithKeyIDResolver(v.ResolveKey), // 按 header kid 自动选公钥
    jwt.WithExpectedIssuer("https://idp.example.com"),
    jwt.WithAudience(clientID),
)
// 过期/签名坏/未知 kid 一律拒绝；未知 kid 且 IdP 故障 ⇒ fail-closed
```

## 设计说明

- **为什么 validator 依赖 `pkg/errors`**：`ValidationError.Unwrap` 返回
  BizError(400)，让 `middleware.Fail` / `gormx` / `kitex bridge` 的错误映射链
  把参数错误归为 HTTP 400 而非 500——这是行为契约，不能断。
- **为什么 UUID 收编进 pkg/stringx 单源**：v4 只需 16 随机字节 + version/variant 位，引整个
  google/uuid（解析/各版本/marshal）为单一生成场景不划算，且少一个
  dependabot 升级通道。
- **为什么 ULID 手写**：ULID 是公开规范（Crockford Base32 + 48 bit 毫秒
  时间戳 + 80 bit 熵），实现只需 `crypto/rand` + 标准库位运算；而
  oklog/ulid 会给本仓引入一个第三方依赖通道（`kitx` 的依赖面因此多一个
  外部模块）。位布局与 oklog/ulid **逐位兼容**（测试用其权威向量钉死），
  消费方若已用 oklog/ulid，两边生成的 ID 可互认。

## 矩阵总览（23 活跃模块，自动生成）

| 模块 | 内容 | 矩阵内依赖 |
|---|---|---|
| [pkg](https://github.com/oekit/pkg) | 微工具集 44 合 1（errors/bloomx/besteffort/contextx/ctxscope/container/distlock/stringx/slicex/enumx/convert/encoding/gosafe/jsonrepair/httpjson/mathx/pathx/pagination/ptrx/reflectx/secretx/shellx/timex/cache/bufiox/strmap/singleflighttest/urlguard/webhook/cli/pack/procx/tarx/resumable/auditchain/canon/sse/pii/subhub/envx/seqgate/procfs/kv/redact；v0.83.0 起新增 procfs 子包——/proc 读取/解析原语（PSI pressure、进程 stat/status，缺失/缺行显式报错不伪装零值，Linux 专用读取面 _linux.go 隔离、非 Linux 返回 ErrUnsupported，pkg#795）；v0.80.0 起新增 seqgate 子包——按键单调序号闸 + 在途精确回滚（收编自 yi-nology/goagent-kernel#664 的 checkpoint.SeqGate：机制单源上提，收编只做「编排键 RunID → 键」「快照 → (键, 序号)」的泛化；⚠️ 判定语义**已按 kernel#724（P0）修正**——已落库地板与在途集分作两格（committed/inflight）并新增 Commit 出口，既有用例整体随迁且**地板语义逐条对齐**）；v0.76.0 起新增 envx 子包——K=V 环境变量清单纪律单源（逐条 K=V 形态校验/键冲突即拒不静默覆盖/确定性排序/错误文案只报键与序号不携值，pkg#722 收编件）；v0.68.0 起新增 besteffort 子包——弃子限时执行原语 Do：到点返回真实超时、fn 后台继续至自然完成（redisx#296 黑洞基准裁决收编）；v0.10.0 起 uidgen/validator 拆至独立仓（2026-11-23 改名 authx，2027-01-01 改回 kitx）；v0.57.0 起 pii/subhub 自 goagent-kernel 上移、toolname 上移后于 v0.59.0 删除归位 oagentkit）；distlock（v0.45.0 起，etcdx#123 治本侧）后端中立分布式锁契约单源——Locker 接口 + ErrLockNotAcquired/ErrLockTimeout/ErrLockNotHeld 哨兵 + WithLock 骨架，零依赖（连 oekit 内部也不依赖），redisx/etcdx 的 distlock 改为消费本包（同进程同一 interface 类型，errors.Is 跨后端正确分类）；reflectx（v0.46.0 起，core#130 治本）反射共享原语单源——DeepCopyValue 深拷贝（reflect.Value 递归 + 指针环防护：按指针身份记忆、先注册再下探、环内结构共享关系原样保留），core/config 与 pkg/pagination 两侧平行实现收敛于此；errors（v0.12.0 起）New/As/Is/Unwrap 与 stdlib 同型透传——下游哨兵/As 判定单 import 即可，类型同一性红线可完整执行；cache（v0.4.0 起）含缓存接口 CacheAside + BatchGetter 批量能力（MGet）+ LocalCache/SingleFlightCache + cachetest 契约（Run 真实时间 + RunWithClock 假时钟确定性 TTL 边界）+ Checker；LocalCache 时钟可注入（LocalConfig.Now——TTL/NullTTL 全路径确定性测试，v0.13.0 起）；v0.16.0 起 LocalCache 可选形状——NoBackgroundSweep 关闭后台清扫 goroutine（嵌入式/短命进程，公开 Sweep 手动清扫口）、CloneOnRead 读命中返回副本（调用方可改写不污染缓存）、EvictPolicy 可选 LRU（默认 FIFO 不变）、GetEx 区分未命中与值为 nil（新增能力以可选接口 Sweeper/HitGetter 外置，不破坏其它后端）；v0.23.0 起补 Peek 非删除式读（可选接口 PeekGetter 外置——读到过期条目只算不命中、不删除它，stale-if-error 兜底需要那份过期真值留在表内；SingleFlightCache 包装 LocalCache 时曾因前置检查走 Get 惰性删除而静默废掉 StaleIfError，#72）；container（v0.9.0 起，收编原 collectionx）泛型容器 Set/Ring/Queue/SafeMap + Map（sync.Map 背书）/Slice（并发安全）；mathx/jsonrepair（v0.11.0）Unstable 单边向上抖动 Upward / 宽松解析 UnmarshalLenient / 抽对象与抽数组对称原语 ExtractObject·ExtractArray（v0.18.0 起——多段数组与散文含 '{' 的数组文本不再整段作废，取首个口径与对象面一致）；timex/stringx（v0.7.0 起）时间段边界 BeginningOf/EndOf 七对（分/时/日/周/月/季/年，周起始显式参数）+ trie 多模式替换器 Replacer（最长匹配）/ NewMask 敏感词遮罩；stringx Masker（v0.16.0 起）正则脱敏——按形态分类打码（形态标签进掩码供审计读）+ 保留首尾各 ≤4 字符定位线索且不可复原（保留位封顶不随长度变化），规则表由调用方完全提供；singleflighttest（v0.8.0 起）singleflight 共享契约测试套件（internal 与 concurrency 双侧引用）；urlguard（v0.15.0 起）出站 SSRF 防护原语——CheckURL 字面量校验（私网/loopback/链路本地含云元数据 169.254.169.254/CGNAT/ULA/组播保留、.internal·.local·localhost 域名、scheme 白名单、IPv4-mapped IPv6 归一）+ DialFunc 拨号层预解析校验与实际 RemoteAddr 端点核对闭合 TOCTOU（Happy-Eyeballs 覆盖），构造态豁免 WithAllowPrivate/WithAllowCIDRs/WithAllowDomains，与 httpx WithDialFunc 一行组合（httpx#11）；cli（v0.16.0 起）框架无关可单测的子命令分发原语——App/Command + 退出码 0/1/2 写死在包里、usage 按 Summary 自动生成、不读 os.Args 不调 os.Exit（输出流全由调用方给）；pack（v0.16.0 起）迁移包容器原语——zip + manifest（格式版本/条数/每文件 SHA-256）+ JSONL 流式读写 + Inspect 体检一次列全问题并区分包损坏与版本不认识；tarx（v0.42.0 起）目录 tar 传输三件套（同口径预扫 Scan/流式写出 Write/防御式解包 Extract 跳过并点名 Zip Slip 穿越条目 + sha256 manifest 自证，#326；同波引入的 config 配置管线已随「配置双轨」治理删除——规范实现在 oekit/core/config）；v0.43.0 起三处收口——cache.Checker 构造期 fail-fast（nil refresh panic/WithClock(nil) 回退默认，#356）+ 刷新跑在 WithoutCancel 上（leader 断开不再把取消缓存成 failTTL 传染等待者，瞬态 Canceled 不入缓存，#352）+ SingleFlightCache 按调用注入路径不再按 key 合并（source 不可比较，合并即串味/丢 TTL/强刷退化；Refresh 与 load 分键，#353）；container.Ring 逻辑序归基（32 位平台高频写入不再回绕出负下标 panic，#354）；cache/pack/urlguard 三个裸 Option 改名 CheckerOption/WriterOption/GuardOption（#355，禁裸 Option 仓规收尾）；v0.44.0 起三面补齐——shellx 词法事实面 Analyze（tokenize：普通词/重定向运算符+目标/动态词三类事实分离 + HasRedirect/HasDynamic/按控制符分段，前缀规则判据不再被「git status > /etc/passwd」整类绕过，判不了就报错不尽力解析，#358）+ procx 子进程内存上限原语（WithMemoryLimit/MemGroup：cgroup v2 memory.max 创建·设置·清理 + MemoryLimitCapable 问询面，兑现失败 fail closed 拒绝执行不静默不限、OOM-kill 与非零退出可辨、换出面一并封死、非 Linux 如实降级，#359）+ resumable 分片上传/断点续传会话面（新包：会话创建/分片登记/断点查询/完成/中止/Sweep 状态机，CAS 进度·合并抢占·双源对账·孤儿清扫四坑单点化，纯内存状态面 + ChunkStore 接口化存储后端，#361）；v0.49.0/v0.50.0 起三件下沉新包——auditchain（append-only 审计哈希链内核：canonical 字段序单源 + sha256 链 + verify 首断点即停，宿主注入行源）、sse（游标回放应答器：订阅先于回放去重 + 心跳注释帧 + 慢消费者断流自愈；v0.77.0 起补客户端侧对偶——帧解析 ParseFrame/FrameReader + 消费游标去重判据 ClientCursor/AheadOf，消费侧去重状态塌缩成一个整数、内存有界 O(1)，pkg#751）、canon（策略面规范形指纹：canonical→版本哈希 + facet diff，schema 升格兜底）；v0.85.0 起新增 kv 子包——后端中立 KV 契约 + LocalStore（内存 LRU 实现）+ kvtest 契约套件（自 redisx/kv 迁入中立面，pkg#806）；redact 子包——请求体/日志字段敏感信息脱敏原语（凭证全量打码 ***REDACTED*** 不保留前后缀，与 stringx.Masker/pii 的定位口径分开，pkg#989/#990） | — |
| [logx](https://github.com/oekit/logx) | 统一日志门面（多后端可替换 + caller 归属；Sink 已迁嵌套模块 logx/sink，根包纯 stdlib）；WithFilter 脱敏/丢弃包装（FilterKey 命中键替换 ***/FilterFunc 丢整条，子 logger 保持规则）、Slogger/SlogHandler 正向桥（三方 slog 直接消费 logx 生态）、TraceHandler 任意 slog.Handler 自动注入 trace_id、NewAuditLogger 审计留痕（级别锁 Info，不受 LOG_LEVEL 降级）、LevelEnabler 热路径提前判级、ParseLogLevel 返回 (Level, error) + ParseLogLevelOr 配错退默认（v0.7.0）；优雅关停正身在 core/lifecycle.Manager（logx/shutdown 已删除，v0.5.0 起）；桥接子包 hlog/hertzlog/kitexlog 为嵌套模块按需引入 | — |
| [concurrency](https://github.com/oekit/concurrency) | 并发与流控原语（async/gopool/group/singleflight/progress/syncx/ratelimit/retry）+ window 滑动窗口 / breaker 自适应熔断（规范哨兵 ErrCircuitOpen）/ shedding CPU 自适应降载 / batch 攒批执行器（满条数/满字节/窗口去重）/ timewheel 单级时间轮；v0.5.0 起 retry 指数退避+抖动（MaxDelay 封顶/溢出饱和）、loop 周期原语（忙时丢 tick/单轮 panic 收编/FirstDelay 可打断）、async labeled RunSafe（panic 按任务标签上报）、syncx.FanInErr 逐槽错误（panic 槽显式标记）、KeyedLimiter 增强（容量护栏/RetryAfter/速率热更）并接入 pkg/singleflighttest 契约测试；v0.8.0 起 singleflight DoShared 折叠可观测（Result.Waiters）、async panic 统一收编 typed *PanicError（errors.As 可辨、携带栈）+ 实例级 Runner panic 路由、retry DelayHint（服务端 Retry-After 建议优先）+ JitterRatio 比例抖动 + retry/httpx Retryable 可重试性判定；v0.9.0 起 breaker 显式三态状态机 closed/open/half-open——冷却（WithProbeTimeout 缺省 1m）期满首个放行即半开探测、探测成功关闸清窗/失败重开、失联超时自动回收 + AbandonGen 显式放弃，GenBreaker 代绑定（AllowGen/SuccessGen/FailureGen/AbandonGen：代仅在探测放行自增、陈旧代回报整体作废、开放期失败不后移冷却）；v0.10.0 起 WithCooldown 独立业务冷却期（缺省回落 probeTimeout）+ WithConsecutiveFailures 连续失败计数触发（与速率型并联，补低 QPS 信号，对齐 Envoy consecutive_5xx）；v0.11.0 起 ratelimit Lockout 防爆破锁（fail2ban 形态：滑窗失败计数→阈值锁定拒绝 LockDuration→成功 Reset 清零/到期自解，CheckLocked 返回剩余时长）；v0.12.0 起 retry/httpx RetryableWithHeaders（403 + Retry-After/X-RateLimit-Remaining 头感知可重试判定，HeaderSource 零依赖抽象）、syncx FanInLimit 受限并发扇出（固定 worker 防下游过载）+ FanInLimitCtx（v0.14.0，ctx 感知：ctx 已取消未启动项 fn 一次不调、剩余槽快速排空 Canceled、在飞项照常落槽）、ratelimit WithTokenClock 时钟注入；v0.13.0 起 breaker 熔断期收敛到探测级（forcePass 强制探活 + 冷却期满半开探测，其余拒绝——SRE 公式退役为 closed→open 触发器，WithConsecutiveFailures 触发后流量真停）+ State()/State 枚举可观测出口；v0.16.0 起 ratelimit NewKeyedLimiterByFunc[K]——factory func(K) Limiter 按 key 定配额（一个管理器按接口维度分档位，NewKeyedLimiterOf 零破坏随迁；未登记 key 拿 factory 兜底档的坑已在 doc 点名，#31）；v0.17.0 起 KeyedLimiter.Create 护栏内原子登记（表满先回收空闲与 Allow 同路、仍满拒绝计 OverCapHits、已存在不覆盖——热更走 Replace；解决 ByFunc factory 库锁内调用致消费方锁序倒置，#33）；v0.18.0 起 retry.DoValue 泛型伴生——**带返回值的重试**（`DoValue[T](ctx, cfg, fn func(attempt int) (T, error))`；`Do` 改为**委托给** `DoValue`——退避序列/抖动/MaxDelay 封顶/DelayHint 优先/Retryable 门控/ctx 取消**只有一份实现**，杜绝「同一个仓里两份实现」；失败返回**零值**与最后一次错误） | [logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [core](https://github.com/oekit/core) | 应用基建件——governance 治理 schema、config 配置加载（LoadBootstrap/LoadDotEnv/Get* 系、default/env/range/options tag 校验、OverlaySource 多源叠加热更、ApplyEnvOverlay env 优先 12-factor 形态）、transport 协议无关传输上下文（Transporter/Header/Server·Client ctx 存取，仅标准库）、chain 中间件链（Handler/Middleware/Chain/Recovery/Timeout，与 nns-endpoint.Endpoint 同形）、lifecycle 契约 + Manager 优雅关停（自 logx/shutdown 迁入，日志 *slog.Logger——core 不再依赖 logx）、network IP 工具、version；v0.9.0 起 config FieldSet 显式提供集合（yaml 显式 port:0 不再被 default/env 覆盖——LoadBootstrap 默认接线，免全量指针化）+ require tag（必须 yaml/env 提供，缺失列全并附 env 提示）+ v0.9.1 修 yaml:,inline 字段在 FieldSet 下漏标记（inline 叶子显式零值曾被 default 覆盖）；v0.9.2 env 卫生改纯静态（仅格式/重名，移除依赖进程环境的拼写冒烟检查——误报 PATH/HOME、漏无人设置的真拼错，core#8），命名一致性走 LintEnvNaming 诊断 / WithEnvNamingLint 可选 fail-closed / ignorederived="true" 豁免；v0.10.0 起 config **严格模式**——`LoadBootstrap[T](envFlag string, opts ...LoadOption)` 传 `config.WithStrict()` 开启：未知键**拒载**（不再静默忽略），错误带**嵌套路径** + **该层合法键清单** + **近似拼写建议**（`UnknownKeyError`）；默认行为不变，严格模式显式开启；v0.11.0 起 config 加载入口按来源拆开——`LoadFile`（**任意路径**：CLI -config 路径、容器内固定挂载位）+ `Unmarshal`（**字节源**：API 下发 / 模板渲染 / 测试夹具），与 `LoadBootstrap`（etc/ 约定）共享**同一条解码线**，因此严格模式诊断面（嵌套路径 / 合法键清单 / 拼写建议）**与来源无关**；`LoadBootstrap` 行为与错误文案逐字不变 | [concurrency](https://github.com/oekit/concurrency)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [kitx](https://github.com/oekit/kitx) | 标识与校验（2027-01-01 自 authx 改回 kitx；2026-11-23 曾自 kitx 改名 authx 以消除与 RPC 框架仓 kitex 的一字之差）——uidgen（Snowflake 全局单例+Extract 元数据、RFC 4122 v4 UUID（收编 pkg/stringx.UUIDv4 全矩阵单源，kitx#528/#531）、RandomHex/RandomString 拒绝采样随机串）+ validator（go-playground/validator v10 接口化门面：struct tag 校验/自定义规则注册/ValidationError Unwrap 为 BizError 400 对接 middleware.Fail）+ hash（v0.2.0 起非密码学哈希助手 Md5Hex/Md5Bytes——缓存键/幂等键/短唯一 code，格式稳定承诺，pkg 2026-09-15 治理移除弱哈希后 kitx 侧收编 pkg#10），自 pkg v0.10.0 拆出 | [logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [metrics](https://github.com/oekit/metrics) | Prometheus 门面 + 弹性指标族 | [core](https://github.com/oekit/core) |
| [tracing](https://github.com/oekit/tracing) | OpenTelemetry 追踪 + trace_id 真相源（v0.3.0 起 OTLP 双协议导出：gRPC 缺省 / HTTP，Config.Protocol + Headers，切换协议不丢传播器/指标/旧 provider 关闭） | [logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [registry](https://github.com/oekit/registry) | 注册发现核心（provider 无关 SPI：Registrar/Discoverer/Subscriber/ConfigStore + 实例模型 + netutil）+ sdbridge + registrymocks——**根仓零第三方依赖**；Nacos 实现与 Nacos 配置源已拆成嵌套模块（v0.5.0 起：registry/nacosimpl、registry/nacos——nacos-sdk-go 重依赖隔离在此，实测单独引入即拖 63 个第三方模块，不隔离时只要 SPI 接口的消费方也会被连带拖入） | [concurrency](https://github.com/oekit/concurrency)、[core](https://github.com/oekit/core)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [gormx](https://github.com/oekit/gormx) | SQL/GORM 全家——连接池增强、框架无关 CRUD Service、仓储（原 oekit/gorm，v0.3.0 更名） | [logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [redisx](https://github.com/oekit/redisx) | Redis 全家——客户端封装（根包）、分布式缓存 cache/、分布式锁 distlock（Locker 同形可互换；Renew 手动续期（false=锁丢失，不进 Locker 接口保 etcdx 互换）+ WithAutoRenew 覆盖 TryLock 自动续期（v0.8.0 feat!：此前组合不续期）；Semaphore ZSET 槽位信号量（v0.8.0：Acquire 同 identifier 幂等刷新 + Lua 内原子清过期槽崩溃自愈、Renew 仅未过期槽可续、Cleanup 返条数、无 Redis 降级 fail-fast））、分布式限流 ratelimit（Lua 三态 + 故障本地兜底）；v0.9.0 起 distlock Lockout 分布式防爆破锁（Redis 侧 fail2ban：滑窗失败计数→阈值锁定 Penalty→Reset 清零，与 concurrency/ratelimit.Lockout 进程内孪生——多实例共享计数是存在理由；惩罚只按首次触发计算、nil client fail-fast 不降级，#6） | [concurrency](https://github.com/oekit/concurrency)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [etcdx](https://github.com/oekit/etcdx) | etcd 全家——客户端封装（根包：生产默认值/Health 探活/Close(ctx) 幂等）、registry 注册发现实现（SPI 对接 registry/nacos 链路：Lease KeepAlive 注册 + 丢约指数退避自动重注册、prefix Watch 订阅推送、ConfigStore KV 配置监听）、distlock 分布式锁（Session+concurrency.Mutex 公平排队，接口与 redisx/distlock.Locker 同形可互换，可选无 etcd 降级放行） | [concurrency](https://github.com/oekit/concurrency)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry) |
| [data](https://github.com/oekit/data) | 数据访问门面——复刻 ekit data/ 能力面：cache/rediscache/crud/datatypes/distlock/gormrepo/gormx/redisx/cachetest 九子包 re-export（timertask 门面壳 v0.25.0 起拆除——零消费方的门面跟版税）（类型同一，实现住 pkg 与各子仓）+ cached 缓存读写编排（写后失效/事务提交后失效/查询缓存版本号失效/GetByIDs 批量点读 MGet 快路径/bloom 防穿透）+ twolevel 两级缓存与跨实例失效广播（v0.7.0 起本仓唯二非 re-export 实现）；v0.15.0 起壳跟随源仓演进——cache 壳补 LocalCache 可选形状（EvictPolicy/Sweeper/HitGetter）、cachetest 壳补 5 个契约套件入口（套件 8 → 13 场景）、v0.18.0 起 cache 壳补 PeekGetter 别名 + cachetest 壳补 2 个 stale-if-error 契约入口（套件 13 → 15 场景）、timertask 壳的 Redis 形态随源仓 v0.2.0 迁至嵌套模块 timertask/redis（壳不再转发 RedisBackend/ShardManager，Redis 形态直接依赖该嵌套模块）；all/ 聚合模块已废弃 retract | [concurrency](https://github.com/oekit/concurrency)、[gormx](https://github.com/oekit/gormx)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg)、[redisx](https://github.com/oekit/redisx) |
| [httpx](https://github.com/oekit/httpx) | HTTP 客户端 + 负载均衡——服务发现/熔断（规范哨兵 ErrCircuitOpen）/重试/指标/OTel 透传；loadbalance Selector 形态（RoundRobin/Random/Weighted/一致性哈希权重感知虚拟副本/p2c 自适应——EWMA 经 DoneFunc 回写建立、Err 计 1s 惩罚；WithFilter 按元数据过滤；v0.4.0 起 Balancer 全家族删除无兼容路径）；codec 注册制编解码器（json 内置 + form 表单，DoCodec 请求按 codec 序列化、响应按 Content-Type 反查回退请求 codec）；v0.6.0 起 net/http 桥接层 NewRoundTripper/StdClient——存量标准库外呼一行 Transport 接入熔断/重试/指标/链路（重试缺省关显式开、非 2xx 非错误、hop-by-hop 隔离，#8）；v0.8.0 起 SafeDialFunc/WithSafeDial 出站 SSRF 防护胶水（判定单源 pkg/urlguard v0.15.0：解析 IP 全量预检 + 实际 RemoteAddr 端点核对闭合重解析 TOCTOU、Happy-Eyeballs 覆盖，构造态豁免；v0.7.0 内置的独立 httpx/urlguard 实现收敛删除，#11） | [concurrency](https://github.com/oekit/concurrency)、[logx](https://github.com/oekit/logx)、[metrics](https://github.com/oekit/metrics)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry)、[tracing](https://github.com/oekit/tracing) |
| [network](https://github.com/oekit/network) | 轻量网络客户端——WebSocket/NATS/MQ 抽象、连接与流工具 | [concurrency](https://github.com/oekit/concurrency)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg)、[tracing](https://github.com/oekit/tracing) |
| [timertask](https://github.com/oekit/timertask) | 分片定时任务（FNV-1a、心跳续约）；v0.1.5 起可选可靠投递 DeliveryAtLeastOnce（租约 + Ack + 可见性超时；过期租约回扫重投/死信、停机 best-effort 收租，v0.1.7 接入生命周期真正生效）；v0.2.0 起 **Redis 后端迁至嵌套模块 timertask/redis**（根包不再引 go-redis/logx/concurrency，require 仅 pkg——import timertask 与 import timertask/local 的模块依赖面均无 redis，纯 stdlib 嵌入式场景可用）+ **新增 local 子包 cron 调度器 Scheduler**（表达式复用 pkg/timex/cron 不另写一份；并发度/CatchUp 补跑/退出语义明确，FakeClock 假时钟驱动、触发点序列可确定性断言） | [pkg](https://github.com/oekit/pkg) |
| [middleware](https://github.com/oekit/middleware) | Hertz 标准中间件栈（模块根 mw，双层目录已收平）+ contrib 桥接 + hmw + SheddingMiddleware 自适应降载 + chainmw 子包（transport 感知框架无关中间件，基于 core/chain+transport：Recovery 带 panic 隔离上报钩子 WithRecoveryReporter、AccessLog skip+redact+自定义字段、MetadataPropagate——kitex 经 kitex/chainmw.ToKitex 复用同一实现，根包 Recovery/AccessLog 已薄壳化复用 chainmw 内核、下游 handler 可经 transport.FromServerContext 读协议无关传输信息）；v0.6.0 起 accesslog 凭证路径脱敏（WithAccessLogRedactPathPrefixes）、ratelimit 默认 KeyFunc 去端口（连接桶→地址桶）；v0.11.0 起 WithAccessLogSink 落库 sink（AccessRecord{Method,Path,Status,Latency,ClientIP,UserAgent,TraceID} 与日志同源、c 同传可读业务键、error/panic 只记 Warn 不影响主链路、SkipPaths 命中不触发）+ chainmw.WithSink 内核同构（kitex 随 ToKitex 获得）+ StackConfig.DisableResponseWrap 响应自管一键形态（TraceID→Recovery→AccessLog）与 AccessLogOptions 透传 + doc/README「适用边界」段（响应契约统一 vs handler 自管的推荐组合，#18）；v0.12.0 起 AccessLog panic 恢复点产出记录（AccessRecord.Panic 标记 + Err 摘要，Hertz status 按 Recovery 缺省 500）后按原值重抛——panic 请求不再零访问记录，sink/kitex 桥接同步留痕，#20；v0.13.0 起 accesslog 内建日志可关闭/改道（WithAccessLogSilent 只采不写、WithAccessLogLogger 注入宿主 logger 避免双写；静默下 skip/redact/sink/panic 记录照常），内核 chainmw.WithSilent 同构（kitex 随 ToKitex 获得），#38 | [concurrency](https://github.com/oekit/concurrency)、[core](https://github.com/oekit/core)、[kitx](https://github.com/oekit/kitx)、[logx](https://github.com/oekit/logx)、[metrics](https://github.com/oekit/metrics)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry)、[tracing](https://github.com/oekit/tracing) |
| [k8s](https://github.com/oekit/k8s) | Kubernetes 客户端封装——RESTConfig/Clientset/DynamicClient 构建（显式 kubeconfig → KUBECONFIG 显式意图 → in-cluster 自动 → ~/.kube/config 逐级回退，QPS/Burst 限流默认 50/100、负值=禁用客户端限流）+ leaderelection 子包 Lease 选主简化封装（OnStartedLeading/OnStoppedLeading/OnNewLeader 回调，主备单活，仅要求 Lease CRUD 权限；失权与 ctx 取消并存时失权优先上抛 ErrLostLeadership，续约失败与取消同窗不掩蔽） | [logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [nns](https://github.com/oekit/nns) | NNS 服务治理客户端——provider 无关发现/配置/实例缓存 | [concurrency](https://github.com/oekit/concurrency)、[core](https://github.com/oekit/core)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry) |
| [nns-endpoint](https://github.com/oekit/nns-endpoint) | NNS 端点工厂——per-service 熔断、换实例重试、gRPC 池 | [concurrency](https://github.com/oekit/concurrency)、[httpx](https://github.com/oekit/httpx)、[logx](https://github.com/oekit/logx)、[metrics](https://github.com/oekit/metrics)、[nns](https://github.com/oekit/nns)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry) |
| [bootstrap](https://github.com/oekit/bootstrap) | 应用生命周期引导——New(WithServiceName/WithShutdownTimeout/WithBeforeServe) + Run(fn) + healthz；App.Ready/ReadyChan/IsReady 就绪门（幂等并发安全）——嵌套 bootstrap/nacos 自 v0.3.0 起 NNS 注册延迟到 Ready 之后（server 就绪 → userFn 触发 Ready → 才进注册中心）、关停序 nns 反注册先于 server 关闭；就绪门漏接时可观测——nacos 看门狗超时打 ERROR 点明「服务不会注册到注册中心」（WithReadyTimeout 可调）+ NNSComponent.RegistrationState() 暴露注册阶段（pending/registered/failed/skipped/shutdown）；Metrics/Tracing 在嵌套模块 bootstrap/obs | [concurrency](https://github.com/oekit/concurrency)、[core](https://github.com/oekit/core)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
| [hertz](https://github.com/oekit/hertz) | Hertz 运行时集成（模块根扁平化）——日志桥接、生命周期、SSE/health/metrics、适配器、OTel、crudh/validatorh（基于 kitx/validator）/versionh（原 handler 微库收编）；RunServer 变参就绪门 WithOnReady（TCP 探活可建连后回调，探活超时按启动失败优雅关机；缺省超时 5s 经 WithReadyProbeTimeout 调整——探活目标默认由 server 自动解析的单个监听地址（Options.Addr；空则 Listener 地址），可用 WithReadyProbeAddr 显式覆盖（对齐 kitex WithReadyAddr，端口归属预检）），配合 bootstrap Ready 实现 NNS 延迟注册；transportx（hertz→core/transport 同构适配器）+ chainmw 桥接 | [bootstrap](https://github.com/oekit/bootstrap)、[concurrency](https://github.com/oekit/concurrency)、[core](https://github.com/oekit/core)、[kitx](https://github.com/oekit/kitx)、[logx](https://github.com/oekit/logx)、[metrics](https://github.com/oekit/metrics)、[middleware](https://github.com/oekit/middleware)、[nns](https://github.com/oekit/nns)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry)、[tracing](https://github.com/oekit/tracing) |
| [kitex](https://github.com/oekit/kitex) | Kitex 生态——日志桥接、治理热更、生命周期、BizError 桥接、kitexotel、istio（xDS 动态熔断，原 istio 微库收编）；RunServer 变参就绪门（WithOnReady/WithReadyAddr/WithReadyProbeTimeout）+ chainmw.ToKitex（core/chain.Middleware → kitex 中间件，与 hertz 共享 middleware/chainmw 实现）+ transportx | [bootstrap](https://github.com/oekit/bootstrap)、[concurrency](https://github.com/oekit/concurrency)、[core](https://github.com/oekit/core)、[logx](https://github.com/oekit/logx)、[metrics](https://github.com/oekit/metrics)、[nns](https://github.com/oekit/nns)、[pkg](https://github.com/oekit/pkg)、[registry](https://github.com/oekit/registry)、[tracing](https://github.com/oekit/tracing) |
| [workflow](https://github.com/oekit/workflow) | 组合式流程编排——串行/并行/异步/条件分支 + Hook AOP | [concurrency](https://github.com/oekit/concurrency)、[logx](https://github.com/oekit/logx)、[pkg](https://github.com/oekit/pkg) |
## 改名说明（kitx → authx → kitx）

- **2026-11-23 kitx → authx**：内容（uidgen/validator/hash/jwt/authz/auth/pwd）与
  RPC 框架封装仓 `oekit/kitex` 一字之差，org 内文档与 AI 检索反复发生误查
  （审计确认的结构性命名风险）；且「kitx」名字本身不表意——内容 90% 是认证/
  授权/jwt/pwd/authz。module 路径同步改为 `github.com/oekit/kitx`，GitHub 旧
  路径 `oekit/kitx` 重定向到新仓。
- **2027-01-01 authx → kitx（改回）**：仓名与 module 路径改回 `oekit/kitx`、
  `github.com/oekit/kitx`（v0.27.0 BREAKING）。旧 module 路径
  `github.com/oekit/kitx` 冻结在 v0.26.4；消费方需改 import 前缀与 require
  并抬到 v0.27.0（org 内 hertz、middleware 两处，org 外 yi-nology 若干仓）。
