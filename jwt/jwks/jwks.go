// Package jwks 提供 JWKS 拉取/缓存/轮换验签助手（#343）：配合 authx/jwt 的
// WithKeyIDResolver 按 header kid 选 RSA 公钥，消费方（典型为 OIDC RP 验
// id_token）不再自管 JWKS 端点拉取、缓存 TTL 与 kid 轮换细节。本包只做选钥，
// 签名/exp/leeway 等校验语义完全复用 jwt.Parse（RS256-only、强制 exp、
// 缺省 30s leeway），不重开一套解析面。
//
// 典型用法（OIDC RP：discovery/换票可继续用 go-oidc 等库，仅 id_token 验签
// 收敛到 oekit）：
//
//	v, err := jwks.NewJWKSVerifier("https://idp.example.com/.well-known/jwks.json")
//	claims, err := jwt.Parse(idToken, nil,
//	    jwt.WithKeyIDResolver(v.ResolveKey),
//	    jwt.WithExpectedIssuer("https://idp.example.com"),
//	    jwt.WithAudience(clientID),
//	)
//
// 网络语义（fail-closed 与 stale-if-error 的取舍）：
//   - 拉取失败且从未成功拉取过（无缓存）⇒ ResolveKey 返回错误，验签失败，
//     不放行——没有密钥就没有信任锚；
//   - 拉取失败但已有旧缓存 ⇒ 按 stale-if-error 返回旧缓存里的密钥（IdP 短暂
//     故障不批量打挂已签发令牌的验签；代价是轮换后的新令牌在 IdP 故障期验签
//     失败，以及已摘除密钥在缓存内 TTL 窗口内仍被信任——由 CacheTTL 封顶）。
//     未命中旧缓存的 kid 仍返回错误，不放行。
//
// 并发与限流：JWKSVerifier 内建互斥锁，拉取期间同实例的其余选钥请求排队——
// 换来「一次轮换只打一次 IdP」的确定性；拉取有单次超时（缺省 10s，注入
// http.Client 后由其 Timeout 约束），响应体上限 1MiB。未知 kid 触发的刷新
// 受最小刷新间隔限流（缺省 30s，WithMinRefreshInterval 可调），限流窗口内
// 不重复打 IdP；缓存过期触发的刷新同受该限流约束，窗口内直接走 stale-if-error。
//
// JWK 解析（RFC 7517）：只取 kty=RSA 的条目；kid 为空或 n/e 畸形无法解码
// 的 RSA 条目跳过（后者记警告日志——单条坏条目不得毒化整份 JWKS，RFC 7517
// §5.1 不要求各条目都合法，真实 IdP 轮换可能残留坏条目，#384）；重复 kid
// 后者覆盖前者。n/e 按 base64url（无 padding）解码（容忍尾部 '='），
// kty != RSA 的条目（EC/oct 等）跳过。整个 JWKS 解析后没有任何可用 RSA 密钥
// 才视同拉取失败（半残/空响应不替换旧缓存）。
//
// 生命周期: Experimental
package jwks

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/oekit/logx"
	bizerrors "github.com/oekit/pkg/errors"
)

// log 是本包的懒解析日志器（SDK/基础包规范：Delegating，禁止 Default()）。
var log = logx.Delegating("authx/jwt/jwks")

// ErrUnknownKeyID 表示 JWKS（含限流刷新后的最新快照）中不存在该 kid。
// 与 jwt 的错误链纪律一致：ResolveKey 的错误会被 Parse 包进 ErrInvalidToken
// 双 %w 链，外层可同时 errors.Is 到本哨兵与 jwt.ErrInvalidToken。
var ErrUnknownKeyID = errors.New("jwks: 未知 kid")

// ErrFetchFailed 表示 JWKS 端点拉取或解析失败（网络错误/非 200/JSON 非法/
// 无可用 RSA 密钥）。有旧缓存时 ResolveKey 走 stale-if-error，本哨兵只在
// 「无缓存可兜底」时上抛。
var ErrFetchFailed = errors.New("jwks: 拉取失败")

const (
	// defaultCacheTTL 是缓存缺省 TTL。10 分钟：IdP 密钥轮换频率极低（常见
	// 为天/周级），TTL 只封顶「已摘除密钥的残效窗口」，过短只会放大对 IdP
	// 的无谓拉取。
	defaultCacheTTL = 10 * time.Minute
	// defaultMinRefreshInterval 是未知 kid 触发刷新的缺省限流窗口（#343）：
	// 30s 内至多打 IdP 一次——伪造/陈旧 kid 的令牌洪峰不会被放大成对 IdP
	// 的请求风暴。
	defaultMinRefreshInterval = 30 * time.Second
	// defaultFetchTimeout 是单次拉取的缺省超时（探测类 ≤10s 仓规）。
	defaultFetchTimeout = 10 * time.Second
	// maxBodyBytes 是 JWKS 响应体上限，防异常端点拖垮内存。
	maxBodyBytes = 1 << 20
)

// jwksOptions 是构造选项的内部表示。
type jwksOptions struct {
	httpClient         *http.Client
	cacheTTL           time.Duration
	minRefreshInterval time.Duration
	nowFn              func() time.Time
}

// JWKSOption 是 NewJWKSVerifier 的函数选项。
type JWKSOption func(*jwksOptions)

// WithHTTPClient 注入 JWKS 拉取用的 http.Client（自定义 Transport/TLS/代理/
// 超时都经它传入）。nil 显式回退缺省客户端（单次超时 10s）；注入后单次拉取
// 上限由调用方 client 的 Timeout 约束，本包不再叠加。
func WithHTTPClient(c *http.Client) JWKSOption {
	return func(o *jwksOptions) {
		if c == nil {
			return
		}
		o.httpClient = c
	}
}

// WithCacheTTL 设置 JWKS 缓存 TTL（缺省 10 分钟）。值 ≤ 0 视为非法，构造期
// 返回错误 fail-fast——「每个请求都拉一次」是打 IdP 的反模式，不设静默兼容。
func WithCacheTTL(d time.Duration) JWKSOption {
	return func(o *jwksOptions) { o.cacheTTL = d }
}

// WithMinRefreshInterval 设置未知 kid 触发刷新的最小间隔（缺省 30s）。值 ≤ 0
// 视为非法，构造期返回错误——无限流间隔会让每个伪造 kid 的令牌都穿透到 IdP。
func WithMinRefreshInterval(d time.Duration) JWKSOption {
	return func(o *jwksOptions) { o.minRefreshInterval = d }
}

// WithClock 注入时钟（缺省 time.Now），供缓存 TTL 与刷新限流获得确定性
// 测试。nil 显式回退缺省时钟（与 jwt.WithNow(nil) 同口径）。
func WithClock(f func() time.Time) JWKSOption {
	return func(o *jwksOptions) {
		if f == nil {
			return
		}
		o.nowFn = f
	}
}

// JWKSVerifier 持有 JWKS 端点、密钥缓存与刷新限流状态。零值不可用，用
// NewJWKSVerifier 构造；构造本身不发网络请求（首次 ResolveKey 懒拉取），
// 需要预热/运维手动拉取时显式调 Refresh。并发安全。
type JWKSVerifier struct {
	endpoint           string
	client             *http.Client
	cacheTTL           time.Duration
	minRefreshInterval time.Duration
	nowFn              func() time.Time

	// mu 保护以下缓存与限流状态；拉取全程持锁（同实例选钥排队，一次轮换
	// 只打一次 IdP）。
	mu            sync.Mutex
	keys          map[string]*rsa.PublicKey
	fetchedAt     time.Time // 最近一次成功拉取时刻；zero 表示从未成功
	lastAttemptAt time.Time // 最近一次拉取尝试时刻（限流基准，成败都算）
	lastFetchErr  error     // 最近一次拉取失败原因（成功清空；无缓存被限流时用于保持 ErrFetchFailed 语义）
}

// NewJWKSVerifier 构造 JWKS 验签助手。url 必须是合法的 http/https URL
// （discovery 文档里的 jwks_uri 直接传入即可）；选项非法值（CacheTTL /
// MinRefreshInterval ≤ 0）构造期返回错误 fail-fast。nil 选项参数显式回退
// 缺省值。
func NewJWKSVerifier(rawURL string, opts ...JWKSOption) (*JWKSVerifier, error) {
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, bizerrors.Newf("jwks: 非法 JWKS URL %q（必须是合法的 http/https 地址）", rawURL)
	}
	o := &jwksOptions{
		cacheTTL:           defaultCacheTTL,
		minRefreshInterval: defaultMinRefreshInterval,
		nowFn:              time.Now,
	}
	for _, opt := range opts {
		opt(o)
	}
	if o.httpClient == nil {
		o.httpClient = &http.Client{Timeout: defaultFetchTimeout}
	}
	if o.cacheTTL <= 0 {
		return nil, bizerrors.Newf("jwks: CacheTTL 必须 > 0，当前 %v——「每个请求都拉一次」是打 IdP 的反模式，fail-fast 不做静默兼容", o.cacheTTL)
	}
	if o.minRefreshInterval <= 0 {
		return nil, bizerrors.Newf("jwks: MinRefreshInterval 必须 > 0，当前 %v——无限流间隔会让每个伪造 kid 的令牌都穿透到 IdP", o.minRefreshInterval)
	}
	return &JWKSVerifier{
		endpoint:           rawURL,
		client:             o.httpClient,
		cacheTTL:           o.cacheTTL,
		minRefreshInterval: o.minRefreshInterval,
		nowFn:              o.nowFn,
	}, nil
}

// ResolveKey 按 kid 返回 RSA 公钥，签名与 jwt.WithKeyIDResolver 直接兼容：
//
//	v, _ := jwks.NewJWKSVerifier(jwksURI)
//	claims, err := jwt.Parse(token, nil, jwt.WithKeyIDResolver(v.ResolveKey))
//
// 语义（fail-closed）：
//   - kid 为空 ⇒ 直接返回错误（不带 kid 的令牌无法选钥，与 jwt.headerKeyID
//     同口径）；
//   - 缓存缺失/过期 ⇒ 限流刷新后再选；刷新失败且有旧缓存 ⇒ stale-if-error
//     返回旧缓存密钥；无旧缓存 ⇒ ErrFetchFailed；
//   - 缓存内无该 kid ⇒ 再触发一次限流刷新（覆盖「缓存是轮换前快照」的常态），
//     仍无 ⇒ ErrUnknownKeyID。
func (v *JWKSVerifier) ResolveKey(kid string) (*rsa.PublicKey, error) {
	if kid == "" {
		return nil, bizerrors.New("jwks: kid 不能为空——不带 kid 的令牌无法从 JWKS 选钥")
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.nowFn()

	var fetchErr error
	var attempted bool
	// 缓存缺失或过期 ⇒ 限流刷新；未知 kid 分支在下方统一兜底。
	if v.keys == nil || now.Sub(v.fetchedAt) >= v.cacheTTL {
		attempted, fetchErr = v.refreshLocked(now)
	}
	if pub, ok := v.keys[kid]; ok {
		return pub, nil
	}
	if v.keys == nil {
		// 无缓存不存在「未知 kid」语义——没有密钥快照只有拉取失败/限流等待。
		// 被限流时 refreshLocked 返回 (false, nil)，此处必须保留 ErrFetchFailed
		// 并包装上次失败原因，不能退化成 ErrUnknownKeyID（调用方按错误链分流：
		// 拉取故障可重试、未知 kid 是令牌问题）。
		if fetchErr != nil {
			return nil, bizerrors.Wrapf(fetchErr, "按 kid %q 选公钥失败", kid)
		}
		if !attempted {
			if v.lastFetchErr != nil {
				return nil, bizerrors.Wrapf(v.lastFetchErr, "按 kid %q 选公钥失败（无缓存且处于刷新限流窗口，不重试；上次拉取失败）", kid)
			}
			return nil, bizerrors.Wrapf(ErrFetchFailed, "按 kid %q 选公钥失败（无缓存且处于刷新限流窗口，不重试）", kid)
		}
		return nil, bizerrors.Wrapf(ErrFetchFailed, "按 kid %q 选公钥失败（无缓存）", kid)
	}
	if fetchErr == nil {
		// 缓存尚新鲜但无该 kid（缓存可能是轮换前的快照）⇒ 再触发一次限流
		// 刷新。刚在 TTL 分支拉过的话，这里的限流会把它挡住（同一 now，
		// 窗口内不重复打 IdP）。
		_, fetchErr = v.refreshLocked(now)
		if pub, ok := v.keys[kid]; ok {
			return pub, nil
		}
	}
	if fetchErr != nil {
		return nil, bizerrors.Wrapf(fetchErr, "按 kid %q 选公钥失败", kid)
	}
	return nil, bizerrors.Wrapf(ErrUnknownKeyID, "JWKS 无 kid %q", kid)
}

// Refresh 立即拉取一次 JWKS 并替换缓存，不受刷新限流约束（显式预热/运维
// 手动触发）。失败时保留旧缓存并返回错误。
func (v *JWKSVerifier) Refresh() error {
	v.mu.Lock()
	defer v.mu.Unlock()
	now := v.nowFn()
	// 显式刷新同样占用限流窗口，避免与后续自动刷新双打 IdP。
	v.lastAttemptAt = now
	keys, err := v.fetch()
	if err != nil {
		v.lastFetchErr = err
		return err
	}
	v.keys = keys
	v.fetchedAt = now
	v.lastFetchErr = nil
	return nil
}

// refreshLocked 是 ResolveKey 路径上的限流刷新调用（调用方持锁）。返回
// (是否实际执行了拉取, 拉取错误)；限流窗口内直接返回 (false, nil)。
func (v *JWKSVerifier) refreshLocked(now time.Time) (bool, error) {
	if !v.lastAttemptAt.IsZero() && now.Sub(v.lastAttemptAt) < v.minRefreshInterval {
		return false, nil
	}
	v.lastAttemptAt = now
	keys, err := v.fetch()
	if err != nil {
		// 拉取失败不动旧缓存：stale-if-error 的兜底材料；失败原因留存供
		// 无缓存限流窗口内的 ResolveKey 保持 ErrFetchFailed 语义。
		v.lastFetchErr = err
		return true, err
	}
	v.keys = keys
	v.fetchedAt = now
	v.lastFetchErr = nil
	return true, nil
}

// jwksDocument 是 JWKS 端点的响应结构（RFC 7517 §5）。
type jwksDocument struct {
	Keys []jwk `json:"keys"`
}

// jwk 是单个 JWK 条目。只解析 RSA 验签所需的四个字段；其他字段（use/alg/
// x5c 等）与未知 kty 条目一律忽略——本包只做选钥，不做 JWK 全语义校验。
type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// fetch 拉取并解析 JWKS，返回 kid → 公钥的全新映射。任何失败（网络/状态码/
// JSON/无可用 RSA 密钥）都返回包装 ErrFetchFailed 的错误。
func (v *JWKSVerifier) fetch() (map[string]*rsa.PublicKey, error) {
	// 注入 client 自带 Timeout 时由其约束全程（含读体），本包不叠加；缺省
	// client（Timeout 已设 10s）与无 Timeout 的注入 client 由这里的 ctx 兜底。
	ctx := context.Background()
	if v.client.Timeout == 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultFetchTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.endpoint, nil)
	if err != nil {
		return nil, bizerrors.Wrapf(ErrFetchFailed, "构造 JWKS 请求失败")
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, bizerrors.Wrapf(ErrFetchFailed, "拉取 JWKS 端点失败")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, bizerrors.Wrapf(ErrFetchFailed, "JWKS 端点返回非 200 状态 %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, bizerrors.Wrapf(ErrFetchFailed, "读取 JWKS 响应失败")
	}
	if len(body) > maxBodyBytes {
		return nil, bizerrors.Wrapf(ErrFetchFailed, "JWKS 响应超过 %d 字节上限", maxBodyBytes)
	}
	var doc jwksDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, bizerrors.Wrapf(ErrFetchFailed, "JWKS JSON 解析失败")
	}
	keys := make(map[string]*rsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.Kid == "" {
			continue
		}
		pub, err := decodeRSAPublicKey(k.N, k.E)
		if err != nil {
			// 单条畸形 JWK 不得毒化整份 JWKS（#384）：跳过并记日志。此前整体
			// 返回错误会让并存的可用密钥一并不可用（首次接入全量 fail-closed、
			// 有缓存时轮换新 kid 永远进不了缓存）；全部条目都不可用才在下方
			// 视同拉取失败。
			log.CtxWarn(ctx, "JWKS 条目解析失败，已跳过", "kid", k.Kid, logx.ErrKey, err)
			continue
		}
		keys[k.Kid] = pub
	}
	if len(keys) == 0 {
		// 空/半残 JWKS 视同拉取失败：不替换旧缓存（否则一次异常空响应会
		// 清空全部信任锚，批量打挂验签）。
		return nil, bizerrors.Wrapf(ErrFetchFailed, "JWKS 无任何可用 RSA 密钥（%d 个条目）", len(doc.Keys))
	}
	return keys, nil
}

// decodeRSAPublicKey 由 JWK 的 n/e（base64url 无 padding）构造 RSA 公钥。
// 容忍尾部 '='（部分实现会带 padding），其余按 RFC 7517 §6.3 严格解码。
func decodeRSAPublicKey(n, e string) (*rsa.PublicKey, error) {
	nb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(n, "="))
	if err != nil {
		return nil, bizerrors.Wrapf(err, "模数 n 不是合法 base64url")
	}
	eb, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(e, "="))
	if err != nil {
		return nil, bizerrors.Wrapf(err, "指数 e 不是合法 base64url")
	}
	if len(nb) == 0 {
		return nil, bizerrors.New("模数 n 为空")
	}
	if len(eb) == 0 || len(eb) > 4 {
		return nil, bizerrors.Newf("指数 e 长度非法（%d 字节）", len(eb))
	}
	ev := int(new(big.Int).SetBytes(eb).Int64())
	if ev < 3 || ev > math.MaxInt32 {
		return nil, bizerrors.Newf("指数 e 非法（%d）", ev)
	}
	return &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: ev}, nil
}
