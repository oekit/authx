package jwks

import (
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/oekit/authx/jwt"
)

// testKeys 是包级复用的三把 RSA 密钥（k1/k2 轮换对 + k3 兜底），
// rsa.GenerateKey 2048 开销可观，sync.Once 生成一次全体测试共享。
var (
	testKeysOnce              sync.Once
	testKP1, testKP2, testKP3 *jwt.KeyPair
)

func initTestKeys(t *testing.T) {
	t.Helper()
	testKeysOnce.Do(func() {
		for _, dst := range []**jwt.KeyPair{&testKP1, &testKP2, &testKP3} {
			kp, err := jwt.GenerateKeyPair(2048)
			if err != nil {
				panic(err)
			}
			*dst = kp
		}
	})
}

// fakeClock 是测试时钟：默认停在 T0，Advance 手动步进，缓存 TTL 与刷新
// 限流窗口可确定性断言。
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Unix(1767225600, 0)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// jwksServer 是可编程 JWKS 端点：Keys 是当前发布的密钥条目，StatusCode 可
// 切 500 模拟故障；Hits 计数每次请求（限流断言依据）。
type jwksServer struct {
	*httptest.Server
	keysMu     sync.Mutex
	keys       []map[string]any
	statusCode atomic.Int64
	hits       atomic.Int64
}

func newJWKSServer(t *testing.T) *jwksServer {
	t.Helper()
	s := &jwksServer{}
	s.statusCode.Store(http.StatusOK)
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.hits.Add(1)
		if code := s.statusCode.Load(); code != http.StatusOK {
			w.WriteHeader(int(code))
			return
		}
		s.keysMu.Lock()
		body, err := json.Marshal(map[string]any{"keys": s.keys})
		s.keysMu.Unlock()
		if err != nil {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(body)
	}))
	t.Cleanup(s.Close)
	return s
}

// Serve 替换端点发布的 JWK 条目（密钥轮换即改这里）。
func (s *jwksServer) Serve(entries ...map[string]any) {
	s.keysMu.Lock()
	defer s.keysMu.Unlock()
	s.keys = entries
}

// hits_ 返回累计请求次数（避免与字段名冲突）。
func (s *jwksServer) hitCount() int64 { return s.hits.Load() }

// rsaJWK 按 RFC 7517 构造 RSA JWK 条目（base64url 无 padding；padded=true
// 时保留 padding，验证解码侧容忍度）。
func rsaJWK(kid string, pub *rsa.PublicKey, padded bool) map[string]any {
	n := base64.RawURLEncoding.EncodeToString(pub.N.Bytes())
	e := base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	if padded {
		n = pad(n)
		e = pad(e)
	}
	return map[string]any{"kty": "RSA", "kid": kid, "n": n, "e": e}
}

func pad(s string) string {
	for len(s)%4 != 0 {
		s += "="
	}
	return s
}

// signToken 用 kp 签 RS256 令牌（带 kid）。
func signToken(t *testing.T, kp *jwt.KeyPair, kid string, opts ...jwt.SignOption) string {
	t.Helper()
	base := []jwt.SignOption{jwt.WithKeyID(kid), jwt.WithIssuer("https://idp.example.com")}
	token, err := jwt.Sign(kp, append(base, opts...)...)
	if err != nil {
		t.Fatalf("jwt.Sign() error = %v", err)
	}
	return token
}

// #343 验收：正常验签全链——httptest 出 JWKS（含非 RSA 条目与带 padding 的
// n/e，均按解析口径处理），jwt.Parse + WithKeyIDResolver 验 RS256 令牌，
// iss/aud/extra 声明闭环；缓存复用（两次解析只打一次 IdP）。
func TestVerifyHappyPath(t *testing.T) {
	initTestKeys(t)
	srv := newJWKSServer(t)
	srv.Serve(
		rsaJWK("k1", testKP1.Public, true), // 带 padding 容忍
		map[string]any{"kty": "EC", "kid": "ec1", "crv": "P-256", "x": "AA", "y": "AA"},
		map[string]any{"kty": "oct", "k": "AA"},
		rsaJWK("", testKP3.Public, false), // 空 kid 的 RSA 条目跳过
		rsaJWK("k2", testKP2.Public, false),
	)
	v, err := NewJWKSVerifier(srv.URL)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	token := signToken(t, testKP2, "k2",
		jwt.WithSubject("u1"),
		jwt.WithAudienceClaims("client-1"),
		jwt.WithClaim("tenant", "acme"),
		jwt.WithTTL(time.Hour),
	)
	for i := 0; i < 2; i++ {
		claims, err := jwt.Parse(token, nil,
			jwt.WithKeyIDResolver(v.ResolveKey),
			jwt.WithExpectedIssuer("https://idp.example.com"),
			jwt.WithAudience("client-1"),
		)
		if err != nil {
			t.Fatalf("jwt.Parse() #%d error = %v", i, err)
		}
		if claims.Subject != "u1" || claims.KeyID() != "k2" || claims.Extra["tenant"] != "acme" {
			t.Fatalf("claims = {sub:%q kid:%q extra:%v}", claims.Subject, claims.KeyID(), claims.Extra)
		}
	}
	if got := srv.hitCount(); got != 1 {
		t.Fatalf("两次解析后 IdP 请求次数 = %d, want 1（缓存复用）", got)
	}
}

// #343 验收：复用现有 Parse 的 exp/leeway/RS256-only 语义——过期令牌仍被拒
// （错误链可判 ErrTokenExpired），HS256 令牌在 RS256 入口仍被拒。
func TestParseSemanticsReused(t *testing.T) {
	initTestKeys(t)
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	expired := signToken(t, testKP1, "k1",
		jwt.WithIssuedAt(time.Now().Add(-2*time.Hour)),
		jwt.WithTTL(time.Hour),
	)
	if _, err := jwt.Parse(expired, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, gojwt.ErrTokenExpired) {
		t.Fatalf("过期令牌必须被拒且错误链可判 ErrTokenExpired, got %v", err)
	}

	sym, err := jwt.NewSymmetric([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewSymmetric() error = %v", err)
	}
	hsToken, err := sym.Sign(jwt.WithKeyID("k1"), jwt.WithTTL(time.Hour))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if _, err := jwt.Parse(hsToken, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, jwt.ErrInvalidToken) {
		t.Fatalf("HS256 令牌必须被 RS256 入口拒绝, got %v", err)
	}
}

// #343 验收：kid 轮换——JWKS 换 key 后旧 kid 令牌失效、新 kid 令牌生效；
// 缓存 TTL 到期触发的刷新同样生效。
func TestKeyRotation(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now), WithCacheTTL(time.Hour))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))
	tokK2 := signToken(t, testKP2, "k2", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("轮换前 k1 令牌必须通过, error = %v", err)
	}

	// IdP 轮换：JWKS 只发布 k2；步进过限流窗口（30s）。
	srv.Serve(rsaJWK("k2", testKP2.Public, false))
	clock.Advance(31 * time.Second)

	if _, err := jwt.Parse(tokK2, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("轮换后 k2 令牌必须生效, error = %v", err)
	}
	if got := srv.hitCount(); got != 2 {
		t.Fatalf("未知 kid 触发一次刷新后请求次数 = %d, want 2", got)
	}
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("轮换后旧 kid 必须失效, got %v", err)
	}
	if got := srv.hitCount(); got != 2 {
		t.Fatalf("限流窗口内旧 kid 复查不得再次打 IdP, hits = %d, want 2", got)
	}

	// TTL 到期触发的刷新：时钟步进过 cacheTTL，端点重新发布 k1 ⇒ k1 恢复。
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	clock.Advance(time.Hour)
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("TTL 到期刷新后 k1 令牌必须通过, error = %v", err)
	}
	if got := srv.hitCount(); got != 3 {
		t.Fatalf("TTL 到期刷新后请求次数 = %d, want 3", got)
	}
}

// #343 验收：未知 kid 刷新限流——限流窗口内反复带未知 kid 的令牌只打一次
// IdP；窗口外允许再刷新。
func TestUnknownKidRefreshRateLimited(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	// 首次解析拉起缓存（fetch #1）。
	if _, err := jwt.Parse(signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour)), nil,
		jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}

	// 同一时刻连续 3 次未知 kid：全部拒绝，且不新增请求。
	for i := 0; i < 3; i++ {
		tok := signToken(t, testKP1, "nope", jwt.WithTTL(time.Hour))
		if _, err := jwt.Parse(tok, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("未知 kid 必须拒绝, got %v", err)
		}
	}
	if got := srv.hitCount(); got != 1 {
		t.Fatalf("限流窗口内未知 kid 请求次数 = %d, want 1", got)
	}

	// 步进满限流窗口（缺省 30s）⇒ 允许第二次刷新。
	clock.Advance(30 * time.Second)
	tok := signToken(t, testKP1, "nope", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tok, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("未知 kid 必须拒绝, got %v", err)
	}
	if got := srv.hitCount(); got != 2 {
		t.Fatalf("限流窗口外应允许第二次刷新, hits = %d, want 2", got)
	}
}

// 无缓存且刷新被限流：错误语义必须保持 ErrFetchFailed（包装上次失败原因），
// 不得退化成 ErrUnknownKeyID——无密钥快照时不存在「未知 kid」，调用方按
// 错误链分流（拉取故障可重试 vs 未知 kid 令牌问题）。覆盖 ResolveKey 首次
// 失败后窗口内复查，以及显式 Refresh 失败后窗口内 ResolveKey 两条路径。
func TestNoCacheRateLimitedKeepsFetchFailed(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	srv.statusCode.Store(http.StatusInternalServerError)
	v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now), WithMinRefreshInterval(time.Minute))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	// 首次：实际发起拉取并失败（500），无缓存 ⇒ ErrFetchFailed。
	if _, err := v.ResolveKey("k1"); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("首次无缓存拉取失败必须返回 ErrFetchFailed, got %v", err)
	}
	if got := srv.hitCount(); got != 1 {
		t.Fatalf("首次失败请求次数 = %d, want 1", got)
	}
	// 限流窗口内复查：不重打 IdP，错误仍是 ErrFetchFailed（带原因），
	// 不得变为 ErrUnknownKeyID。
	_, err = v.ResolveKey("k1")
	if !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("限流窗口内无缓存错误必须保持 ErrFetchFailed, got %v", err)
	}
	if errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("无缓存限流窗口不得退化为 ErrUnknownKeyID, got %v", err)
	}
	if !strings.Contains(err.Error(), "500") {
		t.Fatalf("ErrFetchFailed 应包装上次失败原因（状态 500）, got %v", err)
	}
	if got := srv.hitCount(); got != 1 {
		t.Fatalf("限流窗口内不得重试拉取, hits = %d, want 1", got)
	}

	// 窗口外恢复：端点恢复 200 后重新拉取成功。
	srv.statusCode.Store(http.StatusOK)
	clock.Advance(time.Minute)
	pub, err := v.ResolveKey("k1")
	if err != nil || pub == nil || pub.N.Cmp(testKP1.Public.N) != 0 {
		t.Fatalf("窗口外恢复后 ResolveKey = (pub=%v, err=%v), want k1 公钥", pub, err)
	}
	if got := srv.hitCount(); got != 2 {
		t.Fatalf("窗口外恢复拉取后 hits = %d, want 2", got)
	}

	t.Run("显式Refresh失败后窗口内", func(t *testing.T) {
		clock := newFakeClock()
		srv := newJWKSServer(t)
		srv.Serve(rsaJWK("k1", testKP1.Public, false))
		srv.statusCode.Store(http.StatusBadGateway)
		v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now), WithMinRefreshInterval(time.Minute))
		if err != nil {
			t.Fatalf("NewJWKSVerifier() error = %v", err)
		}
		if err := v.Refresh(); !errors.Is(err, ErrFetchFailed) {
			t.Fatalf("Refresh() 失败必须返回 ErrFetchFailed, got %v", err)
		}
		_, err = v.ResolveKey("k1")
		if !errors.Is(err, ErrFetchFailed) || errors.Is(err, ErrUnknownKeyID) {
			t.Fatalf("Refresh 失败后无缓存限流窗口必须返回 ErrFetchFailed 且不是 ErrUnknownKeyID, got %v", err)
		}
		if !strings.Contains(err.Error(), "502") {
			t.Fatalf("错误应包装 Refresh 的上次失败原因（502）, got %v", err)
		}
		if got := srv.hitCount(); got != 1 {
			t.Fatalf("显式 Refresh 失败后窗口内不得重试, hits = %d, want 1", got)
		}
	})
}

// #343 验收：网络错误 fail-closed——拉取失败且无缓存 ⇒ 拒绝不放行（错误链
// 同时可判 ErrFetchFailed 与 jwt.ErrInvalidToken）；有旧缓存走 stale-if-error
// （godoc 声明的取舍），但未命中旧缓存的 kid 仍拒绝；server 挂（连接拒绝）
// 与 500 同语义。
func TestNetworkErrorFailClosed(t *testing.T) {
	initTestKeys(t)
	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))

	t.Run("无缓存_fail_closed", func(t *testing.T) {
		srv := newJWKSServer(t)
		srv.Serve(rsaJWK("k1", testKP1.Public, false))
		srv.statusCode.Store(http.StatusInternalServerError)
		v, err := NewJWKSVerifier(srv.URL)
		if err != nil {
			t.Fatalf("NewJWKSVerifier() error = %v", err)
		}
		claims, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey))
		if err == nil || claims != nil {
			t.Fatalf("拉取失败且无缓存必须拒绝, got claims=%v err=%v", claims, err)
		}
		if !errors.Is(err, ErrFetchFailed) || !errors.Is(err, jwt.ErrInvalidToken) {
			t.Fatalf("错误链必须可判 ErrFetchFailed 与 ErrInvalidToken, got %v", err)
		}
	})

	t.Run("连接拒绝_fail_closed", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		srv.Close() // 端点已挂：连接拒绝
		v, err := NewJWKSVerifier(srv.URL)
		if err != nil {
			t.Fatalf("NewJWKSVerifier() error = %v", err)
		}
		if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, ErrFetchFailed) {
			t.Fatalf("server 挂必须 fail-closed, got %v", err)
		}
	})

	t.Run("有旧缓存_stale_if_error", func(t *testing.T) {
		clock := newFakeClock()
		srv := newJWKSServer(t)
		srv.Serve(rsaJWK("k1", testKP1.Public, false))
		v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now), WithCacheTTL(time.Minute))
		if err != nil {
			t.Fatalf("NewJWKSVerifier() error = %v", err)
		}
		if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
			t.Fatalf("首次解析必须通过, error = %v", err)
		}

		// IdP 故障 + TTL 到期：k1 在旧缓存内 ⇒ stale-if-error 放行。
		srv.statusCode.Store(http.StatusInternalServerError)
		clock.Advance(time.Minute)
		if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
			t.Fatalf("IdP 故障期旧缓存内的 kid 应 stale-if-error 放行, error = %v", err)
		}
		// 未命中旧缓存的 kid ⇒ 仍拒绝（不带兜底材料；步进过限流窗口让刷新
		// 真正发起并失败，错误链可判 ErrFetchFailed）。
		tokNope := signToken(t, testKP1, "nope", jwt.WithTTL(time.Hour))
		clock.Advance(31 * time.Second)
		if _, err := jwt.Parse(tokNope, nil, jwt.WithKeyIDResolver(v.ResolveKey)); !errors.Is(err, ErrFetchFailed) {
			t.Fatalf("IdP 故障期未知 kid 必须拒绝, got %v", err)
		}
	})
}

// #343：显式 Refresh 不受限流约束；失败时保留旧缓存。
func TestRefreshExplicit(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}

	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}
	// 时钟未动（限流窗口内）显式 Refresh 仍应发起请求。
	srv.Serve(rsaJWK("k2", testKP2.Public, false))
	if err := v.Refresh(); err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if got := srv.hitCount(); got != 2 {
		t.Fatalf("显式 Refresh 请求次数 = %d, want 2", got)
	}
	// Refresh 失败保留旧缓存：换 key 后 k2 已进缓存，端点故障不清除它。
	srv.statusCode.Store(http.StatusInternalServerError)
	if err := v.Refresh(); err == nil || !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("Refresh() 失败必须返回 ErrFetchFailed 链, got %v", err)
	}
	tokK2 := signToken(t, testKP2, "k2", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK2, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("Refresh 失败不得清除旧缓存, error = %v", err)
	}
}

// #343：构造期校验——非法 URL 与非法选项值 fail-fast；nil 选项回退缺省；
// 空 kid fail-closed。
func TestConstructorValidation(t *testing.T) {
	initTestKeys(t)
	badURLs := []string{"", "ftp://idp.example.com/jwks", "idp.example.com/jwks", "https://"}
	for _, u := range badURLs {
		if _, err := NewJWKSVerifier(u); err == nil {
			t.Fatalf("非法 URL %q 必须构造失败", u)
		}
	}
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	for _, opt := range []JWKSOption{WithCacheTTL(0), WithCacheTTL(-time.Second), WithMinRefreshInterval(0), WithMinRefreshInterval(-time.Second)} {
		if _, err := NewJWKSVerifier(srv.URL, opt); err == nil {
			t.Fatal("CacheTTL/MinRefreshInterval ≤ 0 必须构造失败（fail-fast）")
		}
	}

	// nil 选项回退缺省客户端/时钟，构造与解析正常。
	v, err := NewJWKSVerifier(srv.URL, WithHTTPClient(nil), WithClock(nil))
	if err != nil {
		t.Fatalf("nil 选项应回退缺省, error = %v", err)
	}
	if _, err := jwt.Parse(signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour)), nil,
		jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}

	// 空 kid fail-closed。
	if _, err := v.ResolveKey(""); err == nil {
		t.Fatal("空 kid 必须拒绝")
	}

	// 注入自定义 http.Client 生效（httptest 客户端可访问 srv.URL 之外的
	// Transport 配置也由调用方掌控）。
	v2, err := NewJWKSVerifier(srv.URL, WithHTTPClient(srv.Client()))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	if _, err := jwt.Parse(signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour)), nil,
		jwt.WithKeyIDResolver(v2.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}
}

// #343：缓存 TTL 边界由注入时钟精确控制——TTL 内不拉取、TTL 满触发刷新。
func TestCacheTTLBoundary(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL,
		WithClock(clock.Now),
		WithCacheTTL(10*time.Minute),
		WithMinRefreshInterval(time.Second),
	)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}
	// TTL 内（差 1ms）：命中缓存，不拉取。
	clock.Advance(10*time.Minute - time.Millisecond)
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}
	if got := srv.hitCount(); got != 1 {
		t.Fatalf("TTL 内不得拉取, hits = %d, want 1", got)
	}
	// TTL 满：触发刷新。
	clock.Advance(time.Millisecond)
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}
	if got := srv.hitCount(); got != 2 {
		t.Fatalf("TTL 满必须刷新, hits = %d, want 2", got)
	}
}

// #343：JWKS 半残（解析后无任何可用 RSA 密钥）视同拉取失败——不替换旧缓存。
func TestEmptyJWKSKeepsOldCache(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now), WithCacheTTL(time.Minute))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("jwt.Parse() error = %v", err)
	}

	// 端点返回空 keys：视同拉取失败，旧缓存保留。
	srv.Serve()
	clock.Advance(time.Minute)
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("空 JWKS 不得替换旧缓存, error = %v", err)
	}

	// 非法 JSON 同理。
	srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("{not json"))
	})
	clock.Advance(time.Minute)
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("非法 JSON 不得替换旧缓存, error = %v", err)
	}

	// 从未成功拉取过 + 空 JWKS ⇒ fail-closed。
	v2, err := NewJWKSVerifier(srv.URL)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v2.ResolveKey)); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("空/非法 JWKS + 无缓存必须 fail-closed, got %v", err)
	}
}
