package jwks

import (
	"errors"
	"testing"
	"time"

	"github.com/oekit/authx/jwt"
)

// badRSAJWK 构造一条 kty=RSA 但 n 不是合法 base64url 的畸形条目（RFC 7517
// §5.1 未要求每条都合法；真实 IdP 轮换可能残留坏条目）。
func badRSAJWK(kid string) map[string]any {
	return map[string]any{"kty": "RSA", "kid": kid, "n": "!!!not-base64url!!!", "e": "AQAB"}
}

// TestSingleBadEntrySkippedNotPoisonJWKS #384 回归：JWKS 响应里单条畸形 RSA
// 条目不得毒化整个拉取——并存的好条目必须可用，坏条目被跳过不入缓存。
// 修复前 fetch 遇坏条目即整体返回 ErrFetchFailed，好密钥一并不可用。
func TestSingleBadEntrySkippedNotPoisonJWKS(t *testing.T) {
	initTestKeys(t)
	srv := newJWKSServer(t)
	srv.Serve(badRSAJWK("bad-key"), rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	pub, err := v.ResolveKey("k1")
	if err != nil || pub == nil {
		t.Fatalf("好条目必须可用（坏条目应被跳过）, got pub=%v err=%v", pub, err)
	}
	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("好条目验签必须通过: %v", err)
	}
	// 坏条目被跳过而不是以空公钥入缓存：按该 kid 选钥走 ErrUnknownKeyID。
	if _, err := v.ResolveKey("bad-key"); !errors.Is(err, ErrUnknownKeyID) {
		t.Fatalf("畸形条目不得进入缓存, got %v", err)
	}
}

// TestBadEntryDoesNotBlockRotationRefresh #384：坏条目长期残留时，IdP 轮换新增
// 的 kid 仍能通过刷新进入缓存（修复前每次刷新都整体失败 ⇒ 恒走 stale-if-error
// ⇒ 新 kid 永远 ErrUnknownKeyID）。
func TestBadEntryDoesNotBlockRotationRefresh(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(badRSAJWK("bad-key"), rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL,
		WithClock(clock.Now),
		WithCacheTTL(time.Minute),
		WithMinRefreshInterval(time.Second),
	)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	if _, err := v.ResolveKey("k1"); err != nil {
		t.Fatalf("首轮 ResolveKey(k1) error = %v", err)
	}
	// 轮换：新增 k2，坏条目仍在响应里。
	srv.Serve(badRSAJWK("bad-key"), rsaJWK("k2", testKP2.Public, false))
	clock.Advance(time.Minute)
	if _, err := v.ResolveKey("k2"); err != nil {
		t.Fatalf("坏条目不得阻塞轮换新 kid 进入缓存, got %v", err)
	}
	tokK2 := signToken(t, testKP2, "k2", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK2, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("轮换后新 kid 令牌验签必须通过: %v", err)
	}
}

// TestAllBadEntriesStillFetchFailedAndKeepOldCache #384：只有「全部条目都不可用」
// 才视同拉取失败（与 godoc 承诺一致）——Refresh 报 ErrFetchFailed、旧缓存保留走
// stale-if-error；从未成功拉取过则 fail-closed。
func TestAllBadEntriesStillFetchFailedAndKeepOldCache(t *testing.T) {
	initTestKeys(t)
	clock := newFakeClock()
	srv := newJWKSServer(t)
	srv.Serve(rsaJWK("k1", testKP1.Public, false))
	v, err := NewJWKSVerifier(srv.URL, WithClock(clock.Now), WithCacheTTL(time.Minute))
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	if _, err := v.ResolveKey("k1"); err != nil {
		t.Fatalf("ResolveKey(k1) error = %v", err)
	}

	// 端点只剩畸形条目：没有任何可用 RSA 密钥 ⇒ 拉取失败，旧缓存保留。
	srv.Serve(badRSAJWK("bad-key-1"), badRSAJWK("bad-key-2"))
	if err := v.Refresh(); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("全部畸形条目必须返回 ErrFetchFailed, got %v", err)
	}
	clock.Advance(time.Minute)
	tokK1 := signToken(t, testKP1, "k1", jwt.WithTTL(time.Hour))
	if _, err := jwt.Parse(tokK1, nil, jwt.WithKeyIDResolver(v.ResolveKey)); err != nil {
		t.Fatalf("全坏响应不得替换旧缓存（stale-if-error）, got %v", err)
	}

	// 从未成功拉取过 + 全坏条目 ⇒ fail-closed。
	v2, err := NewJWKSVerifier(srv.URL)
	if err != nil {
		t.Fatalf("NewJWKSVerifier() error = %v", err)
	}
	if _, err := v2.ResolveKey("bad-key-1"); !errors.Is(err, ErrFetchFailed) {
		t.Fatalf("全坏 JWKS + 无缓存必须 fail-closed, got %v", err)
	}
}
