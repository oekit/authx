package jwt

import (
	"strings"
	"testing"
	"time"
)

// TestWithTypHeader typ header 签发面：缺省不带 typ（#195 窄契约不回归），
// WithTypHeader 显式写入且进签名内容（header 快照可读回）。
func TestWithTypHeader(t *testing.T) {
	m, err := NewManagerHS256(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewManagerHS256() error = %v", err)
	}
	// 缺省：header 仅 alg。
	pair, err := m.IssuePairWithJTI("u1", time.Minute, time.Minute, WithIssuer("iss-a"))
	if err != nil {
		t.Fatalf("IssuePairWithJTI() error = %v", err)
	}
	claims, err := m.ParseTyped(TokenAccess, pair.Access)
	if err != nil {
		t.Fatalf("ParseTyped() error = %v", err)
	}
	if _, has := claims.Header["typ"]; has {
		t.Fatalf("缺省 header 不应带 typ: %v", claims.Header)
	}

	// 显式 typ（RFC 9068 at+jwt 形态）。
	pair2, err := m.IssuePairWithJTI("u1", time.Minute, time.Minute,
		WithIssuer("iss-a"), WithTypHeader("at+jwt"))
	if err != nil {
		t.Fatalf("IssuePairWithJTI(WithTypHeader) error = %v", err)
	}
	claims2, err := m.ParseTyped(TokenAccess, pair2.Access)
	if err != nil {
		t.Fatalf("ParseTyped(2) error = %v", err)
	}
	if got := claims2.Header["typ"]; got != "at+jwt" {
		t.Fatalf("header typ = %v, want at+jwt", got)
	}
}

// TestPairKindScopedOptions 分型选项通道：access 侧 WithTypHeader(\"at+jwt\")
// 只落 access；refresh 不带 typ 也不是 at+jwt 形态。两侧 jti 仍各自独立。
func TestPairKindScopedOptions(t *testing.T) {
	m, err := NewManagerHS256(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewManagerHS256() error = %v", err)
	}
	pair, err := m.IssuePairWithJTI("u1", time.Minute, time.Minute,
		WithIssuer("iss-a"),
		WithAccessOnly(WithTypHeader("at+jwt")))
	if err != nil {
		t.Fatalf("IssuePairWithJTI(WithAccessOnly) error = %v", err)
	}
	ac, err := m.ParseTyped(TokenAccess, pair.Access)
	if err != nil {
		t.Fatalf("ParseTyped(access) error = %v", err)
	}
	if got := ac.Header["typ"]; got != "at+jwt" {
		t.Fatalf("access header typ = %v, want at+jwt", got)
	}
	rc, err := m.ParseTyped(TokenRefresh, pair.Refresh)
	if err != nil {
		t.Fatalf("ParseTyped(refresh) error = %v", err)
	}
	if got, has := rc.Header["typ"]; has {
		t.Fatalf("refresh header 不应带 typ, got %v", got)
	}
	if pair.AccessJTI == "" || pair.RefreshJTI == "" || pair.AccessJTI == pair.RefreshJTI {
		t.Fatalf("jti 出口异常: %v", pair)
	}
	// WithRefreshOnly 方向对称。
	pair2, err := m.IssuePairWithJTI("u1", time.Minute, time.Minute,
		WithRefreshOnly(WithTypHeader("rt+jwt")))
	if err != nil {
		t.Fatalf("IssuePairWithJTI(WithRefreshOnly) error = %v", err)
	}
	ac2, _ := m.ParseTyped(TokenAccess, pair2.Access)
	if _, has := ac2.Header["typ"]; has {
		t.Fatalf("access 不应带 refresh-only typ")
	}
	rc2, err := m.ParseTyped(TokenRefresh, pair2.Refresh)
	if err != nil {
		t.Fatalf("ParseTyped(refresh2) error = %v", err)
	}
	if got := rc2.Header["typ"]; got != "rt+jwt" {
		t.Fatalf("refresh header typ = %v, want rt+jwt", got)
	}
}

// TestPlainSignIgnoresKindChannel plain Sign（非成对签发）忽略分型通道：
// 带 WithAccessOnly 的选项集签单令牌不炸、typ 不落（通道字段 plain 路径不解释）。
func TestPlainSignIgnoresKindChannel(t *testing.T) {
	s, err := NewSymmetric(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewSymmetricSigner() error = %v", err)
	}
	tok, err := s.Sign(WithSubject("u1"), WithTTL(time.Minute), WithAccessOnly(WithTypHeader("at+jwt")))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if !strings.Contains(tok, ".") {
		t.Fatalf("签名产物不是 JWT 形态")
	}
}
