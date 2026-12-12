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

// TestRefreshInheritsTypHeader #330（直连 Manager 形态）：带 typ 签发（共享
// 通道，旧 refresh 自带 typ）→ Manager.Refresh 轮换 → 新 access header 仍含
// at+jwt——typ 与 kid 同为 header 面继承口径，此前轮换后静默丢（RFC 9068
// §2.1 形态标记首次轮换即消失）。无 kid 形态不多键（窄契约不回归）。
func TestRefreshInheritsTypHeader(t *testing.T) {
	m, err := NewManagerHS256(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewManagerHS256() error = %v", err)
	}
	pair, err := m.IssuePairWithJTI("u1", time.Minute, time.Hour,
		WithIssuer("iss-a"), WithTypHeader("at+jwt"))
	if err != nil {
		t.Fatalf("IssuePairWithJTI() error = %v", err)
	}
	access, refresh, err := m.Refresh(pair.Refresh, time.Minute, time.Hour, nil)
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	ac, err := m.ParseTyped(TokenAccess, access)
	if err != nil {
		t.Fatalf("ParseTyped(access) error = %v", err)
	}
	if got := ac.Header["typ"]; got != "at+jwt" {
		t.Fatalf("轮换后 access header typ = %v, want at+jwt（#330）", got)
	}
	// 共享通道形态：旧 refresh 自带 typ，新 refresh 同样继承（形态不丢）。
	rc, err := m.ParseTyped(TokenRefresh, refresh)
	if err != nil {
		t.Fatalf("ParseTyped(refresh) error = %v", err)
	}
	if got := rc.Header["typ"]; got != "at+jwt" {
		t.Fatalf("轮换后 refresh header typ = %v, want at+jwt", got)
	}
	// 窄契约：无 kid 形态轮换后 header 恰 {alg, typ}，不因继承多键。
	if len(ac.Header) != 2 || ac.Header["alg"] == "" {
		t.Fatalf("轮换后 access header = %v, want {alg, typ}", ac.Header)
	}
}

// TestRefreshInheritsTypWithKidAndClaims #330（共享通道形态）：typ/kid/iss/
// aud/Extra 同一继承面全回归——轮换后 header 仍带 typ+kid（#195 选钥依据与
// RFC 9068 形态标记同时成立），claims 继承不变。
func TestRefreshInheritsTypWithKidAndClaims(t *testing.T) {
	m, err := NewManagerHS256(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewManagerHS256() error = %v", err)
	}
	pair, err := m.IssuePairWithJTI("u1", time.Minute, time.Hour,
		WithIssuer("iss-a"), WithKeyID("k1"),
		WithAudienceClaims("aud-1"), WithClaim("extra", "v1"),
		WithTypHeader("at+jwt"))
	if err != nil {
		t.Fatalf("IssuePairWithJTI() error = %v", err)
	}
	access, _, err := m.Refresh(pair.Refresh, time.Minute, time.Hour, nil)
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	ac, err := m.ParseTyped(TokenAccess, access)
	if err != nil {
		t.Fatalf("ParseTyped(access) error = %v", err)
	}
	if got := ac.Header["typ"]; got != "at+jwt" {
		t.Fatalf("轮换后 access header typ = %v, want at+jwt（#330）", got)
	}
	if got := ac.Header["kid"]; got != "k1" {
		t.Fatalf("轮换后 access header kid = %v, want k1（#195 回归）", got)
	}
	if ac.Issuer != "iss-a" {
		t.Fatalf("轮换后 iss = %q, want iss-a（继承回归）", ac.Issuer)
	}
	if len(ac.Audience) != 1 || ac.Audience[0] != "aud-1" {
		t.Fatalf("轮换后 aud = %v, want [aud-1]（#117/#148 继承回归）", ac.Audience)
	}
	if got, _ := ac.Extra["extra"].(string); got != "v1" {
		t.Fatalf("轮换后 Extra[extra] = %v, want v1（继承回归）", got)
	}
}

// TestRefreshWithoutTypKeepsNarrowHeader #330 反向：无 typ 签发 → Refresh 后
// header 不多出 typ 键（缺省窄契约：无 typ 时 header 不多键，零参与不注入）。
func TestRefreshWithoutTypKeepsNarrowHeader(t *testing.T) {
	m, err := NewManagerHS256(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewManagerHS256() error = %v", err)
	}
	pair, err := m.IssuePairWithJTI("u1", time.Minute, time.Hour, WithIssuer("iss-a"))
	if err != nil {
		t.Fatalf("IssuePairWithJTI() error = %v", err)
	}
	access, _, err := m.Refresh(pair.Refresh, time.Minute, time.Hour, nil)
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	ac, err := m.ParseTyped(TokenAccess, access)
	if err != nil {
		t.Fatalf("ParseTyped(access) error = %v", err)
	}
	if _, has := ac.Header["typ"]; has {
		t.Fatalf("无 typ 形态轮换后 header 不应多出 typ 键: %v", ac.Header)
	}
	if len(ac.Header) != 1 || ac.Header["alg"] == "" {
		t.Fatalf("无 typ 形态轮换后 header = %v, want 仅 {alg}", ac.Header)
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
