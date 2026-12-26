package jwt

import (
	"errors"
	"testing"
	"time"
)

// TestRefreshWithSignOptionsPreservesAccessOnlyTyp #382 回归：RFC 9068 规范形态
// ——typ 只经 WithAccessOnly 落在 access 上（旧 refresh 无 typ）——经一次
// Manager.Refresh 轮换即静默丢失（#330 只继承旧 refresh header 的 typ）。
// 新增 RefreshWithSignOptions 透传签发选项：WithAccessOnly(WithTypHeader) 重
// 注入后轮换产物 access 仍带 at+jwt、refresh 仍不带 typ，且可连续轮换；
// 其余继承面（iss/kid/aud/Extra）与 onRotate/parseOpts 语义不变。
func TestRefreshWithSignOptionsPreservesAccessOnlyTyp(t *testing.T) {
	m, err := NewManagerHS256(testHS256Secret(t))
	if err != nil {
		t.Fatalf("NewManagerHS256() error = %v", err)
	}
	pair, err := m.IssuePairWithJTI("u1", time.Minute, time.Hour,
		WithIssuer("iss-a"), WithKeyID("k1"), WithAudienceClaims("aud-1"),
		WithAccessOnly(WithTypHeader("at+jwt")))
	if err != nil {
		t.Fatalf("IssuePairWithJTI() error = %v", err)
	}
	typOf := func(kind TokenKind, tok string) string {
		t.Helper()
		c, err := m.ParseTyped(kind, tok)
		if err != nil {
			t.Fatalf("ParseTyped(%s) error = %v", kind, err)
		}
		typ, _ := c.Header["typ"].(string)
		return typ
	}
	if got := typOf(TokenAccess, pair.Access); got != "at+jwt" {
		t.Fatalf("首轮 access typ = %q, want at+jwt", got)
	}
	if got := typOf(TokenRefresh, pair.Refresh); got != "" {
		t.Fatalf("首轮 refresh typ = %q, want 空", got)
	}

	// 直连 Refresh 无签发选项可补：access-only typ 无从继承（#382 的缺陷面，
	// godoc 已明示需走 RefreshWithSignOptions）。
	plainAccess, _, err := m.Refresh(pair.Refresh, time.Minute, time.Hour, nil)
	if err != nil {
		t.Fatalf("Refresh() error = %v", err)
	}
	if got := typOf(TokenAccess, plainAccess); got != "" {
		t.Fatalf("直连 Refresh 轮换后 access typ = %q, want 空（旧的 #330 继承面只覆盖共享通道）", got)
	}

	// RefreshWithSignOptions 重注入 access-only typ：轮换后形态标记保持。
	var rotatedOld *Claims
	newAccess, newRefresh, err := m.RefreshWithSignOptions(pair.Refresh, time.Minute, time.Hour,
		func(old *Claims) { rotatedOld = old },
		nil, WithAccessOnly(WithTypHeader("at+jwt")))
	if err != nil {
		t.Fatalf("RefreshWithSignOptions() error = %v", err)
	}
	if rotatedOld == nil {
		t.Fatal("onRotate 钩子必须被调用")
	}
	if got := typOf(TokenAccess, newAccess); got != "at+jwt" {
		t.Fatalf("RefreshWithSignOptions 轮换后 access typ = %q, want at+jwt（#382）", got)
	}
	if got := typOf(TokenRefresh, newRefresh); got != "" {
		t.Fatalf("RefreshWithSignOptions 轮换后 refresh typ = %q, want 空（access-only 不落 refresh）", got)
	}
	ac, err := m.ParseTyped(TokenAccess, newAccess, WithExpectedIssuer("iss-a"))
	if err != nil {
		t.Fatalf("ParseTyped(new access) error = %v", err)
	}
	if ac.Subject != "u1" || ac.Issuer != "iss-a" || ac.KeyID() != "k1" {
		t.Fatalf("轮换继承面漂移: sub=%q iss=%q kid=%q", ac.Subject, ac.Issuer, ac.KeyID())
	}
	if len(ac.Audience) != 1 || ac.Audience[0] != "aud-1" {
		t.Fatalf("轮换后 aud = %v, want [aud-1]", ac.Audience)
	}
	if ac.ID == "" || ac.ID == pair.AccessJTI {
		t.Fatalf("轮换后 access jti 必须重新生成: %q（旧 %q）", ac.ID, pair.AccessJTI)
	}

	// 连续轮换 + parseOpts 透传（期望 iss 不匹配必须拒绝）。
	if _, _, err := m.RefreshWithSignOptions(newRefresh, time.Minute, time.Hour, nil,
		[]ParseOption{WithExpectedIssuer("iss-other")}, WithAccessOnly(WithTypHeader("at+jwt"))); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("parseOpts 未透传: err = %v, want ErrInvalidToken", err)
	}
	thirdAccess, thirdRefresh, err := m.RefreshWithSignOptions(newRefresh, time.Minute, time.Hour, nil,
		[]ParseOption{WithExpectedIssuer("iss-a")}, WithAccessOnly(WithTypHeader("at+jwt")))
	if err != nil {
		t.Fatalf("第二次 RefreshWithSignOptions() error = %v", err)
	}
	if got := typOf(TokenAccess, thirdAccess); got != "at+jwt" {
		t.Fatalf("第二次轮换后 access typ = %q, want at+jwt", got)
	}
	if got := typOf(TokenRefresh, thirdRefresh); got != "" {
		t.Fatalf("第二次轮换后 refresh typ = %q, want 空", got)
	}

	// 分型通道方向对称：WithRefreshOnly 只落 refresh（旧 refresh 无 typ 的形态）。
	refAccess, refRefresh, err := m.RefreshWithSignOptions(thirdRefresh, time.Minute, time.Hour, nil,
		nil, WithRefreshOnly(WithTypHeader("rt+jwt")))
	if err != nil {
		t.Fatalf("RefreshWithSignOptions(WithRefreshOnly) error = %v", err)
	}
	if got := typOf(TokenAccess, refAccess); got != "" {
		t.Fatalf("WithRefreshOnly 轮换后 access typ = %q, want 空", got)
	}
	if got := typOf(TokenRefresh, refRefresh); got != "rt+jwt" {
		t.Fatalf("WithRefreshOnly 轮换后 refresh typ = %q, want rt+jwt", got)
	}
}
