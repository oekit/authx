package auth

import (
	"context"
	"strings"
	"testing"

	"github.com/oekit/authx/jwt"
)

// TestFlowAccessSignOptions RFC 9068 场景：WithAccessSignOptions 注入
// WithTypHeader("at+jwt")——签发与轮换全路径 access 恒带 typ、refresh 恒不带
// （refresh 不是 RFC 9068 令牌），共享通道（WithSignOptions）不受影响。
func TestFlowAccessSignOptions(t *testing.T) {
	f, _, _, _ := newTestFlow(t,
		WithSignOptions(jwt.WithIssuer("iss-flow")),
		WithAccessSignOptions(jwt.WithTypHeader("at+jwt")),
	)
	pair, err := f.IssuePair(context.Background(), &User{
		ID:     "u1",
		Claims: map[string]any{"username": "alice"},
	}, SessionMeta{IP: "10.0.0.1"})
	if err != nil {
		t.Fatalf("IssuePair() error = %v", err)
	}

	// access：header typ=at+jwt；iss 走共享通道。
	ac, err := f.jwt.ParseTyped(jwt.TokenAccess, pair.Access)
	if err != nil {
		t.Fatalf("ParseTyped(access) error = %v", err)
	}
	if got := ac.Header["typ"]; got != "at+jwt" {
		t.Fatalf("access header typ = %v, want at+jwt", got)
	}
	if ac.Issuer != "iss-flow" {
		t.Fatalf("共享通道失效: iss = %q", ac.Issuer)
	}

	// refresh：无 typ。
	rc, err := f.jwt.ParseTyped(jwt.TokenRefresh, pair.Refresh)
	if err != nil {
		t.Fatalf("ParseTyped(refresh) error = %v", err)
	}
	if _, has := rc.Header["typ"]; has {
		t.Fatalf("refresh header 不应带 typ")
	}

	// 轮换路径：新 access 仍带 typ，新 refresh 仍不带（issueTail 单源）。
	pair2, _, err := f.RotateRefresh(context.Background(), &fakeRepo{user: &User{ID: "u1", Claims: map[string]any{"username": "alice"}}}, pair.Refresh, SessionMeta{})
	if err != nil {
		t.Fatalf("RotateRefresh() error = %v", err)
	}
	ac2, err := f.jwt.ParseTyped(jwt.TokenAccess, pair2.Access)
	if err != nil {
		t.Fatalf("ParseTyped(access2) error = %v", err)
	}
	if got := ac2.Header["typ"]; got != "at+jwt" {
		t.Fatalf("轮换后 access header typ = %v, want at+jwt", got)
	}
	rc2, err := f.jwt.ParseTyped(jwt.TokenRefresh, pair2.Refresh)
	if err != nil {
		t.Fatalf("ParseTyped(refresh2) error = %v", err)
	}
	if _, has := rc2.Header["typ"]; has {
		t.Fatalf("轮换后 refresh header 不应带 typ")
	}
	if !strings.HasPrefix(pair2.Access, "ey") {
		t.Fatalf("轮换产物不是 JWT 形态")
	}
}

// TestFlowRefreshSignOptions 方向对称：refresh-only 通道只落 refresh。
func TestFlowRefreshSignOptions(t *testing.T) {
	f, _, _, _ := newTestFlow(t,
		WithRefreshSignOptions(jwt.WithClaim("refresh_marker", "v1")),
	)
	pair, err := f.IssuePair(context.Background(), &User{ID: "u2"}, SessionMeta{})
	if err != nil {
		t.Fatalf("IssuePair() error = %v", err)
	}
	ac, err := f.jwt.ParseTyped(jwt.TokenAccess, pair.Access)
	if err != nil {
		t.Fatalf("ParseTyped(access) error = %v", err)
	}
	if _, has := ac.Extra["refresh_marker"]; has {
		t.Fatalf("access 不应带 refresh-only 声明")
	}
	rc, err := f.jwt.ParseTyped(jwt.TokenRefresh, pair.Refresh)
	if err != nil {
		t.Fatalf("ParseTyped(refresh) error = %v", err)
	}
	if got, _ := rc.Extra["refresh_marker"].(string); got != "v1" {
		t.Fatalf("refresh_marker = %v, want v1", got)
	}
}
