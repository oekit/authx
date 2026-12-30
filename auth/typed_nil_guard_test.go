package auth

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/oekit/authx/authz"
	"github.com/oekit/authx/jwt"
)

// TestNewFlowRejectsTypedNilDeps #405：NewFlow 的构造期 fail-fast 守卫必须覆盖
// typed-nil 的 SessionRegistry / Revoker（此前只判接口 == nil，typed-nil 放行，
// 故障推迟到首次 RotateRefresh/RevokedUser 懒 panic）。
func TestNewFlowRejectsTypedNilDeps(t *testing.T) {
	m, err := jwt.NewManagerHS256([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewManagerHS256: %v", err)
	}
	rev := authz.NewMemRevoker()
	reg := authz.NewMemRegistry(rev)
	opts := []FlowOption{WithTTL(time.Minute, time.Hour)}

	if _, err := NewFlow(m, reg, rev, opts...); err != nil {
		t.Fatalf("合法构造 error = %v", err)
	}

	var typedNilReg *authz.MemRegistry
	if f, err := NewFlow(m, typedNilReg, rev, opts...); err == nil || f != nil {
		t.Fatalf("NewFlow(typed-nil SessionRegistry) = (%v, %v), want (nil, error)", f, err)
	}

	var typedNilRev *authz.MemRevoker
	if f, err := NewFlow(m, reg, typedNilRev, opts...); err == nil || f != nil {
		t.Fatalf("NewFlow(typed-nil Revoker) = (%v, %v), want (nil, error)", f, err)
	}
}

// TestRotateRefreshRejectsTypedNilRepo #411：RotateRefresh 的 UserRepo 入口守卫
// 必须覆盖 typed-nil（此前只判接口 == nil，typed-nil 放行后走到 repo.GetByID
// 才 nil-deref panic——解析、撤销判定、会话查表三步都已做完，报错点远离装配点）。
func TestRotateRefreshRejectsTypedNilRepo(t *testing.T) {
	ctx := context.Background()
	f, _, reg, _ := newTestFlow(t)
	repo := &fakeRepo{user: &User{ID: "u1"}}
	pair, err := f.IssuePair(ctx, &User{ID: "u1"}, SessionMeta{})
	if err != nil {
		t.Fatalf("IssuePair() error = %v", err)
	}

	var typedNilRepo *fakeRepo
	for name, repoIn := range map[string]UserRepo{
		"untyped nil": nil,
		"typed-nil":   typedNilRepo,
	} {
		gotPair, gotUser, err := f.RotateRefresh(ctx, repoIn, pair.Refresh, SessionMeta{})
		if err == nil || gotPair != nil || gotUser != nil {
			t.Fatalf("[%s] RotateRefresh = (%v, %v, %v), want (nil, nil, error)", name, gotPair, gotUser, err)
		}
		if !strings.Contains(err.Error(), "需要非 nil UserRepo") {
			t.Fatalf("[%s] 错误文案 %q 未说明 UserRepo 为 nil", name, err.Error())
		}
	}
	// 入口守卫先于会话认领：旧会话必须仍在册（不得出现「轮换走到一半」的副作用）。
	if _, err := reg.GetByRefreshHash(ctx, pair.Session.RefreshHash); err != nil {
		t.Fatalf("入口守卫拒绝后旧会话必须仍在册：%v", err)
	}
	// 对照：真实 repo 正常轮换。
	if _, _, err := f.RotateRefresh(ctx, repo, pair.Refresh, SessionMeta{}); err != nil {
		t.Fatalf("真实 repo 轮换 error = %v", err)
	}
}

// TestRevokeUserRejectsTypedNilDeps #411：包级 RevokeUser 的 Revoker /
// SessionRegistry 入口守卫必须覆盖 typed-nil（此前裸 == nil：typed-nil rev 在
// authz 帧 panic、typed-nil sessions 在 KickUser 帧 panic）。
func TestRevokeUserRejectsTypedNilDeps(t *testing.T) {
	ctx := context.Background()
	rev := authz.NewMemRevoker()
	reg := authz.NewMemRegistry(rev)
	at := time.Unix(1_700_000_000, 0)

	// 对照：真实依赖正常完成。
	if err := RevokeUser(ctx, rev, reg, "u1", at); err != nil {
		t.Fatalf("合法 RevokeUser error = %v", err)
	}

	var typedNilRev *authz.MemRevoker
	typedNilRevCases := map[string]authz.Revoker{
		"untyped nil": nil,
		"typed-nil":   typedNilRev,
	}
	for name, revIn := range typedNilRevCases {
		err := RevokeUser(ctx, revIn, reg, "u1", at)
		if err == nil {
			t.Fatalf("[%s Revoker] RevokeUser 必须返回 error", name)
		}
		if !strings.Contains(err.Error(), "需要非 nil Revoker / SessionRegistry") {
			t.Fatalf("[%s Revoker] 错误文案 %q 未说明依赖为 nil", name, err.Error())
		}
	}

	var typedNilReg *authz.MemRegistry
	typedNilRegCases := map[string]authz.SessionRegistry{
		"untyped nil": nil,
		"typed-nil":   typedNilReg,
	}
	for name, regIn := range typedNilRegCases {
		err := RevokeUser(ctx, rev, regIn, "u1", at)
		if err == nil {
			t.Fatalf("[%s SessionRegistry] RevokeUser 必须返回 error", name)
		}
		if !strings.Contains(err.Error(), "需要非 nil Revoker / SessionRegistry") {
			t.Fatalf("[%s SessionRegistry] 错误文案 %q 未说明依赖为 nil", name, err.Error())
		}
	}
}

// TestIsRevokedRejectsTypedNilRevoker #411：IsRevoked 是每个请求的吊销判定
// 入口，Revoker 守卫必须覆盖 typed-nil（此前裸 == nil，typed-nil rev 放行后
// 在 authz.Revoked 帧 nil-deref panic）。
func TestIsRevokedRejectsTypedNilRevoker(t *testing.T) {
	ctx := context.Background()
	rev := authz.NewMemRevoker()
	now := time.Unix(1_700_000_000, 0)

	// 对照：真实 Revoker 正常判定。
	if hit, err := IsRevoked(ctx, rev, "tok", "u1", now); err != nil || hit {
		t.Fatalf("合法 IsRevoked = (%v, %v), want (false, nil)", hit, err)
	}

	var typedNilRev *authz.MemRevoker
	for name, revIn := range map[string]authz.Revoker{
		"untyped nil": nil,
		"typed-nil":   typedNilRev,
	} {
		hit, err := IsRevoked(ctx, revIn, "tok", "u1", now)
		if err == nil || hit {
			t.Fatalf("[%s] IsRevoked = (%v, %v), want (false, error)", name, hit, err)
		}
		if !strings.Contains(err.Error(), "需要非 nil Revoker") {
			t.Fatalf("[%s] 错误文案 %q 未说明 Revoker 为 nil", name, err.Error())
		}
	}
}
