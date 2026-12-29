package auth

import (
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
