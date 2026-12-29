package authz_test

import (
	"strings"
	"testing"

	"github.com/oekit/authx/authz"
)

// TestNewStoreRegistryRejectsTypedNil #405：构造期 nil 守卫必须覆盖 typed-nil
// （(*authz.MemRevoker)(nil) / (*authz.MemSessionStore)(nil) 放行会把故障推迟到
// 首次 Kick/GetByID 懒 panic）。
func TestNewStoreRegistryRejectsTypedNil(t *testing.T) {
	rev := authz.NewMemRevoker()
	store := authz.NewMemSessionStore()
	if _, err := authz.NewStoreRegistry(rev, store); err != nil {
		t.Fatalf("合法构造失败: %v", err)
	}

	var typedNilRev *authz.MemRevoker
	if reg, err := authz.NewStoreRegistry(typedNilRev, store); err == nil || reg != nil {
		t.Fatalf("NewStoreRegistry(typed-nil Revoker) = (%v, %v), want (nil, error)", reg, err)
	}

	var typedNilStore *authz.MemSessionStore
	if reg, err := authz.NewStoreRegistry(rev, typedNilStore); err == nil || reg != nil {
		t.Fatalf("NewStoreRegistry(typed-nil SessionStore) = (%v, %v), want (nil, error)", reg, err)
	}
}

// TestNewMemRegistryRejectsTypedNilRevoker #405：NewMemRegistry 的构造期
// fail-fast 守卫对 typed-nil 同样生效（构造期受控 panic，而非首次 Kick 懒 panic）。
func TestNewMemRegistryRejectsTypedNilRevoker(t *testing.T) {
	var typedNilRev *authz.MemRevoker
	func() {
		defer func() {
			r := recover()
			if r == nil {
				t.Fatal("NewMemRegistry(typed-nil Revoker) 必须构造期 panic（#405）")
			}
			msg, ok := r.(string)
			if !ok || !strings.Contains(msg, "nil") {
				t.Fatalf("panic 信息未说明 nil 问题: %v", r)
			}
		}()
		_ = authz.NewMemRegistry(typedNilRev)
	}()
	// 对照组：非 nil 的 Revoker 正常构造。
	if reg := authz.NewMemRegistry(authz.NewMemRevoker()); reg == nil {
		t.Fatal("合法 Revoker 必须正常构造")
	}
}
