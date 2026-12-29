package authz

import (
	"context"
	"testing"
	"time"
)

// TestListSessionsRefreshIndexGenerationCheck #404：ListByUser/ListAll 的逐条与
// MGetter 批量路径都必须复核「refresh 索引仍指向同一 ID + 同一登记代次」
// （与 GetByRefreshHash 的 ABA 复核同口径）——索引错挂/代次不符的会话快照
// 不得出现在枚举结果里。
func TestListSessionsRefreshIndexGenerationCheck(t *testing.T) {
	ctx := context.Background()
	base := NewMemSessionStore()
	reg, err := NewStoreRegistry(NewMemRevoker(), base)
	if err != nil {
		t.Fatal(err)
	}
	good := Session{
		ID: "s-good", UserID: "u1", RefreshHash: TokenHash("rh-good"),
		LoginAt: time.Unix(1_700_000_100, 0),
	}
	broken := Session{
		ID: "s-broken", UserID: "u1", RefreshHash: TokenHash("rh-broken"),
		LoginAt: time.Unix(1_700_000_000, 0),
	}
	for _, s := range []Session{good, broken} {
		if err := reg.Register(ctx, s, time.Hour); err != nil {
			t.Fatalf("Register(%s): %v", s.ID, err)
		}
	}
	// 模拟 refresh 索引错挂/旧代次残留：把 s-broken 的 refresh 索引改指向别的代次。
	if _, derr := base.Del(ctx, reg.refreshKey(broken.RefreshHash)); derr != nil {
		t.Fatalf("清旧 refresh 索引: %v", derr)
	}
	if ok, serr := base.SetNX(ctx, reg.refreshKey(broken.RefreshHash), `{"id":"`+broken.ID+`","generation":"stale-generation"}`, time.Hour); serr != nil || !ok {
		t.Fatalf("写错挂 refresh 索引失败: ok=%v err=%v", ok, serr)
	}

	cases := []struct {
		name  string
		store SessionStore
	}{
		{name: "逐条路径", store: base},
		{name: "MGetter批量路径", store: &countingStore{SessionStore: base}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, nerr := NewStoreRegistry(NewMemRevoker(), tc.store)
			if nerr != nil {
				t.Fatal(nerr)
			}
			got, lerr := r.ListByUser(ctx, "u1")
			if lerr != nil {
				t.Fatalf("ListByUser: %v", lerr)
			}
			if len(got) != 1 || got[0].ID != "s-good" {
				t.Fatalf("ListByUser = %v, want 仅 [s-good]（refresh 索引代次不符的 s-broken 不得出现）", ids(got))
			}
			all, aerr := r.ListAll(ctx)
			if aerr != nil {
				t.Fatalf("ListAll: %v", aerr)
			}
			if len(all) != 1 || all[0].ID != "s-good" {
				t.Fatalf("ListAll = %v, want 仅 [s-good]", ids(all))
			}
		})
	}
}
