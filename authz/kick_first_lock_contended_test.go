package authz_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/oekit/authx/authz"
)

// plainSessionStore 只暴露 SessionStore 接口方法（不实现 Batcher/MGetter），
// 用于覆盖 Kick 的逐条（非 Batcher）首段抢锁路径。
type plainSessionStore struct {
	authz.SessionStore
}

// TestStoreRegistryKickFirstLockContended #403：首段抢 ID 锁失败（另一
// Register/Kick/Delete 正在临界区）与重锁阶段同口径，必须返回
// (false, ErrKickContended)（可重试），不得返回 (false, nil) 冒充「会话不存在」。
// Batcher 与逐条两条路径都要一致。
func TestStoreRegistryKickFirstLockContended(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		wrap func(base *authz.MemSessionStore) authz.SessionStore
	}{
		{name: "Batcher路径", wrap: func(base *authz.MemSessionStore) authz.SessionStore { return base }},
		{name: "逐条路径", wrap: func(base *authz.MemSessionStore) authz.SessionStore { return &plainSessionStore{SessionStore: base} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			base := authz.NewMemSessionStore()
			rev := authz.NewMemRevoker()
			reg, err := authz.NewStoreRegistry(rev, tc.wrap(base))
			if err != nil {
				t.Fatalf("NewStoreRegistry: %v", err)
			}
			sess := authz.Session{
				ID:          "s-first-contended",
				UserID:      "u1",
				RefreshHash: "rh-first-1",
				AccessHash:  "ah-first-1",
			}
			if err := reg.Register(ctx, sess, time.Hour); err != nil {
				t.Fatalf("Register: %v", err)
			}
			// 另一并发方持锁：直接占住 ID 锁键。
			if ok, lerr := base.SetNX(ctx, "authz:sess:lock:id:"+sess.ID, "other-holder", time.Minute); lerr != nil || !ok {
				t.Fatalf("预占 ID 锁失败: ok=%v err=%v", ok, lerr)
			}

			kicked, kerr := reg.Kick(ctx, sess.ID)
			if kicked {
				t.Fatal("Kick 不应报告成功（未取得 ID 锁，未下线）")
			}
			if !errors.Is(kerr, authz.ErrKickContended) {
				t.Fatalf("Kick err = %v, want ErrKickContended（#403 首段锁竞争不得伪装成 (false,nil)）", kerr)
			}
			// 首段败方未进入临界区：不得拉黑、不得删登记（可重试）。
			if hit, rerr := rev.Revoked(ctx, sess.RefreshHash); rerr != nil || hit {
				t.Fatalf("首段锁竞争败方不得拉黑任何 hash: hit=%v err=%v", hit, rerr)
			}
			if _, gerr := reg.GetByID(ctx, sess.ID); gerr != nil {
				t.Fatalf("会话登记应原样保留: %v", gerr)
			}
		})
	}
}
