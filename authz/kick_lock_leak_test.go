package authz

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

// partialBatchStore 注入「首 op 已生效、后续 op 失败」的 Batcher（#379/#381
// 验收替身）：nth 指定第几个多项批次（1=读快照批，2=重锁批）先执行 ops[:1]
// 再返回 failErr；单项批次（锁释放的 BatchDelIfEqual）不注入，保证兜底释放
// 路径可观测。
type partialBatchStore struct {
	*MemSessionStore
	mu      sync.Mutex
	nth     int
	seen    int
	failErr error
}

func (s *partialBatchStore) Batch(ctx context.Context, ops []BatchOp) ([]BatchResult, error) {
	if len(ops) > 1 {
		s.mu.Lock()
		s.seen++
		fail := s.seen == s.nth
		s.mu.Unlock()
		if fail {
			if _, err := s.MemSessionStore.Batch(ctx, ops[:1]); err != nil {
				return nil, err
			}
			return nil, s.failErr
		}
	}
	return s.MemSessionStore.Batch(ctx, ops)
}

// TestStoreRegistryKickBatchPartialFailureReleasesLock #379/#381 验收：Batcher
// 首 op（BatchSetNX 抢 ID 锁）已生效、后续 op 失败时，Kick 必须按 owner token
// compare-and-delete 兜底释放 ID 锁——否则 30s TTL 内同 ID 的 Register/Kick
// 被自己的残留锁挡成竞争（重试 Kick 还会被误判成 (false,nil)）。覆盖首段读
// 快照批与第二段重锁批两条路径。
func TestStoreRegistryKickBatchPartialFailureReleasesLock(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		nth  int
	}{
		{"首段读快照批部分失败", 1},
		{"第二段重锁批部分失败", 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := NewMemSessionStore()
			setup, err := NewStoreRegistry(NewMemRevoker(), base)
			if err != nil {
				t.Fatal(err)
			}
			sess := newBatchTestSession("sess-partial")
			if err := setup.Register(ctx, sess, time.Hour); err != nil {
				t.Fatal(err)
			}
			boom := errors.New("boom-partial-batch")
			st := &partialBatchStore{MemSessionStore: base, nth: tc.nth, failErr: boom}
			reg, err := NewStoreRegistry(NewMemRevoker(), st)
			if err != nil {
				t.Fatal(err)
			}
			kicked, kerr := reg.Kick(ctx, sess.ID)
			if kicked || !errors.Is(kerr, boom) {
				t.Fatalf("Kick = (%v, %v), want (false, boom-partial-batch)", kicked, kerr)
			}
			if v, ok, gerr := base.Get(ctx, reg.idLockKey(sess.ID)); gerr != nil || ok {
				t.Fatalf("失败批后 ID 锁残留（#379/#381）: value=%q ok=%v err=%v", v, ok, gerr)
			}
			if _, gerr := reg.GetByID(ctx, sess.ID); gerr != nil {
				t.Fatalf("失败批不得半踢会话: %v", gerr)
			}
			// 清除故障注入：同一会话的 Kick 可正常进入并完成。
			st.mu.Lock()
			st.nth = 0
			st.mu.Unlock()
			if kicked, kerr := reg.Kick(ctx, sess.ID); kerr != nil || !kicked {
				t.Fatalf("故障清除后 Kick = (%v, %v), want (true, nil)", kicked, kerr)
			}
		})
	}
}
