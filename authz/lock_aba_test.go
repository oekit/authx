package authz

import (
	"context"
	"testing"
	"time"

	"github.com/oekit/pkg/timex/clocktest"
)

// sessionStoreOnly 只暴露 SessionStore 的 8 个方法（不提升底层
// MemSessionStore 的 Batcher/DelIfEqual 可选能力），用于验证释放锁的
// Get+比对+Del 降级路径。
type sessionStoreOnly struct{ SessionStore }

// delIfEqualWrapper 实现非批量可选能力 DelIfEqual，但不实现 Batcher。
type delIfEqualWrapper struct {
	SessionStore
	inner *MemSessionStore
}

func (w *delIfEqualWrapper) DelIfEqual(ctx context.Context, key, expect string) (bool, error) {
	return w.inner.delIfEqual(ctx, key, expect)
}

// TTL 过期 ABA 回归：锁值必须是随机 owner token（不再固定 "1"），旧持有者
// 在锁 TTL 过期、新持有者已重新抢锁后释放时，compare-and-delete 不得误删
// 新持有者的锁。三条路径分别覆盖 Batcher（BatchDelIfEqual）、非批量可选
// DelIfEqual 能力与 Get+比对+Del 降级。
func TestStoreRegistryLockReleaseTTLExpiredABA(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name string
		wrap func(*MemSessionStore) SessionStore
	}{
		{"Batcher", func(s *MemSessionStore) SessionStore { return s }},
		{"DelIfEqual", func(s *MemSessionStore) SessionStore {
			return &delIfEqualWrapper{SessionStore: s, inner: s}
		}},
		{"GetCompareDel", func(s *MemSessionStore) SessionStore {
			return &sessionStoreOnly{SessionStore: s}
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clk := clocktest.NewFakeClock(clocktest.TestEpoch())
			base := NewMemSessionStore(WithSessionStoreClock(clk.Now))
			reg, err := NewStoreRegistry(NewMemRevoker(), tc.wrap(base))
			if err != nil {
				t.Fatalf("NewStoreRegistry() error = %v", err)
			}
			key := reg.idLockKey("s-aba")

			releaseA, tokenA, acquired, err := reg.acquireLock(ctx, key)
			if err != nil || !acquired {
				t.Fatalf("acquireLock(A) = (acquired=%v, err=%v), want (true, nil)", acquired, err)
			}
			if tokenA == "" || tokenA == "1" {
				t.Fatalf("锁值必须是随机 owner token（不得为空/固定值 \"1\"）, got %q", tokenA)
			}
			if raw, ok, err := base.Get(ctx, key); err != nil || !ok || raw != tokenA {
				t.Fatalf("锁键值 = (%q, %v, %v), want (%q, true, nil)", raw, ok, err, tokenA)
			}

			// 旧持有者 A 持锁期间 TTL 过期；B 重新抢到同一把锁。
			clk.Advance(sessionOpLockTTL + time.Second)
			releaseB, tokenB, acquired, err := reg.acquireLock(ctx, key)
			if err != nil || !acquired {
				t.Fatalf("acquireLock(B) = (acquired=%v, err=%v), want (true, nil)", acquired, err)
			}
			if tokenB == tokenA {
				t.Fatalf("新持有者 token 不得与旧 token 相同（%q）", tokenB)
			}

			// A 的迟到释放必须 compare-and-delete：B 的锁原地保留。
			releaseA()
			raw, ok, err := base.Get(ctx, key)
			if err != nil || !ok || raw != tokenB {
				t.Fatalf("旧持有者释放误删/篡改了新持有者锁: value=(%q, %v, %v), want (%q, true, nil)", raw, ok, err, tokenB)
			}

			// B 自己是持有者：释放后锁键删除。
			releaseB()
			if raw, ok, err := base.Get(ctx, key); err != nil || ok || raw != "" {
				t.Fatalf("新持有者释放后锁键应删除: value=(%q, %v, %v), want (\"\", false, nil)", raw, ok, err)
			}
		})
	}
}
