package authz

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestMemSessionStoreBatchPrimitives(t *testing.T) {
	ctx := context.Background()
	s := NewMemSessionStore()
	ttl := time.Hour
	ops := []BatchOp{
		{Kind: BatchGet, Key: "batch-missing"},
		{Kind: BatchSetNX, Key: "batch-k", Value: "v", TTL: ttl},
		{Kind: BatchGet, Key: "batch-k"},
		{Kind: BatchTTL, Key: "batch-k"},
		{Kind: BatchSetNX, Key: "batch-k", Value: "v2", TTL: ttl},
		{Kind: BatchSAdd, Key: "batch-set", Member: "m1", TTL: ttl},
		{Kind: BatchSRem, Key: "batch-set", Member: "m1"},
		{Kind: BatchDel, Key: "batch-k"},
		{Kind: BatchDel, Key: "batch-k"},
		{Kind: BatchDelIfEqual, Key: "batch-k", Value: "v"},
	}
	got, err := s.Batch(ctx, ops)
	if err != nil {
		t.Fatalf("Batch error = %v", err)
	}
	if len(got) != len(ops) {
		t.Fatalf("Batch 结果数 = %d, want %d", len(got), len(ops))
	}
	if got[0].OK || got[0].Value != "" {
		t.Fatalf("Get(missing) = %+v", got[0])
	}
	if !got[1].OK {
		t.Fatal("SetNX 新键必须 OK=true")
	}
	if !got[2].OK || got[2].Value != "v" {
		t.Fatalf("Get = %+v, want value=v ok=true", got[2])
	}
	if !got[3].OK || got[3].TTL <= 0 || got[3].TTL > ttl {
		t.Fatalf("TTL = %+v, want (0, %v]", got[3], ttl)
	}
	if got[4].OK {
		t.Fatal("SetNX 已存在键必须 OK=false")
	}
	if !got[7].OK || got[8].OK || got[9].OK {
		t.Fatalf("Del/DelIfEqual 结果异常: del1=%v del2=%v delIfEqualMissing=%v", got[7].OK, got[8].OK, got[9].OK)
	}
	// 空批次：空结果与 nil 错误。
	empty, err := s.Batch(ctx, nil)
	if err != nil || len(empty) != 0 {
		t.Fatalf("空 Batch = (%v, %v), want (empty, nil)", empty, err)
	}
	// 未知 Kind：显式报错，不静默吞。
	if _, err := s.Batch(ctx, []BatchOp{{Kind: BatchOpKind(250)}}); err == nil || !strings.Contains(err.Error(), "未知 BatchOpKind") {
		t.Fatalf("未知 Kind 应报错，got %v", err)
	}
	// nil ctx 归一 Background（与 SessionStore 各入口 #231 口径一致）。
	//nolint:staticcheck // SA1012：传 nil ctx 正是本契约的测试点
	if res, err := s.Batch(nil, []BatchOp{{Kind: BatchSetNX, Key: "batch-nilctx", Value: "v", TTL: ttl}}); err != nil || len(res) != 1 || !res[0].OK {
		t.Fatalf("nil ctx Batch = (%v, %v)", res, err)
	}
	// 非法 TTL 由对应原语语义上抛。
	if _, err := s.Batch(ctx, []BatchOp{{Kind: BatchSetNX, Key: "bad-ttl", Value: "v", TTL: 0}}); err == nil {
		t.Fatal("TTL<=0 的 SetNX 必须报错")
	}
}

func TestMemSessionStoreBatchDelIfEqual(t *testing.T) {
	ctx := context.Background()
	s := NewMemSessionStore()
	ttl := time.Hour
	if ok, err := s.SetNX(ctx, "cf-k", "expect", ttl); err != nil || !ok {
		t.Fatalf("SetNX = (%v, %v)", ok, err)
	}
	res, err := s.Batch(ctx, []BatchOp{{Kind: BatchDelIfEqual, Key: "cf-k", Value: "wrong"}})
	if err != nil || len(res) != 1 || res[0].OK {
		t.Fatalf("DelIfEqual(mismatch) = (%v, %v), want ok=false nil", res, err)
	}
	if v, ok, err := s.Get(ctx, "cf-k"); err != nil || !ok || v != "expect" {
		t.Fatalf("值不等时不得删除: Get = (%q, %v, %v)", v, ok, err)
	}
	res, err = s.Batch(ctx, []BatchOp{{Kind: BatchDelIfEqual, Key: "cf-k", Value: "expect"}})
	if err != nil || len(res) != 1 || !res[0].OK {
		t.Fatalf("DelIfEqual(match) = (%v, %v), want ok=true nil", res, err)
	}
	if _, ok, err := s.Get(ctx, "cf-k"); err != nil || ok {
		t.Fatalf("匹配后键必须已删除: ok=%v err=%v", ok, err)
	}
	// 不存在键：幂等 false，不是错误。
	res, err = s.Batch(ctx, []BatchOp{{Kind: BatchDelIfEqual, Key: "cf-missing", Value: "expect"}})
	if err != nil || len(res) != 1 || res[0].OK {
		t.Fatalf("DelIfEqual(missing) = (%v, %v), want ok=false nil", res, err)
	}
	// 集合键不是 DelIfEqual 的合法目标 ⇒ 显式报错。
	if err := s.SAdd(ctx, "cf-set", "m1", ttl); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Batch(ctx, []BatchOp{{Kind: BatchDelIfEqual, Key: "cf-set", Value: "expect"}}); err == nil || !strings.Contains(err.Error(), "只支持字符串值键") {
		t.Fatalf("集合键 DelIfEqual 应报错，got %v", err)
	}
}

// rtCounter 统计 SessionStore 方法的调用次数（不含 Batch，用于回退路径计数与
// 作为 batchCounter 的基座）。嵌入 *MemSessionStore 会提升 Batch 方法，因此
// 单独包一层只暴露 SessionStore 8 方法：回退路径用 rtCounter 本身，批量路径
// 用 batchCounter 追加 Batch。
type rtCounter struct {
	inner      *MemSessionStore
	mu         sync.Mutex
	roundtrips int
}

func (c *rtCounter) add() {
	c.mu.Lock()
	c.roundtrips++
	c.mu.Unlock()
}

func (c *rtCounter) snapshot() (roundtrips, batches, ops int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.roundtrips, 0, 0
}

func (c *rtCounter) Get(ctx context.Context, key string) (string, bool, error) {
	c.add()
	return c.inner.Get(ctx, key)
}

func (c *rtCounter) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	c.add()
	return c.inner.SetNX(ctx, key, value, ttl)
}

func (c *rtCounter) Del(ctx context.Context, key string) (bool, error) {
	c.add()
	return c.inner.Del(ctx, key)
}

func (c *rtCounter) SAdd(ctx context.Context, key, member string, ttl time.Duration) error {
	c.add()
	return c.inner.SAdd(ctx, key, member, ttl)
}

func (c *rtCounter) SRem(ctx context.Context, key, member string) error {
	c.add()
	return c.inner.SRem(ctx, key, member)
}

func (c *rtCounter) SMembers(ctx context.Context, key string) ([]string, error) {
	c.add()
	return c.inner.SMembers(ctx, key)
}

func (c *rtCounter) Expire(ctx context.Context, key string, ttl time.Duration) (bool, error) {
	c.add()
	return c.inner.Expire(ctx, key, ttl)
}

func (c *rtCounter) TTL(ctx context.Context, key string) (time.Duration, bool, error) {
	c.add()
	return c.inner.TTL(ctx, key)
}

// batchCounter 在 rtCounter 基础上实现 Batcher：一次 Batch 记 1 次往返，并
// 记录批次数与批内操作数。
type batchCounter struct {
	*rtCounter
	batches  int
	batchOps int
}

func (b *batchCounter) Batch(ctx context.Context, ops []BatchOp) ([]BatchResult, error) {
	b.mu.Lock()
	b.roundtrips++
	b.batches++
	b.batchOps += len(ops)
	b.mu.Unlock()
	return b.inner.Batch(ctx, ops)
}

func (b *batchCounter) batchSnapshot() (roundtrips, batches, ops int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.roundtrips, b.batches, b.batchOps
}

func newBatchTestSession(id string) Session {
	return Session{
		ID: id, UserID: "u1", Device: "dev", IP: "192.0.2.10", UA: "ua",
		RefreshJTI: "rjti-" + id, AccessJTI: "ajti-" + id,
		AccessHash: "ah-" + id, RefreshHash: "rh-" + id,
		LoginAt: time.Unix(1_700_000_000, 0),
	}
}

// TestStoreRegistryBatcherRegisterRoundtrips #357：Register 的独立原语组在 store
// 实现 Batcher 时收口——双 SAdd 1 批 + 两枚 jti 的 SetNX 1 批 + 两把锁的比较
// 删除各 1 批（共 4 批 6 op，往返 12→8）；非 Batcher 路径两把锁的释放走
// Get+比对+Del 降级（12 往返）。
func TestStoreRegistryBatcherRegisterRoundtrips(t *testing.T) {
	ctx := context.Background()

	plain := &rtCounter{inner: NewMemSessionStore()}
	regPlain, err := NewStoreRegistry(NewMemRevoker(), plain)
	if err != nil {
		t.Fatal(err)
	}
	if err := regPlain.Register(ctx, newBatchTestSession("plain-sess"), time.Hour); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := plain.snapshot(); got != 12 {
		t.Fatalf("回退 Register 往返 = %d, want 12", got)
	}

	bc := &batchCounter{rtCounter: &rtCounter{inner: NewMemSessionStore()}}
	regBatch, err := NewStoreRegistry(NewMemRevoker(), bc)
	if err != nil {
		t.Fatal(err)
	}
	sess := newBatchTestSession("batch-sess")
	if err := regBatch.Register(ctx, sess, time.Hour); err != nil {
		t.Fatal(err)
	}
	rt, batches, ops := bc.batchSnapshot()
	if rt != 8 {
		t.Fatalf("批量 Register 往返 = %d, want 8（12→8）", rt)
	}
	if batches != 4 || ops != 6 {
		t.Fatalf("批量 Register 批次数/操作数 = (%d,%d), want (4,6)（双 jti SetNX 批 + 双 SAdd 批 + 两把锁的比较删除各 1 批）", batches, ops)
	}
	// 行为等价：主键/两族索引/用户与全量索引均可读。
	got, err := regBatch.GetByID(ctx, "batch-sess")
	if err != nil || got.RefreshHash != sess.RefreshHash || got.UserID != "u1" {
		t.Fatalf("GetByID after batch Register = (%+v, %v)", got, err)
	}
	list, err := regBatch.ListByUser(ctx, "u1")
	if err != nil || len(list) != 1 || list[0].ID != "batch-sess" {
		t.Fatalf("ListByUser = (%v, %v)", list, err)
	}
	all, err := regBatch.ListAll(ctx)
	if err != nil || len(all) != 1 || all[0].ID != "batch-sess" {
		t.Fatalf("ListAll = (%v, %v)", all, err)
	}
}

// TestStoreRegistryBatcherKickRoundtrips #357（续）：Kick 的独立原语组在
// Batcher 下收口——抢锁+读快照+TTL、重抢锁+复读主键、双 SRem+双 jti 比较删除
// 各并为 1 批（共 6 批 13 op，往返 21→8）；回退路径三把锁走 Get+比对+Del 降级
// （往返 21）。终态与回退路径一致。
func TestStoreRegistryBatcherKickRoundtrips(t *testing.T) {
	ctx := context.Background()
	for _, useBatch := range []bool{false, true} {
		name := "fallback"
		if useBatch {
			name = "batcher"
		}
		t.Run(name, func(t *testing.T) {
			base := NewMemSessionStore()
			setup, err := NewStoreRegistry(NewMemRevoker(), base)
			if err != nil {
				t.Fatal(err)
			}
			sess := newBatchTestSession("sess-k")
			if err := setup.Register(ctx, sess, time.Hour); err != nil {
				t.Fatal(err)
			}
			rev := NewMemRevoker()
			var reg *StoreRegistry
			var rc *rtCounter
			var bc *batchCounter
			if useBatch {
				bc = &batchCounter{rtCounter: &rtCounter{inner: base}}
				reg, err = NewStoreRegistry(rev, bc)
			} else {
				rc = &rtCounter{inner: base}
				reg, err = NewStoreRegistry(rev, rc)
			}
			if err != nil {
				t.Fatal(err)
			}
			kicked, err := reg.Kick(ctx, sess.ID)
			if err != nil || !kicked {
				t.Fatalf("Kick = (%v, %v), want (true, nil)", kicked, err)
			}
			var rt, batches, ops int
			if useBatch {
				rt, batches, ops = bc.batchSnapshot()
				if rt != 8 {
					t.Fatalf("批量 Kick store 往返 = %d, want 8（21→8）", rt)
				}
				if batches != 6 || ops != 13 {
					t.Fatalf("批量 Kick 批次数/操作数 = (%d,%d), want (6,13)", batches, ops)
				}
			} else {
				rt, _, _ = rc.snapshot()
				if rt != 21 {
					t.Fatalf("回退 Kick store 往返 = %d, want 21（含三把锁的 Get+比对+Del 降级）", rt)
				}
			}
			// 终态一致：主键/refresh/jti 索引均已删，用户/全量索引成员已移除。
			for _, k := range []string{reg.idKey(sess.ID), reg.refreshKey(sess.RefreshHash), reg.jtiKey(sess.RefreshJTI), reg.jtiKey(sess.AccessJTI)} {
				if _, ok, err := base.Get(ctx, k); err != nil || ok {
					t.Fatalf("Kick 后键 %q 仍存在（ok=%v err=%v）", k, ok, err)
				}
			}
			for _, k := range []string{reg.userKey(sess.UserID), reg.allKey()} {
				members, err := base.SMembers(ctx, k)
				if err != nil {
					t.Fatal(err)
				}
				for _, m := range members {
					if m == sess.ID {
						t.Fatalf("Kick 后集合 %q 仍含成员 %q", k, m)
					}
				}
			}
			// 双 hash 拉黑也已落地。
			if ok, err := rev.Revoked(ctx, sess.AccessHash); err != nil || !ok {
				t.Fatalf("access hash 未拉黑: (%v, %v)", ok, err)
			}
			if ok, err := rev.Revoked(ctx, sess.RefreshHash); err != nil || !ok {
				t.Fatalf("refresh hash 未拉黑: (%v, %v)", ok, err)
			}
		})
	}
}

// shortBatchStore 违约替身：Batch 少回元素（对齐 MGetter 长度违约 #331 的
// 反向形态），StoreRegistry 必须返回点名违约的 error 而非 panic。
type shortBatchStore struct {
	*MemSessionStore
	shortBy int
}

func (s *shortBatchStore) Batch(ctx context.Context, ops []BatchOp) ([]BatchResult, error) {
	res, err := s.MemSessionStore.Batch(ctx, ops)
	if err != nil {
		return nil, err
	}
	if s.shortBy > 0 && len(res) > s.shortBy {
		return res[:len(res)-s.shortBy], nil
	}
	return res, nil
}

// failingBatchStore 注入批量失败（验证错误传播）。
type failingBatchStore struct {
	*MemSessionStore
	err error
}

func (s *failingBatchStore) Batch(ctx context.Context, ops []BatchOp) ([]BatchResult, error) {
	return nil, s.err
}

func TestStoreRegistryBatcherLengthMismatch(t *testing.T) {
	ctx := context.Background()
	t.Run("Register", func(t *testing.T) {
		st := &shortBatchStore{MemSessionStore: NewMemSessionStore(), shortBy: 1}
		reg, err := NewStoreRegistry(NewMemRevoker(), st)
		if err != nil {
			t.Fatal(err)
		}
		err = reg.Register(ctx, newBatchTestSession("short-reg"), time.Hour)
		if err == nil {
			t.Fatal("Batcher 长度违约必须返回 error")
		}
		if !strings.Contains(err.Error(), "Batcher 违约") || !strings.Contains(err.Error(), "不一一对应") {
			t.Fatalf("错误应点名 Batcher 违约: %v", err)
		}
		// 回滚仍应生效：主键不得残留。
		if _, ok, gerr := st.Get(ctx, reg.idKey("short-reg")); gerr != nil || ok {
			t.Fatalf("违约后主键残留: ok=%v err=%v", ok, gerr)
		}
	})
	t.Run("Kick", func(t *testing.T) {
		base := NewMemSessionStore()
		setup, err := NewStoreRegistry(NewMemRevoker(), base)
		if err != nil {
			t.Fatal(err)
		}
		sess := newBatchTestSession("short-kick")
		if err := setup.Register(ctx, sess, time.Hour); err != nil {
			t.Fatal(err)
		}
		st := &shortBatchStore{MemSessionStore: base, shortBy: 1}
		reg, err := NewStoreRegistry(NewMemRevoker(), st)
		if err != nil {
			t.Fatal(err)
		}
		kicked, err := reg.Kick(ctx, sess.ID)
		if err == nil || kicked {
			t.Fatalf("Kick = (%v, %v), want (false, error)", kicked, err)
		}
		if !strings.Contains(err.Error(), "Batcher 违约") {
			t.Fatalf("错误应点名 Batcher 违约: %v", err)
		}
		// 读快照阶段即失败：会话必须保留（不得半踢）。
		if _, gerr := reg.GetByID(ctx, sess.ID); gerr != nil {
			t.Fatalf("违约后会话不应被删除: %v", gerr)
		}
		// 长度违约批的 BatchSetNX 可能已生效：ID 锁必须已被 compare-and-delete
		// 兜底释放，不得留给后续 Register/Kick 一个 30s 的伪竞争窗口（#381）。
		if v, ok, gerr := base.Get(ctx, reg.idLockKey(sess.ID)); gerr != nil || ok {
			t.Fatalf("长度违约批后 ID 锁残留: value=%q ok=%v err=%v", v, ok, gerr)
		}
		// 清除违约后同一会话的 Kick 可正常进入并完成。
		st.shortBy = 0
		if kicked, kerr := reg.Kick(ctx, sess.ID); kerr != nil || !kicked {
			t.Fatalf("违约清除后 Kick = (%v, %v), want (true, nil)", kicked, kerr)
		}
	})
}

func TestStoreRegistryBatcherErrorPropagation(t *testing.T) {
	ctx := context.Background()
	boom := errors.New("boom-batch")
	st := &failingBatchStore{MemSessionStore: NewMemSessionStore(), err: boom}
	reg, err := NewStoreRegistry(NewMemRevoker(), st)
	if err != nil {
		t.Fatal(err)
	}
	if err := reg.Register(ctx, newBatchTestSession("fail-reg"), time.Hour); err == nil || !errors.Is(err, boom) {
		t.Fatalf("Register 批量错误应包装透传: %v", err)
	}
}

// countingBatchRevoker 记录 BatchRevoker 能力面的调用（会话双 hash 撤销收口）。
type countingBatchRevoker struct {
	*MemRevoker
	batches int
	hashes  []string
	fail    error
}

func (c *countingBatchRevoker) RevokeBatch(ctx context.Context, hashes []string, remaining time.Duration) error {
	c.batches++
	c.hashes = append([]string(nil), hashes...)
	if c.fail != nil {
		return c.fail
	}
	return c.MemRevoker.RevokeBatch(ctx, hashes, remaining)
}

// TestStoreRegistryKickBatchRevoker #357 续：Revoker 实现可选能力面 BatchRevoker 时
// Kick 的双 hash 拉黑收口为一次 RevokeBatch（此前 2 次 Revoke）。单 hash 会话只传
// 非空的那枚；批量拉黑失败 ⇒ (false, err) 且登记保留可重试（与逐枚路径同语义）。
func TestStoreRegistryKickBatchRevoker(t *testing.T) {
	ctx := context.Background()
	rev := &countingBatchRevoker{MemRevoker: NewMemRevoker()}
	reg, err := NewStoreRegistry(rev, NewMemSessionStore())
	if err != nil {
		t.Fatal(err)
	}
	sess := newBatchTestSession("sess-rb")
	if err := reg.Register(ctx, sess, time.Hour); err != nil {
		t.Fatal(err)
	}
	kicked, err := reg.Kick(ctx, sess.ID)
	if err != nil || !kicked {
		t.Fatalf("Kick = (%v, %v), want (true, nil)", kicked, err)
	}
	if rev.batches != 1 {
		t.Fatalf("RevokeBatch 调用次数 = %d, want 1（双 hash 一次往返）", rev.batches)
	}
	if len(rev.hashes) != 2 || rev.hashes[0] != sess.AccessHash || rev.hashes[1] != sess.RefreshHash {
		t.Fatalf("RevokeBatch hashes = %v, want [%s %s]", rev.hashes, sess.AccessHash, sess.RefreshHash)
	}
	for _, h := range []string{sess.AccessHash, sess.RefreshHash} {
		if ok, err := rev.Revoked(ctx, h); err != nil || !ok {
			t.Fatalf("hash %s 未拉黑: (%v, %v)", h, ok, err)
		}
	}

	// 单 hash 会话：只传非空的一枚。
	rev.hashes = nil
	single := newBatchTestSession("sess-rb2")
	single.AccessHash = ""
	single.RefreshJTI = ""
	single.AccessJTI = ""
	if err := reg.Register(ctx, single, time.Hour); err != nil {
		t.Fatal(err)
	}
	if kicked, err := reg.Kick(ctx, single.ID); err != nil || !kicked {
		t.Fatalf("单 hash Kick = (%v, %v), want (true, nil)", kicked, err)
	}
	if len(rev.hashes) != 1 || rev.hashes[0] != single.RefreshHash {
		t.Fatalf("单 hash RevokeBatch hashes = %v, want [%s]", rev.hashes, single.RefreshHash)
	}

	// 批量拉黑失败：登记保留可重试。
	fail := newBatchTestSession("sess-rb-fail")
	if err := reg.Register(ctx, fail, time.Hour); err != nil {
		t.Fatal(err)
	}
	rev.fail = errors.New("boom-batch-revoke")
	if kicked, err := reg.Kick(ctx, fail.ID); err == nil || kicked {
		t.Fatalf("拉黑失败时 Kick = (%v, %v), want (false, err)", kicked, err)
	}
	if _, err := reg.GetByRefreshHash(ctx, fail.RefreshHash); err != nil {
		t.Fatalf("拉黑失败后登记必须保留: %v", err)
	}
	rev.fail = nil
	if kicked, err := reg.Kick(ctx, fail.ID); err != nil || !kicked {
		t.Fatalf("重试 Kick = (%v, %v), want (true, nil)", kicked, err)
	}
}

// TestStoreRegistryRegisterJTIBatchConflict #357 续：两枚 jti 合并 SetNX 后若
// 有一枚被占用，回退逐枚 mountIndexUnique 仍给出占用判定（错误文案点名占用者），
// 且整次登记走回滚（主键与另一枚 jti 索引不残留）。
func TestStoreRegistryRegisterJTIBatchConflict(t *testing.T) {
	ctx := context.Background()
	store := NewMemSessionStore()
	reg, err := NewStoreRegistry(NewMemRevoker(), store)
	if err != nil {
		t.Fatal(err)
	}
	first := newBatchTestSession("sess-j1")
	if err := reg.Register(ctx, first, time.Hour); err != nil {
		t.Fatal(err)
	}
	second := newBatchTestSession("sess-j2")
	second.AccessJTI = first.AccessJTI // 冲突：access jti 已被占用
	if err := reg.Register(ctx, second, time.Hour); err == nil || !strings.Contains(err.Error(), "已挂在会话") {
		t.Fatalf("jti 冲突 Register err = %v, want 含「已挂在会话」", err)
	}
	if _, err := reg.GetByID(ctx, second.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("冲突登记必须回滚主键: err = %v", err)
	}
	if _, err := reg.GetByJTI(ctx, second.RefreshJTI); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("冲突登记必须回滚另一枚 jti 索引: err = %v", err)
	}
	got, err := reg.GetByID(ctx, first.ID)
	if err != nil || got.ID != first.ID {
		t.Fatalf("既有会话不得被冲突登记波及: (%+v, %v)", got, err)
	}
}
