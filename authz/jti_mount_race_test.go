package authz

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

// jtiRaceStore 复现 #380 的确定性交错替身：对目标 jti 键，
//   - Get 读到 stale 原始值时过 barrier，确保两个并发 Register 都看到同一旧 mount；
//   - Del 的第二次调用等到 jti 键上有一次 SetNX 成功后放行（模拟「B 仍按旧值
//     执行无条件 Del，恰好删掉 A 刚写入的新 mount」的交错；修复后走 BatchDelIfEqual，
//     不经由 Del，天然不会误删）。
type jtiRaceStore struct {
	*MemSessionStore
	jtiKey   string
	staleRaw string

	mu        sync.Mutex
	arrived   int
	gate      chan struct{}
	gateOnce  sync.Once
	delCount  int
	setnxGate chan struct{}
	setnxOnce sync.Once
}

func newJTIRaceStore(inner *MemSessionStore, jtiKey, staleRaw string) *jtiRaceStore {
	return &jtiRaceStore{
		MemSessionStore: inner,
		jtiKey:          jtiKey,
		staleRaw:        staleRaw,
		gate:            make(chan struct{}),
		setnxGate:       make(chan struct{}),
	}
}

func (s *jtiRaceStore) Get(ctx context.Context, key string) (string, bool, error) {
	v, ok, err := s.MemSessionStore.Get(ctx, key)
	if err != nil || !ok || key != s.jtiKey || v != s.staleRaw {
		return v, ok, err
	}
	s.mu.Lock()
	s.arrived++
	last := s.arrived >= 2
	s.mu.Unlock()
	if last {
		s.gateOnce.Do(func() { close(s.gate) })
		return v, ok, err
	}
	select {
	case <-s.gate:
	case <-time.After(2 * time.Second):
	}
	return v, ok, err
}

func (s *jtiRaceStore) Del(ctx context.Context, key string) (bool, error) {
	if key == s.jtiKey {
		s.mu.Lock()
		s.delCount++
		second := s.delCount >= 2
		s.mu.Unlock()
		if second {
			select {
			case <-s.setnxGate:
			case <-time.After(2 * time.Second):
			}
		}
	}
	return s.MemSessionStore.Del(ctx, key)
}

func (s *jtiRaceStore) SetNX(ctx context.Context, key, value string, ttl time.Duration) (bool, error) {
	ok, err := s.MemSessionStore.SetNX(ctx, key, value, ttl)
	if err == nil && ok && key == s.jtiKey {
		s.setnxOnce.Do(func() { close(s.setnxGate) })
	}
	return ok, err
}

// TestStoreRegistryConcurrentRegisterStaleJTIMountRace #380 回归：预置一条指向
// 已死会话的 stale jti mount，两个并发 Register 携带同一 AccessJTI。修复前
// mountIndexUnique 用无条件 Del 清残，B 的 Del 可删掉 A 刚挂上的新 mount，两个
// Register 都返回 nil（jti 全局唯一被破坏，A 成为索引外幽灵会话）。修复后清残
// 是「仅当值仍为旧 mount 时原子比较删除」，恰有一个 Register 成功，败方报占用。
func TestStoreRegistryConcurrentRegisterStaleJTIMountRace(t *testing.T) {
	ctx := context.Background()
	base := NewMemSessionStore()
	probe, err := NewStoreRegistry(NewMemRevoker(), base)
	if err != nil {
		t.Fatal(err)
	}
	const sharedJTI = "shared-jti"
	stale, err := encodeMount(indexMount{ID: "stale-session", Generation: "stale-gen"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := base.SetNX(ctx, probe.jtiKey(sharedJTI), stale, time.Hour); err != nil || !ok {
		t.Fatalf("预置 stale jti mount = (%v, %v), want (true, nil)", ok, err)
	}

	store := newJTIRaceStore(base, probe.jtiKey(sharedJTI), stale)
	reg, err := NewStoreRegistry(NewMemRevoker(), store)
	if err != nil {
		t.Fatal(err)
	}
	a := newBatchTestSession("sess-a")
	a.AccessJTI = sharedJTI
	b := newBatchTestSession("sess-b")
	b.AccessJTI = sharedJTI

	errs := make([]error, 2)
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		errs[0] = reg.Register(ctx, a, time.Hour)
	}()
	go func() {
		defer wg.Done()
		errs[1] = reg.Register(ctx, b, time.Hour)
	}()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("并发 Register 超时（疑似栅栏死锁）")
	}

	var winner Session
	successes := 0
	for i, err := range errs {
		if err == nil {
			successes++
			if i == 0 {
				winner = a
			} else {
				winner = b
			}
			continue
		}
		if !strings.Contains(err.Error(), "已挂在会话") {
			t.Fatalf("败方 Register 错误应为 jti 占用（含「已挂在会话」）, got %v", err)
		}
	}
	if successes != 1 {
		t.Fatalf("并发 Register 成功次数 = %d, want 1（errs=%v）——多个成功会让活会话共用同一 jti（#380）", successes, errs)
	}

	// jti 索引必须指向唯一的成功者。
	got, err := reg.GetByJTI(ctx, sharedJTI)
	if err != nil || got.ID != winner.ID {
		t.Fatalf("GetByJTI(%q) = (%+v, %v), want ID=%s", sharedJTI, got, err, winner.ID)
	}
	// 败方登记已回滚：只有成功者的会话存活，不存在索引外幽灵会话。
	if _, err := reg.GetByID(ctx, winner.ID); err != nil {
		t.Fatalf("成功者会话必须存活: %v", err)
	}
	other := a
	if winner.ID == a.ID {
		other = b
	}
	if _, err := reg.GetByID(ctx, other.ID); !errors.Is(err, ErrSessionNotFound) {
		t.Fatalf("败方会话必须已回滚, got %v", err)
	}
	all, err := reg.ListAll(ctx)
	if err != nil || len(all) != 1 || all[0].ID != winner.ID {
		t.Fatalf("ListAll = (%v, %v), want 恰一条 %s", all, err, winner.ID)
	}
}

var _ SessionStore = (*jtiRaceStore)(nil)
var _ Batcher = (*jtiRaceStore)(nil)
