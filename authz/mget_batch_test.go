package authz

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// countingStore 计数逐条 Get 与批量 MGet 的调用数（批量路径回归）。
type countingStore struct {
	SessionStore
	gets  atomic.Int64
	mgets atomic.Int64
}

func (c *countingStore) Get(ctx context.Context, key string) (string, bool, error) {
	c.gets.Add(1)
	return c.SessionStore.Get(ctx, key)
}

func (c *countingStore) MGet(ctx context.Context, keys []string) ([]string, []bool, error) {
	c.mgets.Add(1)
	values := make([]string, len(keys))
	ok := make([]bool, len(keys))
	for i, k := range keys {
		v, has, err := c.SessionStore.Get(ctx, k)
		if err != nil {
			return nil, nil, err
		}
		values[i], ok[i] = v, has
	}
	return values, ok, nil
}

// TestListByUserBatchMGet MGetter 能力面：ListByUser 以 1 次批量读收口 N 个
// 快照（此前逐条 Get 是 N+1 往返，管理页随在线会话数线性劣化）；未实现
// MGetter 的 store 自动回退逐条，行为不变。
func TestListByUserBatchMGet(t *testing.T) {
	ctx := context.Background()
	base := NewMemSessionStore()
	reg, err := NewStoreRegistry(NewMemRevoker(), base)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		if err := reg.Register(ctx, Session{
			ID: string(rune('a'+i)) + "-sess", UserID: "u1",
			RefreshHash: "rh-" + string(rune('a'+i)), LoginAt: time.Unix(1_700_000_000+int64(i), 0),
		}, time.Hour); err != nil {
			t.Fatal(err)
		}
	}

	// 批量路径：MGet 恰 1 次、逐条 Get 0 次。
	cs := &countingStore{SessionStore: base}
	breg, err := NewStoreRegistry(NewMemRevoker(), cs)
	if err != nil {
		t.Fatal(err)
	}
	if err := cs.SAdd(ctx, breg.userKey("u1"), "a-sess", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cs.SAdd(ctx, breg.userKey("u1"), "b-sess", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cs.SAdd(ctx, breg.userKey("u1"), "c-sess", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cs.SAdd(ctx, breg.userKey("u1"), "d-sess", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := cs.SAdd(ctx, breg.userKey("u1"), "e-sess", time.Hour); err != nil {
		t.Fatal(err)
	}
	got, err := breg.ListByUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 5 {
		t.Fatalf("ListByUser = %d sessions, want 5", len(got))
	}
	if cs.mgets.Load() != 1 || cs.gets.Load() != 0 {
		t.Fatalf("批量面失真: mgets=%d gets=%d（want 1/0）", cs.mgets.Load(), cs.gets.Load())
	}
	// 稳定序（LoginAt → ID）与逐条路径一致。
	if got[0].ID != "a-sess" || got[4].ID != "e-sess" {
		t.Fatalf("稳定序漂移: %v", []string{got[0].ID, got[4].ID})
	}

	// 回退路径：裸 store（无 MGetter）行为不变。
	freg, err := NewStoreRegistry(NewMemRevoker(), base)
	if err != nil {
		t.Fatal(err)
	}
	got2, err := freg.ListByUser(ctx, "u1")
	if err != nil {
		t.Fatal(err)
	}
	if len(got2) != 5 {
		t.Fatalf("回退路径 ListByUser = %d, want 5", len(got2))
	}
}
