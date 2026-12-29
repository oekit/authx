package authz

import (
	"context"
	"strings"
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

// shortMGetStore 违约替身（#331 复现形态）：MGet 少回元素——raws / oks 与
// keys 不再一一对应（实现方 MGET 少回一个元素即触发 sessionsFromIDsBatch
// 裸索引 oks[i]/raws[i] 的 index out of range panic 的原形态）。
type shortMGetStore struct {
	SessionStore
	rawsShortBy int // raws 少回的元素个数
	oksShortBy  int // oks 少回的元素个数
}

func (s *shortMGetStore) MGet(ctx context.Context, keys []string) ([]string, []bool, error) {
	values := make([]string, len(keys))
	oks := make([]bool, len(keys))
	for i, k := range keys {
		v, has, err := s.Get(ctx, k)
		if err != nil {
			return nil, nil, err
		}
		values[i], oks[i] = v, has
	}
	return values[:len(values)-s.rawsShortBy], oks[:len(oks)-s.oksShortBy], nil
}

// TestListByUserBatchMGetLengthMismatch #331 反向：MGetter 长度违约（少回
// 元素）必须返回点名实现方违约的 error 而非 panic——契约写明 values/ok 与
// keys 一一对应，违约方是 store 实现，批量路径不得裸索引炸掉调用方。
func TestListByUserBatchMGetLengthMismatch(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name        string
		rawsShortBy int
		oksShortBy  int
	}{
		{name: "raws少回一个", rawsShortBy: 1},
		{name: "oks少回一个", oksShortBy: 1},
		{name: "两者都少回", rawsShortBy: 1, oksShortBy: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			store := &shortMGetStore{SessionStore: NewMemSessionStore(), rawsShortBy: tc.rawsShortBy, oksShortBy: tc.oksShortBy}
			reg, err := NewStoreRegistry(NewMemRevoker(), store)
			if err != nil {
				t.Fatal(err)
			}
			for i := 0; i < 3; i++ { // >1 才走批量路径
				if err := reg.Register(ctx, Session{
					ID: string(rune('a'+i)) + "-short", UserID: "u1",
					RefreshHash: "rh-" + string(rune('a'+i)), LoginAt: time.Unix(1_700_000_000+int64(i), 0),
				}, time.Hour); err != nil {
					t.Fatal(err)
				}
			}
			got, err := reg.ListByUser(ctx, "u1")
			if err == nil {
				t.Fatalf("长度违约必须返回 error（got %d sessions）", len(got))
			}
			if got != nil {
				t.Fatalf("违约时不应返回会话: %v", got)
			}
			// 点名实现方违约（非存储故障、非静默截断）。
			if !strings.Contains(err.Error(), "违约") || !strings.Contains(err.Error(), "一一对应") {
				t.Fatalf("错误应点名 MGetter 长度违约: %v", err)
			}
		})
	}
}

// TestListByUserBatchMGet MGetter 能力面：ListByUser 以批量读收口 N 个快照
// （主键批 + refresh 索引归属复核批共 2 次，#404；此前逐条 Get 是 N+1 往返，
// 管理页随在线会话数线性劣化）；未实现 MGetter 的 store 自动回退逐条，行为一致。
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

	// 批量路径：MGet 恰 2 次（主键批 + refresh 归属复核批，与 N 无关）、逐条 Get 0 次。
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
	if cs.mgets.Load() != 2 || cs.gets.Load() != 0 {
		t.Fatalf("批量面失真: mgets=%d gets=%d（want 2/0：主键批 + refresh 归属复核批）", cs.mgets.Load(), cs.gets.Load())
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
