package auth

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/oekit/authx/authz"
)

// gateRegistry 会话注册表屏障替身：GetByRefreshHash 命中即「到场签到」并阻塞，
// 待全部竞争方到场后统一放行——把「双方都过了校验、同时进入认领」这一竞态
// 窗口**定序**成必然事件，胜负断言不再靠 sleep 碰运气。
type gateRegistry struct {
	authz.SessionRegistry
	arrived chan struct{}
	release chan struct{}
}

func (g *gateRegistry) GetByRefreshHash(ctx context.Context, hash string) (authz.Session, error) {
	s, err := g.SessionRegistry.GetByRefreshHash(ctx, hash)
	if err == nil {
		g.arrived <- struct{}{} // 签到
		<-g.release             // 等全部到场
	}
	return s, err
}

// 【钉】轮换竞态（#120 防重放）：两个并发 RotateRefresh 携同一 refresh，
// 屏障定序保证双双通过校验后同时进入 Kick 认领——恰一胜一负，败方
// ErrReplayed。旧 refresh 的**单次使用**由原子认领保证，不靠时序运气。
func TestRotateRefreshClaimRace(t *testing.T) {
	ctx := context.Background()
	f, _, reg, _ := newTestFlow(t)
	gate := &gateRegistry{
		SessionRegistry: reg,
		arrived:         make(chan struct{}, 2),
		release:         make(chan struct{}),
	}
	f.sessions = gate
	repo := &fakeRepo{user: &User{ID: "u1"}}

	pair, err := f.IssuePair(ctx, &User{ID: "u1"}, SessionMeta{})
	if err != nil {
		t.Fatalf("IssuePair() error = %v", err)
	}

	errs := make(chan error, 2)
	var wg sync.WaitGroup
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _, err := f.RotateRefresh(ctx, repo, pair.Refresh, SessionMeta{})
			errs <- err
		}()
	}
	// 屏障定序：两路都完成校验、停在认领前，再同时放行。
	<-gate.arrived
	<-gate.arrived
	close(gate.release)
	wg.Wait()
	close(errs)

	wins, replays := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			wins++
		case errors.Is(err, ErrReplayed):
			replays++
		default:
			t.Fatalf("意外错误形态：%v", err)
		}
	}
	if wins != 1 || replays != 1 {
		t.Fatalf("恰一胜一负（wins=%d replays=%d）——防重放拍板靠原子认领", wins, replays)
	}
	// 终态：胜者的新会话在册，旧会话已下线。
	if list, _ := reg.ListByUser(ctx, "u1"); len(list) != 1 {
		t.Fatalf("终态会话 = %d, want 1（胜者的新会话）", len(list))
	}
	if _, err := reg.GetByRefreshHash(ctx, pair.Session.RefreshHash); !errors.Is(err, authz.ErrSessionNotFound) {
		t.Fatalf("旧会话必须已下线：%v", err)
	}
}

// 【钉】强踢竞态（#119）：改密吊销（KickUser 全会话强踢）与单会话下线并发，
// 认领不重不漏——两路计数之和恒等于会话数，终态全下线。
func TestRevokeUserVsKickRace(t *testing.T) {
	ctx := context.Background()
	f, _, reg, _ := newTestFlow(t)

	const n = 3
	pairs := make([]*TokenPair, 0, n)
	for i := 0; i < n; i++ {
		p, err := f.IssuePair(ctx, &User{ID: "u1"}, SessionMeta{Device: string(rune('a' + i))})
		if err != nil {
			t.Fatalf("IssuePair(%d) error = %v", i, err)
		}
		pairs = append(pairs, p)
	}

	start := make(chan struct{})
	var revokeErr error
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		<-start // 屏障：同起点放行
		revokeErr = f.RevokeUser(ctx, "u1", time.Now())
	}()
	go func() {
		defer wg.Done()
		<-start // 屏障
		// 单会话下线与全会话强踢竞争同一会话（胜负不定，终态不变式在下面钉死；
		// 计数口径的「不重不漏」断言见 authz 侧 TestMemRegistryKickUserVsKickRace）。
		// 败方两种合法结局（#236）：(false, nil)=认领前就输 / (false,
		// ErrKickContended)=拉黑已落地但重枪锁输（可重试），终态不变式都成立。
		if _, err := reg.Kick(ctx, pairs[0].Session.ID); err != nil && !errors.Is(err, authz.ErrKickContended) {
			t.Errorf("Kick() error = %v", err)
		}
	}()
	close(start)
	wg.Wait()

	// 败方可重试结局（#403）：RevokeUser→KickUser 与并发 Kick 抢同一会话 ID 锁
	// 失败时返回 ErrKickContended（可重试临时态，不再伪装成 (false,nil) 静默吞掉）；
	// 用户级截断已落地、终态不变式在下方钉死。
	if revokeErr != nil && !errors.Is(revokeErr, authz.ErrKickContended) {
		t.Fatalf("RevokeUser() error = %v", revokeErr)
	}
	if list, _ := reg.ListByUser(ctx, "u1"); len(list) != 0 {
		t.Fatalf("终态会话残留 %d", len(list))
	}
	// 全部令牌失效（无论谁踢的）。
	for i, p := range pairs {
		if _, err := f.ParseAccess(ctx, p.Access); !errors.Is(err, ErrUnauthorized) {
			t.Fatalf("pair[%d] 必须 401：%v", i, err)
		}
	}
}

// registerGateRegistry 在新会话 Register 前设屏障（#419 回归）：模拟
// RotateRefresh 已通过撤销检查、已 Kick 旧会话、已签发新令牌，但新会话尚未
// 落表的窗口，把并发 RevokeUser 与 Register 的交错定序成必然事件。
type registerGateRegistry struct {
	authz.SessionRegistry
	registered chan struct{}
	release    chan struct{}
}

func (g *registerGateRegistry) Register(ctx context.Context, s authz.Session, ttl time.Duration) error {
	close(g.registered)
	<-g.release
	return g.SessionRegistry.Register(ctx, s, ttl)
}

// 【钉】轮换与用户级吊销并发（#419）：RotateRefresh 通过撤销检查之后、新会话
// Register 之前，并发 RevokeUser（改密陈旧钩子/风控封禁强踢）完成截断点写入
// + KickUser 扫表（此刻登记表为空）——旧实现随后 Register 把新会话入册且新
// access 通过 ParseAccess，改密/封禁后仍持有有效会话与 access。修复后任务
// 交错下终态不变式：ListByUser == 0，且若轮换返回成功则新 access 必须
// ErrUnauthorized（不得逃逸）；返回失败则必须是 ErrUnauthorized 链。
func TestRotateRefreshVsRevokeUserRace(t *testing.T) {
	ctx := context.Background()

	t.Run("revoke_between_check_and_register", func(t *testing.T) {
		f, _, reg, clk := newTestFlow(t)
		gate := &registerGateRegistry{
			SessionRegistry: reg,
			registered:      make(chan struct{}),
			release:         make(chan struct{}),
		}
		repo := &fakeRepo{user: &User{ID: "u1"}}
		pair, err := f.IssuePair(ctx, &User{ID: "u1"}, SessionMeta{})
		if err != nil {
			t.Fatalf("IssuePair() error = %v", err)
		}
		// 登录登记走原始注册表；屏障只套在后续 RotateRefresh 的 Register 上。
		f.sessions = gate

		type rotResult struct {
			pair *TokenPair
			err  error
		}
		done := make(chan rotResult, 1)
		go func() {
			p, _, err := f.RotateRefresh(ctx, repo, pair.Refresh, SessionMeta{})
			done <- rotResult{pair: p, err: err}
		}()

		// 等 RotateRefresh 走到 Register 前（撤销检查已过、旧会话已 Kick、新令牌已签）。
		<-gate.registered
		// 竞态窗口：RevokeUser 完整落地（截断点 + KickUser 扫表，此刻表为空）。
		if err := f.RevokeUser(ctx, "u1", clk.Now()); err != nil {
			t.Fatalf("RevokeUser() error = %v", err)
		}
		if list, err := reg.ListByUser(ctx, "u1"); err != nil || len(list) != 0 {
			t.Fatalf("RevokeUser 后登记表应仍为空：len=%d err=%v", len(list), err)
		}
		// 放行 Register：新会话试图落表。
		close(gate.release)
		res := <-done

		// 终态不变式 1：无论交错胜负，强踢返回后不得有会话残留。
		if list, err := reg.ListByUser(ctx, "u1"); err != nil || len(list) != 0 {
			t.Fatalf("终态会话残留 %d（err=%v）——新会话逃逸强踢", len(list), err)
		}
		// 终态不变式 2：新 access 不得有效；轮换要么明确失败（ErrUnauthorized），
		// 要么成功但新 access 必须被 ParseAccess 判 ErrUnauthorized（不可能同时）。
		if res.err != nil {
			if !errors.Is(res.err, ErrUnauthorized) {
				t.Fatalf("轮换失败应归 ErrUnauthorized：err=%v", res.err)
			}
			if res.pair != nil {
				t.Fatalf("轮换失败不得返回令牌对：%+v", res.pair)
			}
			return
		}
		if _, perr := f.ParseAccess(ctx, res.pair.Access); !errors.Is(perr, ErrUnauthorized) {
			t.Fatalf("逃逸：新 access 通过 ParseAccess（err=%v）", perr)
		}
	})

	t.Run("rotate_before_revoke", func(t *testing.T) {
		f, _, reg, clk := newTestFlow(t)
		repo := &fakeRepo{user: &User{ID: "u1"}}
		pair, err := f.IssuePair(ctx, &User{ID: "u1"}, SessionMeta{})
		if err != nil {
			t.Fatalf("IssuePair() error = %v", err)
		}
		rotated, _, err := f.RotateRefresh(ctx, repo, pair.Refresh, SessionMeta{})
		if err != nil {
			t.Fatalf("RotateRefresh() error = %v", err)
		}
		// 轮换先落定（新会话在册），随后 RevokeUser 强踢。
		if err := f.RevokeUser(ctx, "u1", clk.Now()); err != nil {
			t.Fatalf("RevokeUser() error = %v", err)
		}
		if list, err := reg.ListByUser(ctx, "u1"); err != nil || len(list) != 0 {
			t.Fatalf("终态会话残留 %d（err=%v）", len(list), err)
		}
		if _, perr := f.ParseAccess(ctx, rotated.Access); !errors.Is(perr, ErrUnauthorized) {
			t.Fatalf("轮换所得 access 在强踢后必须 ErrUnauthorized：err=%v", perr)
		}
	})
}
