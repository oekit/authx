package authz

import (
	"context"
	"testing"
	"time"
)

// TestRevokedUser_FutureIatIsNotStale 对照用例（authx#396）：用户级截断点以
// iat 为锚点，future-iat（晚于截断点）在这条判定里恒「未陈旧」——所以解析侧
// 必须校验 iat（jwt 解析缺省挂 WithIssuedAt 拒绝 future-iat），否则持钥方
// 预签的 future-iat 令牌可穿透用户级吊销（fail-open）。本用例钉住锚点语义。
func TestRevokedUser_FutureIatIsNotStale(t *testing.T) {
	ctx := context.Background()
	r := NewMemRevoker()
	base := time.Now().Add(-time.Minute)
	if err := r.RevokeUser(ctx, "u1", base); err != nil {
		t.Fatalf("RevokeUser() error = %v", err)
	}

	// future-iat（截断点之后）在这条判定下不判陈旧 —— 解析期拒绝是唯一防线。
	futureIat := time.Now().Add(10 * 365 * 24 * time.Hour)
	stale, err := r.RevokedUser(ctx, "u1", futureIat)
	if err != nil || stale {
		t.Fatalf("RevokedUser(future iat) = (%v, %v), want (false, nil)（锚点语义：future-iat 不早于截断点）", stale, err)
	}

	// 对照：正常 iat（截断点之前）判陈旧。
	stale, err = r.RevokedUser(ctx, "u1", base.Add(-time.Second))
	if err != nil || !stale {
		t.Fatalf("RevokedUser(截断点之前) = (%v, %v), want (true, nil)", stale, err)
	}
}
