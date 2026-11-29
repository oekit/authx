package identity_test

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/oekit/authx/auth"
	"github.com/oekit/authx/authz"
	"github.com/oekit/authx/identity"
	"github.com/oekit/authx/jwt"
)

// 本文件是 identity 契约的回归面（#269，治理审计 §4.1）：
//
//  1. authx 栈自身可经中立契约实现 Authorizer/TokenVerifier——审计判定的缺口
//     （「authx 无法实现 mw 的 hertz 绑定接口」）在本包落地后闭合，这里用
//     authx/auth Flow（jwt 签发 + authz 撤销面）做参考实现证明可实现性；
//  2. 哨兵 401/403 分型经 %w 包装后仍被 errors.Is 识别（接入侧错误分型契约）；
//  3. 闭包注入形态（AuthorizerFunc/TokenVerifierFunc）原样透传参数与返回值。

// flowVerifier 是 authx/auth Flow 校验面的 identity.TokenVerifier 参考实现：
// ParseAccess（分型校验 + 双层撤销判定）→ identity.Subject 投影。这就是
// 「身份提供方仓实现中立契约」的形态——不经任何 HTTP 框架类型。
type flowVerifier struct{ flow *auth.Flow }

func (v flowVerifier) Verify(ctx context.Context, _ identity.RequestInfo, token string) (identity.Subject, error) {
	claims, err := v.flow.ParseAccess(ctx, token)
	if err != nil {
		return identity.Subject{}, fmt.Errorf("%w: %v", identity.ErrInvalidToken, err)
	}
	sub := identity.Subject{UserID: claims.Subject, Claims: claims.Extra}
	// JWT 经 JSON 序列化回读，数组声明退化为 []any——这里做与 mw.SmartAuth 的
	// JWTParseFunc 同形的角色投影。
	switch roles := claims.Extra["roles"].(type) {
	case []string:
		sub.Roles = roles
	case []any:
		for _, r := range roles {
			if s, ok := r.(string); ok {
				sub.Roles = append(sub.Roles, s)
			}
		}
	}
	return sub, nil
}

func newContractFlow(t *testing.T) *auth.Flow {
	t.Helper()
	m, err := jwt.NewManagerHS256([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatalf("NewManagerHS256: %v", err)
	}
	rev := authz.NewMemRevoker()
	flow, err := auth.NewFlow(m, authz.NewMemRegistry(rev), rev, auth.WithTTL(5*time.Minute, 30*time.Minute))
	if err != nil {
		t.Fatalf("NewFlow: %v", err)
	}
	return flow
}

// TestFlowBackedVerifierImplementsContract 证明 authx 栈（auth.Flow）可以实现
// identity.TokenVerifier——协议中立契约在身份提供方仓内闭环（审计 §4.1）。
func TestFlowBackedVerifierImplementsContract(t *testing.T) {
	flow := newContractFlow(t)

	// Claims 不得占用 rolesClaim 键（#71 注入面防护）：Roles 是角色唯一入口。
	if _, err := flow.IssuePair(context.Background(), &auth.User{
		ID:     "u-1",
		Claims: map[string]any{"roles": []string{"admin"}},
	}, auth.SessionMeta{}); err == nil {
		t.Fatal("Claims 占用 rolesClaim 键应被拒绝")
	}

	pair, err := flow.IssuePair(context.Background(), &auth.User{
		ID:     "u-1",
		Roles:  []string{"admin"},
		Claims: map[string]any{"username": "alice"},
	}, auth.SessionMeta{})
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}

	var verifier identity.TokenVerifier = flowVerifier{flow: flow}
	sub, err := verifier.Verify(context.Background(), identity.RequestInfo{Method: "GET", Path: "/api/x"}, pair.Access)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if sub.UserID != "u-1" {
		t.Errorf("UserID = %q, want u-1", sub.UserID)
	}
	if len(sub.Roles) != 1 || sub.Roles[0] != "admin" {
		t.Errorf("Roles = %v, want [admin]", sub.Roles)
	}
	if sub.Claims["username"] != "alice" {
		t.Errorf("Claims[username] = %v, want alice", sub.Claims["username"])
	}

	// 篡改 token → 401 语义（ErrInvalidToken 哨兵）。
	if _, err := verifier.Verify(context.Background(), identity.RequestInfo{}, pair.Access+"x"); !errors.Is(err, identity.ErrInvalidToken) {
		t.Errorf("tampered token err = %v, want ErrInvalidToken chain", err)
	}
}

// TestSentinelErrorTyping 验证 401/403 哨兵经 %w 包装后仍可判定——接入侧
// （mw.BearerTokenAuth 等）按 errors.Is 分型的契约前提。
func TestSentinelErrorTyping(t *testing.T) {
	wrapped401 := fmt.Errorf("apikey: key %q unknown: %w", "k-1", identity.ErrInvalidToken)
	if !errors.Is(wrapped401, identity.ErrInvalidToken) {
		t.Error("wrapped ErrInvalidToken should match errors.Is")
	}
	wrapped403 := fmt.Errorf("tenant disabled: %w", identity.ErrForbidden)
	if !errors.Is(wrapped403, identity.ErrForbidden) {
		t.Error("wrapped ErrForbidden should match errors.Is")
	}
	other := errors.New("db down")
	if errors.Is(other, identity.ErrInvalidToken) || errors.Is(other, identity.ErrForbidden) {
		t.Error("backend failure must not be classified as 401/403")
	}
}

// TestFuncAdapters 验证闭包注入形态原样透传（参数不丢、返回值与错误直出）。
func TestFuncAdapters(t *testing.T) {
	ctx := context.Background()
	req := identity.RequestInfo{Method: "POST", Path: "/api/orders"}
	in := identity.Subject{UserID: "u-2", Roles: []string{"ops"}, Claims: map[string]any{"k": "v"}}

	var authorizer identity.Authorizer = identity.AuthorizerFunc(
		func(_ context.Context, got identity.Subject, gotReq identity.RequestInfo) (bool, error) {
			if got.UserID != in.UserID || gotReq.Path != req.Path || gotReq.Method != req.Method {
				t.Errorf("args not passed through: sub=%+v req=%+v", got, gotReq)
			}
			return false, nil
		})
	allowed, err := authorizer.Authorize(ctx, in, req)
	if err != nil || allowed {
		t.Errorf("AuthorizerFunc = (%v, %v), want (false, nil)", allowed, err)
	}

	var verifier identity.TokenVerifier = identity.TokenVerifierFunc(
		func(_ context.Context, gotReq identity.RequestInfo, token string) (identity.Subject, error) {
			if token != "tok" || gotReq.Method != req.Method {
				t.Errorf("args not passed through: token=%q req=%+v", token, gotReq)
			}
			return in, nil
		})
	sub, err := verifier.Verify(ctx, req, "tok")
	if err != nil || sub.UserID != in.UserID {
		t.Errorf("TokenVerifierFunc = (%+v, %v), want subject passthrough", sub, err)
	}

	wantErr := errors.New("boom")
	verifier = identity.TokenVerifierFunc(func(context.Context, identity.RequestInfo, string) (identity.Subject, error) {
		return identity.Subject{}, wantErr
	})
	if _, err := verifier.Verify(ctx, req, "tok"); !errors.Is(err, wantErr) {
		t.Errorf("Verify err = %v, want boom", err)
	}
}
