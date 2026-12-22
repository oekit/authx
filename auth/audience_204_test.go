package auth

import (
	"context"
	"fmt"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"

	"github.com/oekit/authx/authz"
	"github.com/oekit/authx/jwt"
)

// #204 回归：User.Audience 签发为标准 aud 声明（OAuth 场景 = client_id），
// RotateRefresh 自动继承旧令牌的 aud（轮换不丢受众）。

func TestIssuePairAudience_204(t *testing.T) {
	f, _, _, _ := newTestFlow(t)
	u := &User{ID: "u1", Audience: []string{"client-a", "client-b"}}
	pair, err := f.IssuePair(t.Context(), u, SessionMeta{IP: "1.2.3.4"})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := f.jwt.ParseTyped(jwt.TokenAccess, pair.Access)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Audience) != 2 || claims.Audience[0] != "client-a" {
		t.Fatalf("aud = %v, want [client-a client-b]", claims.Audience)
	}
}

func TestIssuePairNoAudience_204(t *testing.T) {
	f, _, _, _ := newTestFlow(t)
	u := &User{ID: "u1"}
	pair, err := f.IssuePair(t.Context(), u, SessionMeta{})
	if err != nil {
		t.Fatal(err)
	}
	claims, err := f.jwt.ParseTyped(jwt.TokenAccess, pair.Access)
	if err != nil {
		t.Fatal(err)
	}
	if len(claims.Audience) != 0 {
		t.Fatalf("无 Audience 时 aud 应缺失, got %v", claims.Audience)
	}
}

func TestRotateRefreshAudienceInheritance_204(t *testing.T) {
	f, _, reg, _ := newTestFlow(t)
	repo := &fakeRepo{user: &User{
		ID:     "u1",
		Claims: map[string]any{"team": "infra"},
	}}
	u := &User{
		ID:       "u1",
		Audience: []string{"client-x"},
		Claims:   map[string]any{"team": "infra"},
	}
	pair, err := f.IssuePair(t.Context(), u, SessionMeta{IP: "1.2.3.4"})
	if err != nil {
		t.Fatal(err)
	}
	// 验证旧令牌 aud
	oc, err := f.jwt.ParseTyped(jwt.TokenAccess, pair.Access)
	if err != nil {
		t.Fatal(err)
	}
	if len(oc.Audience) != 1 || oc.Audience[0] != "client-x" {
		t.Fatalf("旧令牌 aud = %v, want [client-x]", oc.Audience)
	}

	newPair, nu, err := f.RotateRefresh(context.Background(), repo, pair.Refresh, SessionMeta{IP: "1.2.3.4"})
	if err != nil {
		t.Fatal(err)
	}
	nc, err := f.jwt.ParseTyped(jwt.TokenAccess, newPair.Access)
	if err != nil {
		t.Fatal(err)
	}
	if len(nc.Audience) != 1 || nc.Audience[0] != "client-x" {
		t.Fatalf("轮换后 aud = %v, want [client-x]（轮换不丢受众 #204）", nc.Audience)
	}
	if nu.Audience[0] != "client-x" {
		t.Fatalf("返回的 User.Audience = %v, want [client-x]", nu.Audience)
	}
	// Claims 继承（既有行为回归）
	if nc.Extra["team"] != "infra" {
		t.Fatalf("轮换后 Claims 应继承, team = %v", nc.Extra["team"])
	}
	// 会话仍在 reg（IssuePair 登记）✓
	_ = reg
}

// #204 回归：旧 refresh 令牌的 aud 是运行期内容（HS256 同密钥任一签发方都可
// 造 aud:"" / ["","svc"]），RotateRefresh 继承前必须过滤空串；全空不继承。
// 修复前空串直接穿透 issueTail 的 jwt.WithAudienceClaims fail-fast panic，
// 令牌内容击穿请求链。
func TestRotateRefreshEmptyAudience_204(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	ctx := context.Background()

	cases := []struct {
		name    string
		aud     any
		wantAud []string
	}{
		{"aud 为空串", "", nil},
		{"aud 数组含空串", []any{"", "svc-a"}, []string{"svc-a"}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f, _, reg, clk := newTestFlow(t)
			repo := &fakeRepo{user: &User{ID: "u1"}}

			jti := fmt.Sprintf("rjti-aud-%d", i)
			now := time.Now()
			tok := gojwt.NewWithClaims(gojwt.SigningMethodHS256, gojwt.MapClaims{
				"sub":        "u1",
				"iat":        now.Unix(),
				"exp":        now.Add(time.Hour).Unix(),
				"jti":        jti,
				"token_type": string(jwt.TokenRefresh),
				"aud":        tc.aud,
			})
			tok.Header = map[string]any{"alg": "HS256"}
			refresh, err := tok.SignedString(secret)
			if err != nil {
				t.Fatalf("SignedString() error = %v", err)
			}

			sess := authz.Session{
				ID:          fmt.Sprintf("sess-aud-%d", i),
				UserID:      "u1",
				AccessJTI:   fmt.Sprintf("ajti-aud-%d", i),
				RefreshJTI:  jti,
				AccessHash:  authz.TokenHash("old-access"),
				RefreshHash: authz.TokenHash(refresh),
				LoginAt:     clk.Now(),
			}
			if err := reg.Register(ctx, sess, time.Hour); err != nil {
				t.Fatalf("Register() error = %v", err)
			}

			var (
				pair *TokenPair
				u    *User
			)
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Fatalf("RotateRefresh panicked: %v（空 aud 不得击穿请求链）", r)
					}
				}()
				pair, u, err = f.RotateRefresh(ctx, repo, refresh, SessionMeta{})
			}()
			if err != nil {
				t.Fatalf("RotateRefresh() error = %v", err)
			}
			if len(u.Audience) != len(tc.wantAud) {
				t.Fatalf("返回 User.Audience = %v, want %v", u.Audience, tc.wantAud)
			}
			for j, want := range tc.wantAud {
				if u.Audience[j] != want {
					t.Fatalf("返回 User.Audience = %v, want %v", u.Audience, tc.wantAud)
				}
			}
			claims, err := f.jwt.ParseTyped(jwt.TokenAccess, pair.Access)
			if err != nil {
				t.Fatalf("ParseTyped(new access) error = %v", err)
			}
			if len(claims.Audience) != len(tc.wantAud) {
				t.Fatalf("新 access aud = %v, want %v", claims.Audience, tc.wantAud)
			}
			for j, want := range tc.wantAud {
				if claims.Audience[j] != want {
					t.Fatalf("新 access aud = %v, want %v", claims.Audience, tc.wantAud)
				}
			}
		})
	}
}
