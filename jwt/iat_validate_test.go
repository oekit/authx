package jwt

import (
	"errors"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// TestParseSymmetric_FutureIssuedAtRejected 回归 authx#396：解析侧缺省校验
// iat（挂 gojwt.WithIssuedAt）——future-iat 超出 leeway 的令牌必须拒绝，
// 不得放行后穿透以 iat 为锚点的用户级吊销（fail-open）。
func TestParseSymmetric_FutureIssuedAtRejected(t *testing.T) {
	secret := testHS256Secret(t)
	s := newTestSigner(t)
	future := time.Now().Add(10 * 365 * 24 * time.Hour)
	tok, err := s.Sign(WithIssuedAt(future), WithTTL(365*24*time.Hour))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if _, err := ParseSymmetric(tok, secret); err == nil {
		t.Fatal("future-iat 令牌应被解析期拒绝（实际放行，用户级吊销被穿透）")
	} else {
		if !errors.Is(err, ErrInvalidToken) {
			t.Errorf("err 应 Is ErrInvalidToken，got %v", err)
		}
		if !errors.Is(err, gojwt.ErrTokenUsedBeforeIssued) {
			t.Errorf("错误链应 Is to gojwt.ErrTokenUsedBeforeIssued，got %v", err)
		}
	}
}

// TestParse_FutureIssuedAtRejected RS256 入口同口径（newParser 共享）。
func TestParse_FutureIssuedAtRejected(t *testing.T) {
	kp, err := GenerateKeyPair(2048)
	if err != nil {
		t.Fatalf("GenerateKeyPair() error = %v", err)
	}
	future := time.Now().Add(10 * 365 * 24 * time.Hour)
	tok, err := Sign(kp, WithIssuedAt(future), WithTTL(365*24*time.Hour))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if _, err := Parse(tok, kp.Public); err == nil {
		t.Fatal("RS256 future-iat 令牌应被解析期拒绝")
	} else if !errors.Is(err, gojwt.ErrTokenUsedBeforeIssued) {
		t.Errorf("错误链应 Is to gojwt.ErrTokenUsedBeforeIssued，got %v", err)
	}
}

// TestParse_IatLeewayBoundary 钉住 iat 校验吃既有 leeway：刚签发（iat 轻微
// 超前，在 30s leeway 内）仍放行；WithLeeway(0) 严格零容忍下超前 iat 拒绝。
func TestParse_IatLeewayBoundary(t *testing.T) {
	secret := testHS256Secret(t)
	s := newTestSigner(t)

	slightly := time.Now().Add(5 * time.Second)
	tok, err := s.Sign(WithIssuedAt(slightly), WithTTL(time.Hour))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if _, err := ParseSymmetric(tok, secret); err != nil {
		t.Fatalf("leeway 内（iat=now+5s）的令牌应放行，got %v", err)
	}

	future := time.Now().Add(time.Hour)
	tok2, err := s.Sign(WithIssuedAt(future), WithTTL(24*time.Hour))
	if err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if _, err := ParseSymmetric(tok2, secret, WithLeeway(0)); err == nil {
		t.Fatal("WithLeeway(0) 下 iat=now+1h 的令牌应拒绝")
	} else if !errors.Is(err, gojwt.ErrTokenUsedBeforeIssued) {
		t.Errorf("错误链应 Is to gojwt.ErrTokenUsedBeforeIssued，got %v", err)
	}
}

// TestParse_MissingIatAllowed 护栏：缺 iat 声明的令牌仍放行（上游
// WithIssuedAt 对缺失 iat 是 required=false）——默认开启 iat 校验只拒绝未来
// iat，不破坏外部签发方不带 iat 的存量令牌。
func TestParse_MissingIatAllowed(t *testing.T) {
	secret := testHS256Secret(t)
	raw := gojwt.NewWithClaims(gojwt.SigningMethodHS256, gojwt.MapClaims{
		"sub": "u1",
		"exp": time.Now().Add(time.Hour).Unix(),
	})
	tok, err := raw.SignedString(secret)
	if err != nil {
		t.Fatalf("SignedString() error = %v", err)
	}
	if _, err := ParseSymmetric(tok, secret); err != nil {
		t.Fatalf("缺 iat 声明的令牌应放行（required=false），got %v", err)
	}
}
