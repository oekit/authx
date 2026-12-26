package jwt

import (
	"errors"
	"strings"
	"testing"
	"time"

	gojwt "github.com/golang-jwt/jwt/v5"
)

// TestParseTypeInvalidAudienceFailClosed #383 回归：claimsFromMap 的 aud 收集
// 与 iss/sub/jti（#67）同口径 fail-closed——RFC 7519 §4.1.3 要求 aud 是
// string 或 array of string；数组含非 string 元素、map、数值、null 等类型异常
// 一律返回 ErrInvalidToken，不再静默丢元素（[svc-a,123]→[svc-a]）或归零
// （map→[]）。缺失 aud 与合法 string/字符串数组形态保持原有行为。
func TestParseTypeInvalidAudienceFailClosed(t *testing.T) {
	kp := newTestKeyPair(t)

	// 合法形态（回归）：string 单受众、array of string、空串、缺失。
	valid := []struct {
		name string
		aud  any
		want []string
	}{
		{"字符串单受众", "svc-a", []string{"svc-a"}},
		{"字符串数组", []any{"svc-a", "svc-b"}, []string{"svc-a", "svc-b"}},
		{"空串受众（#148 兼容）", "", []string{""}},
		{"空数组", []any{}, nil},
	}
	for _, tc := range valid {
		claims := gojwt.MapClaims{"sub": "u1", "aud": tc.aud}
		c, err := Parse(rawClaimsToken(t, kp, claims), kp.Public)
		if err != nil {
			t.Fatalf("[%s] Parse() error = %v, want nil", tc.name, err)
		}
		if len(c.Audience) != len(tc.want) {
			t.Fatalf("[%s] Audience = %v, want %v", tc.name, c.Audience, tc.want)
		}
		for i, w := range tc.want {
			if c.Audience[i] != w {
				t.Fatalf("[%s] Audience = %v, want %v", tc.name, c.Audience, tc.want)
			}
		}
	}
	if _, err := Parse(rawClaimsToken(t, kp, gojwt.MapClaims{"sub": "u1"}), kp.Public); err != nil {
		t.Fatalf("缺失 aud 必须维持零值不报错: %v", err)
	}

	// 类型异常形态：必须拒绝且错误链可判 ErrInvalidToken、文案点名 aud。
	invalid := []struct {
		name string
		aud  any
	}{
		{"数组含非字符串元素", []any{"svc-a", 123}},
		{"map 形态", map[string]any{"victim": "x"}},
		{"数值形态", 123},
		{"布尔形态", true},
		{"null 形态", nil},
	}
	for _, tc := range invalid {
		_, err := Parse(rawClaimsToken(t, kp, gojwt.MapClaims{"sub": "u1", "aud": tc.aud}), kp.Public)
		if err == nil {
			t.Fatalf("[%s] 类型异常 aud 必须拒绝（#383），实际放行", tc.name)
		}
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("[%s] 错误链必须可判 ErrInvalidToken, got %v", tc.name, err)
		}
		if !strings.Contains(err.Error(), "aud") || !strings.Contains(err.Error(), "类型异常") {
			t.Fatalf("[%s] 错误文案应点名声明 aud 类型异常, got %v", tc.name, err)
		}
	}

	// HS256 形态共享同一 claimsFromMap 口径：同样拒绝。
	secret := testHS256Secret(t)
	now := time.Now()
	badSym := craftHS256Token(t, secret, gojwt.MapClaims{
		"sub": "u1", "aud": []any{"svc-a", 123},
		"iat": now.Unix(), "exp": now.Add(time.Hour).Unix(),
	})
	if _, err := ParseSymmetric(badSym, secret); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("ParseSymmetric(类型异常 aud) err = %v, want ErrInvalidToken", err)
	}
}
