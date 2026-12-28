package validator

import (
	"strings"
	"testing"
)

type path395Profile struct {
	Email string `json:"email" validate:"omitempty,email"`
}

type path395User struct {
	Email string `json:"email" validate:"omitempty,email"`
}

type path395Req struct {
	User    path395User    `json:"user"`
	Profile path395Profile `json:"profile"`
	Tags    []string       `json:"tags" validate:"omitempty,dive,alphanum"`
}

// TestValidate_NestedFieldPathsKept 回归 authx#395：结构化错误面必须保留
// 字段路径（Namespace 优先）——嵌套/切片形态中同名叶字段不能互相静默覆盖，
// Len() 与 len(Map()) 恒一致，字段路径（含切片下标）可辨。
func TestValidate_NestedFieldPathsKept(t *testing.T) {
	r := path395Req{
		User:    path395User{Email: "not-an-email"},
		Profile: path395Profile{Email: "bad email two"},
		Tags:    []string{"ok", "bad tag!"},
	}
	err := Validate(r)
	if err == nil {
		t.Fatal("期望校验失败")
	}
	ve, ok := AsValidationError(err)
	if !ok {
		t.Fatalf("期望 *ValidationError，实得 %T", err)
	}

	fields := map[string]string{}
	for _, fe := range ve.Errors() {
		fields[fe.Field] = fe.Message
	}
	if _, ok := fields["user.email"]; !ok {
		t.Errorf("字段路径 user.email 缺失（字段名丢失路径），got fields=%v", fields)
	}
	if _, ok := fields["profile.email"]; !ok {
		t.Errorf("字段路径 profile.email 缺失（被 user.email 覆盖），got fields=%v", fields)
	}
	slicePath := ""
	for f := range fields {
		if strings.HasPrefix(f, "tags[") {
			slicePath = f
		}
	}
	if want := "tags[1]"; slicePath != want {
		t.Errorf("切片元素字段路径 = %q，期望 %q（下标必须保留）", slicePath, want)
	}

	m := ve.Map()
	if len(m) != ve.Len() {
		t.Fatalf("len(Map()) = %d != Len() = %d（同名叶字段静默覆盖）: %v", len(m), ve.Len(), m)
	}
	if m["user.email"] == "" || m["profile.email"] == "" || m["tags[1]"] == "" {
		t.Errorf("Map() 缺少路径键: %v", m)
	}
}

// TestValidationError_MapDisambiguatesDuplicatePaths 回归 authx#395：同字段
// 路径出现多条错误时 Map() 不静默覆盖——首条保留原键、后续追加 #2/#3 序号，
// 保证 len(Map()) == Len()。
func TestValidationError_MapDisambiguatesDuplicatePaths(t *testing.T) {
	ve := NewFieldValidationError([]FieldError{
		{Field: "email", Message: "email is required"},
		{Field: "email", Message: "email must be a valid email address"},
		{Field: "name", Message: "name is required"},
	})
	m := ve.Map()
	if len(m) != ve.Len() {
		t.Fatalf("len(Map()) = %d != Len() = %d（同键静默覆盖）: %v", len(m), ve.Len(), m)
	}
	if m["email"] != "email is required" {
		t.Errorf("Map()[email] = %q，期望首条消息保留", m["email"])
	}
	if m["email#2"] != "email must be a valid email address" {
		t.Errorf("Map()[email#2] = %q，期望后续错误追加序号键", m["email#2"])
	}
	if m["name"] != "name is required" {
		t.Errorf("Map()[name] = %q", m["name"])
	}
}
