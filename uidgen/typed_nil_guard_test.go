package uidgen

import (
	"bytes"
	"io"
	"os"
	"testing"
)

// TestRandomHexFrom_TypedNilReaderPanics #412：显式随机源变体的「nil reader
// 视为非法入参 panic」守卫必须覆盖 typed-nil——此前裸 r == nil 只挡无类型
// nil，(*bytes.Reader)(nil) 放行后 panic 漂移到 io.ReadFull 读取点（runtime
// nil pointer dereference，不再是入口受控 panic），(*os.File)(nil) 更是
// 懒报「随机源读取失败: invalid argument」。
func TestRandomHexFrom_TypedNilReaderPanics(t *testing.T) {
	const want = "uidgen: RandomHexFrom 随机源 reader 为 nil"

	// 对照：无类型 nil 与合法 reader 行为不变。
	assertPanicContains(t, "RandomHexFrom(nil)", want, func() { _, _ = RandomHexFrom(nil, 16) })
	if s, err := RandomHexFrom(bytes.NewReader(make([]byte, 16)), 16); err != nil || len(s) != 32 {
		t.Fatalf("合法 reader 对照回归：len=%d err=%v", len(s), err)
	}

	var typedNilBytes *bytes.Reader
	var typedNilFile *os.File
	cases := map[string]io.Reader{
		"(*bytes.Reader)(nil)": typedNilBytes,
		"(*os.File)(nil)":      typedNilFile,
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			assertPanicContains(t, "RandomHexFrom "+name, want, func() { _, _ = RandomHexFrom(r, 16) })
		})
	}
}

// TestRandomStringFrom_TypedNilReaderPanics #412：RandomStringFrom 同款入口
// 守卫（此前 typed-nil 放行后 panic 落在拒绝采样回调深处 / 懒报读取失败）。
func TestRandomStringFrom_TypedNilReaderPanics(t *testing.T) {
	const want = "uidgen: RandomStringFrom 随机源 reader 为 nil"

	// 对照：无类型 nil 与合法 reader 行为不变。
	assertPanicContains(t, "RandomStringFrom(nil)", want, func() { _, _ = RandomStringFrom(nil, "abc", 8) })
	if s, err := RandomStringFrom(bytes.NewReader(make([]byte, 64)), "abc", 8); err != nil || len(s) != 8 {
		t.Fatalf("合法 reader 对照回归：len=%d err=%v", len(s), err)
	}

	var typedNilBytes *bytes.Reader
	var typedNilFile *os.File
	cases := map[string]io.Reader{
		"(*bytes.Reader)(nil)": typedNilBytes,
		"(*os.File)(nil)":      typedNilFile,
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			assertPanicContains(t, "RandomStringFrom "+name, want, func() { _, _ = RandomStringFrom(r, "abc", 8) })
		})
	}
}
