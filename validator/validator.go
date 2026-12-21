package validator

import (
	"reflect"
	"sync/atomic"
)

// Validator 是参数验证接口。
type Validator interface {
	// Validate 验证结构体（基于 struct tag）。
	//
	// 契约：panic 不出网（#115）——上游引擎对「tag 与字段 Kind 不匹配」等非法
	// 组合的 panic 由门面就地转 error，实现方不得把 panic 透传给调用方。
	Validate(obj any) error

	// ValidateVar 验证单个变量。
	//
	// 契约：panic 不出网（#115），同 Validate。
	ValidateVar(field any, tag string) error

	// ValidateVarNamed 验证单个变量，错误消息与结构化错误里带上 fieldName。
	//
	// 契约：panic 不出网（#115），同 Validate；fieldName 为空时实现回退兜底
	// 主语（"value"），不得产生空键。
	ValidateVarNamed(field any, fieldName string, tag string) error

	// RegisterValidation 注册自定义验证规则。
	//
	// fn 为 nil 时返回 ErrNilValidationFunc（#94）；受限 tag（上游保留名/受限
	// 字符）转为 error 返回而非 panic；规则自身 panic 在校验期就地隔离为
	// 「该规则校验失败」+ ERROR 日志。
	RegisterValidation(tag string, fn Func) error

	// RegisterTranslation 注册验证错误的翻译。
	RegisterTranslation(locale, tag, msg string) error
}

// Func 是自定义验证函数。
type Func func(val any) bool

// 全局默认验证器，使用 atomic.Pointer 保护并发安全。
//
// 存储为 *Validator（指针指向接口变量），调用方读写都通过接口边界。
var defaultValidator atomic.Pointer[Validator]

func init() {
	var v Validator = New()
	defaultValidator.Store(&v)
}

// SetDefault 设置全局默认验证器。
//
// v 为 nil 时**直接 panic**（#150：nil 判定含 typed-nil，如
// SetDefault((*PlaygroundValidator)(nil))——只判 v == nil 会放行接口里带着
// 具体类型与 nil 指针的值，故障从构造期推迟到每一次 Validate 调用）：存进去
// 之后，Default() 会返回坏接口，后续每一次 Default().Validate(obj) 都是空指针
// 崩溃——崩在调用方、栈里只看得到「validator.Default().Validate」这一行，
// 完全看不出是这里存了个 nil。快速失败比静默埋雷好。
func SetDefault(v Validator) {
	if isNilValidator(v) {
		panic("validator: SetDefault(nil) —— 默认验证器不能为 nil（typed-nil 同拒：构造期 fail-fast 不落空，#150）")
	}
	defaultValidator.Store(&v)
}

// Default 获取全局默认验证器。
//
// 兜底：atomic 指针为空或存的是 nil（含 typed-nil，#150 两处判据同口径收敛）
// 时返回一个可用的默认验证器，而不是在解引用处空指针崩溃。
func Default() Validator {
	p := defaultValidator.Load()
	if p == nil || isNilValidator(*p) {
		return New()
	}
	return *p
}

// isNilValidator 判定 v 是否为 nil（含 typed-nil，#150）：无类型 nil 直接判等；
// 指针/映射/切片/通道/函数等可 nil 类型用反射 IsNil 判定——
// var pv *PlaygroundValidator; SetDefault(pv) 这类 typed-nil 若只判 v == nil
// 会绕过守卫（接口非空），构造期 fail-fast 落空。
func isNilValidator(v Validator) bool {
	if v == nil {
		return true
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer,
		reflect.Slice, reflect.UnsafePointer:
		return rv.IsNil()
	default:
		return false
	}
}

// Validate 验证结构体。
func Validate(obj any) error {
	return Default().Validate(obj)
}

// ValidateVar 验证单个变量。
//
// 底层校验器在单变量路径上给不出字段名 ⇒ 错误消息里的主语是兜底的
// "value"。需要真实字段名（逐字段校验请求参数时）请用 ValidateVarNamed。
func ValidateVar(field any, tag string) error {
	return Default().ValidateVar(field, tag)
}

// ValidateVarNamed 验证单个变量并带上字段名。
//
// 错误消息的主语与 ValidationError.Map() 的键都用 fieldName——
// 单变量校验最常见的用法需要知道是**哪个**字段没过。fieldName 为空时
// 由实现回退兜底主语 "value"（不产生空键）。
func ValidateVarNamed(field any, fieldName string, tag string) error {
	return Default().ValidateVarNamed(field, fieldName, tag)
}

// RegisterValidation 注册自定义验证规则。
// ⚠️ 必须在 init 阶段（任何 Struct 校验开始前）调用：底层
// go-playground/validator 的注册写内部 map 与校验读并发不安全，
// 运行期（流量中）注册会构成数据竞争。
func RegisterValidation(tag string, fn Func) error {
	return Default().RegisterValidation(tag, fn)
}

// RegisterTranslation 注册验证错误的翻译。
func RegisterTranslation(locale, tag, msg string) error {
	return Default().RegisterTranslation(locale, tag, msg)
}
