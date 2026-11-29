package identity

import "errors"

// ErrInvalidToken 表示凭证无效（接入侧 401）。TokenVerifier 实现返回它（含
// 经 fmt.Errorf("...: %w", identity.ErrInvalidToken) 包装）时，接入侧认证
// 中间件按「凭证无效」语义拒绝（mw.BearerTokenAuth 归 401，与静态 token
// 不匹配同语义）。
//
// oekit/middleware 的 mw.ErrInvalidToken 是本哨兵的同值别名——authx 实现
// 返回本哨兵，mw 侧 errors.Is 直接命中，两条身份栈的错误语义零翻译。
var ErrInvalidToken = errors.New("identity: invalid token")

// ErrForbidden 表示凭证本身有效、但该主体无权使用它（接入侧 403）。
// TokenVerifier 实现用它在校验阶段直接表达「已识别身份但拒绝接入」，与
// Authorizer 的 403 语义一致；mw.ErrForbidden 是本哨兵的同值别名。
var ErrForbidden = errors.New("identity: forbidden")
