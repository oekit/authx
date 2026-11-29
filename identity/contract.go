package identity

import "context"

// Subject 是协议中立的认证主体（#269，治理审计 §4.1）：「谁在请求」的最小
// 身份快照。签名零框架依赖——任何 HTTP/RPC 框架（hertz/kitex 等）都可以经
// 薄适配器把本结构喂给自己的鉴权层（mw.Subject 的中立投影：UserID/Roles/
// Claims 三字段语义一致；mw 侧的 Method/Path 属传输面，走 RequestInfo 通道，
// 不在本结构——身份不携带路由数据，路由信息按请求回填属中间件职责）。
type Subject struct {
	// UserID 用户唯一标识（签发侧为 jwt sub / 网关注入 UID；匿名/纯凭证
	// 形态可为空——「持有共享密钥」不等于「已识别用户」）。
	UserID string
	// Roles 角色集（RBAC 入口：casbin Enforce(sub, obj, act) 的 subject 维度；
	// 与 authx/auth.User.Roles、jwt rolesClaim 同一口径的读取面投影）。
	Roles []string
	// Claims 透传上游认证结果（JWT claims / 网关身份头 / IdP introspect 响应），
	// 业务侧自取 scope/tenant/username 等自定义字段；可为 nil。
	Claims map[string]any
}

// RequestInfo 是 Authorizer/TokenVerifier 需要的路由信息投影（协议中立）：
// 「请求打向哪里」。字段取自请求行（method 与 path 原文），命名与 net/http
// 惯例对齐——不引入任何框架类型，网关/HTTP/RPC 适配器各自从自己的传输对象
// 摘取后传入。
type RequestInfo struct {
	// Method HTTP 方法（GET/POST/...；RPC 适配器可映射为语义等价的方法名）。
	Method string
	// Path 请求路径（path-pattern 路由的匹配键；casbin obj 维度）。
	Path string
}

// Authorizer 是协议中立的鉴权钩子（#269）：token 验证通过后调起，回答
// 「该主体能否访问该路由」。
//
// 返回值契约（与 mw.Authorizer 同口径）：
//   - (true, nil)：放行；
//   - (false, nil)：业务拒绝 → 接入侧 403；
//   - (false, err)：鉴权后端故障（casbin/DB 不可用等）→ 接入侧 500
//     （不把基础设施故障伪装成业务拒绝）。
//
// 实现示例（casbin 形态，框架无关——hertz 接入经 mw.NewAuthxAuthorizer 适配）：
//
//	type casbinAuth struct{ e *casbin.Enforcer }
//	func (c *casbinAuth) Authorize(ctx context.Context, sub identity.Subject, req identity.RequestInfo) (bool, error) {
//	    return c.e.Enforce(sub.UserID, req.Path, req.Method)
//	}
type Authorizer interface {
	Authorize(ctx context.Context, sub Subject, req RequestInfo) (bool, error)
}

// TokenVerifier 是协议中立的凭证校验契约（#269）：token 进、认证主体出。
// 静态预共享 token 是它的退化实现；动态凭证（API key 查库比对 / JWT 验签 /
// 外部 IdP introspect / mTLS 指纹）面向本接口实现，由接入侧适配器
// （mw.NewAuthxTokenVerifier 等）接进各自框架的认证中间件——不再各自手搓
// 401/403/500 出口。
//
// req 是请求路由信息的协议中立投影（路径级 token 绑定等场景用）；需要更深的
// 传输细节（mTLS 对端证书、转发头）时由接入侧适配器在包装层消化，本契约不
// 承载框架类型。
//
// 返回值与错误分型（与 mw.TokenVerifier 同口径）：
//   - (Subject, nil)：校验通过，Subject 即认证主体（UserID/Roles/Claims）；
//   - (_, ErrInvalidToken)：凭证无效 → 401（可 %w 包装携带细节）；
//   - (_, ErrForbidden)：凭证有效但主体无权使用它 → 403；
//   - (_, 其他 error)：校验后端故障 → 500（不伪装成 401 触发客户端无意义
//     重试/轮换凭据）。
//
// 已校验身份不得被传输面数据二次改写：接入侧（如 BearerTokenAuth）以本接口
// 返回的 Subject 为主体唯一来源。
type TokenVerifier interface {
	Verify(ctx context.Context, req RequestInfo, token string) (Subject, error)
}

// AuthorizerFunc 把普通函数适配成 Authorizer（闭包注入形态，mw.TokenVerifierFunc
// 同款）：
//
//	mw.NewAuthxAuthorizer(identity.AuthorizerFunc(
//	    func(ctx context.Context, sub identity.Subject, req identity.RequestInfo) (bool, error) {
//	        return enforcer.Enforce(sub.UserID, req.Path, req.Method)
//	    },
//	))
type AuthorizerFunc func(ctx context.Context, sub Subject, req RequestInfo) (bool, error)

// Authorize 实现 Authorizer。
func (f AuthorizerFunc) Authorize(ctx context.Context, sub Subject, req RequestInfo) (bool, error) {
	return f(ctx, sub, req)
}

// AuthorizerFunc/TokenVerifierFunc 的接口满足性编译断言。
var (
	_ Authorizer     = AuthorizerFunc(nil)
	_ TokenVerifier  = TokenVerifierFunc(nil)
)

// TokenVerifierFunc 把普通函数适配成 TokenVerifier（闭包注入形态）：
//
//	mw.NewAuthxTokenVerifier(identity.TokenVerifierFunc(
//	    func(ctx context.Context, req identity.RequestInfo, token string) (identity.Subject, error) {
//	        return lookupAPIKey(ctx, token) // 业务：查库比对/验签
//	    },
//	))
type TokenVerifierFunc func(ctx context.Context, req RequestInfo, token string) (Subject, error)

// Verify 实现 TokenVerifier。
func (f TokenVerifierFunc) Verify(ctx context.Context, req RequestInfo, token string) (Subject, error) {
	return f(ctx, req, token)
}
