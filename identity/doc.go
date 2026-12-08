// Package identity 提供协议中立的**身份契约**原语（#269，2026-11-28 治理审计
// §4.1）：Subject（身份）/ RequestInfo（路由信息）/ Authorizer（鉴权钩子）/
// TokenVerifier（凭证校验），全部签名零框架依赖——不出现任何 HTTP 框架类型
// （hertz RequestContext / kitex middleware 等均不得 import）。
//
// # 为什么要这个包（治理审计 §4.1）
//
// oekit/middleware 的同名三件套（mw.Subject/mw.Authorizer/mw.TokenVerifier）
// 签名绑定 hertz *app.RequestContext，authx（身份提供方仓）无法实现它们，
// 两条身份栈没有共享契约——业务用 authx/jwt+authz 校验完身份，还要手写一段
// Claims→mw.Subject 的搬运代码才能接进 BearerTokenAuth/SmartAuth。本包把
// 「必须单点」的身份协议形状收进身份提供方仓：authx 生态内的实现（Flow 校验
// 面、casbin 鉴权后端等）面向本包编程，middleware 经薄适配器（mw 包
// NewAuthxAuthorizer/NewAuthxTokenVerifier）接入——协议中立形状单点在
// authx，RequestContext 摘取壳单点在 middleware。
//
// # 身份与传输面分离
//
// mw.Subject 把 Method/Path（路由信息）混在身份结构里；本包把它们拆开：
//
//   - Subject：UserID/Roles/Claims——「谁在请求」，纯身份；
//   - RequestInfo：Method/Path——「请求打向哪里」，路由信息。
//
// Authorizer/TokenVerifier 的签名显式携带 RequestInfo：path-pattern 路由的
// casbin 形态鉴权后端有据可依，而身份结构不再被传输数据污染（mw.Subject 的
// Method/Path 由中间件按请求回填，本包 Subject 无此约定）。
//
// # 错误分型契约
//
//   - ErrInvalidToken：凭证无效 → 接入侧 401；
//   - ErrForbidden：凭证有效但主体无权使用它 → 接入侧 403；
//   - 其余 error：校验后端故障（DB/IdP 不可用等）→ 接入侧 500。
//
// 哨兵经 fmt.Errorf("...: %w", identity.ErrInvalidToken) 包装后仍被识别。
// oekit/middleware 的 mw.ErrInvalidToken/mw.ErrForbidden 是本包哨兵的同值
// 别名——authx 实现返回本包哨兵，middleware 侧 errors.Is 直接命中，两条
// 身份栈的错误语义零翻译打通。
//
// # 下游接入形态
//
// middleware 侧（mw 薄适配壳，形状见其 doc）：
//
//	h.Use(mw.BearerTokenAuth(
//	    mw.WithAuthxTokenVerifier(myVerifier),  // 实现 identity.TokenVerifier
//	    mw.WithAuthxAuthorizer(myRBAC),         // 实现 identity.Authorizer
//	))
//
// 非 hertz 接入方直接面向本包实现接口；闭包注入形态用 AuthorizerFunc /
// TokenVerifierFunc。
// 生命周期: Experimental
package identity
