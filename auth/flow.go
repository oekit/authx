package auth

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/oekit/authx/authz"
	"github.com/oekit/authx/jwt"
	"github.com/oekit/authx/uidgen"
	"github.com/oekit/logx"
	bizerrors "github.com/oekit/pkg/errors"
)

// log 是本包的懒解析日志器（SDK/基础包规范：Delegating，禁止 Default()）。
var log = logx.Delegating("authx/auth")

// User 是认证流的最小用户快照：登录方备好（IssuePair 消费），轮换期由
// UserRepo 重新拉取（角色变更随轮换生效）。
type User struct {
	// ID 用户标识（签发为 sub）。
	ID string
	// Roles 角色集（注入 rolesClaim 声明；空集不注入）。
	Roles []string
	// Claims 业务会话声明（随令牌签发并随轮换继承——jwt 业务声明口径）。
	// 不得占用 rolesClaim 键（Roles 是角色的唯一入口）与 jwt 保留声明
	// （iss/sub/aud/exp/nbf/iat/jti/token_type，#71 注入面防护在 jwt 层）。
	Claims map[string]any
	// Audience 受众集（#204：issueTail 翻译成 jwt.WithAudienceClaims——
	// OAuth 场景即 client_id，标准 aud 声明对接生态工具而非私有 cid）。
	// 非保留字段：与 Claims map 的注入面防护不冲突（Claims 仍禁占 aud 键），
	// 本字段是 Flow 的结构化 aud 通道。RotateRefresh 时旧令牌的 aud 自动
	// 继承到新令牌（轮换不丢受众）。
	Audience []string
}

// SessionMeta 是会话登记的登录上下文（设备/网络维度，管理端枚举与审计用）。
// 收拢成结构体而非位置参数（ip, ua string）：字段随审计需求增长时签名不漂
// （#120 的漂移教训在 API 形状上同样适用）。
type SessionMeta struct {
	// IP 登录来源 IP（可空）。
	IP string
	// Device 设备标识（可空；同账号多端登录的辨识键）。
	Device string
	// UA 登录客户端 UA（可空）。
	UA string
}

// UserRepo 是用户仓储适配面（#120）：下游只留本接口的实现，编排语义单点在
// 库层。
type UserRepo interface {
	// GetByID 拉取用户快照。错误分型契约（#120 不变式）：查无此人必须返回
	// ErrUserNotFound（Flow 归 401，不泄露存在性）；其余错误原样上抛（归
	// 500）。返回 (nil, nil) 视为违约（归 500）。
	GetByID(ctx context.Context, id string) (*User, error)
	// RoleIDs 拉取角色集（轮换期单独拉——角色变更随轮换生效）。出错原样
	// 上抛（归 500）。
	RoleIDs(ctx context.Context, id string) ([]string, error)
	// TouchLogin 登录活跃度回写。**尽力而为**（#120 不变式）：失败不阻断
	// 轮换，Flow 只记日志。
	TouchLogin(ctx context.Context, id string) error
}

// TokenPair 是签发产物：双令牌 + 已登记的会话快照。
type TokenPair struct {
	// Access access 令牌（短 ttl，面向资源请求）。
	Access string
	// Refresh refresh 令牌（长 ttl，只用于换发新令牌对）。
	Refresh string
	// Session 已登记的会话（ID/哈希/登录时刻——登记失败则整个签发失败）。
	Session authz.Session
}

// Flow 是认证流编排器：把签发尾段（IssuePair）、refresh 轮换（RotateRefresh）、
// 登出撤销（Logout）、改密吊销钩子（RevokeUser）集中在库层。构造后零可变
// 状态，可并发使用。
type Flow struct {
	jwt        *jwt.Manager
	sessions   authz.SessionRegistry
	revoker    authz.Revoker
	ttlAccess  time.Duration
	ttlRefresh time.Duration
	rolesClaim string
	signOpts   []jwt.SignOption
	// accessSignOpts/refreshSignOpts 分型选项通道（WithAccessSignOptions/
	// WithRefreshSignOptions）：只进一侧令牌（经 jwt.WithAccessOnly/
	// WithRefreshOnly 下沉到 Manager 成对签发），与 signOpts 共享通道叠加。
	accessSignOpts  []jwt.SignOption
	refreshSignOpts []jwt.SignOption
	parseOpts       []jwt.ParseOption
	now             func() time.Time
}

// FlowOption 是 NewFlow 的函数选项。
type FlowOption func(*Flow)

// WithTTL 配置双令牌寿命（必须显式配置为正——配置零值透传签出永不过期令牌
// 是最危险的缺省，jwt #65 同款纪律，NewFlow 以 error 表达）。ttlRefresh 必须
// ≥ ttlAccess：会话登记/拉黑 TTL 以 refresh 寿命为两令牌寿命的上界，短于
// access 会让强踢漏拉黑尚能活的 access。
func WithTTL(access, refresh time.Duration) FlowOption {
	return func(f *Flow) {
		f.ttlAccess = access
		f.ttlRefresh = refresh
	}
}

// WithRolesClaim 配置角色声明键（空串回退默认 "roles"）。
func WithRolesClaim(key string) FlowOption {
	return func(f *Flow) {
		if key != "" {
			f.rolesClaim = key
		}
	}
}

// WithClock 注入 Flow 时钟（会话 LoginAt；缺省 time.Now）。f 为 nil 按仓规
// Option 总则②显式回退默认时钟（不把 nil 存进实例），与 pkg/cache/pkg/webhook
// 的 WithClock(nil) 口径统一（#538）。签发时钟（iat/exp）经 WithSignOptions
// 传 jwt.WithNow/WithIssuedAt。
//
// 行为变更（#538）：此前 WithClock(nil) 在构造期 panic，现按默认时钟正常构造。
func WithClock(f func() time.Time) FlowOption {
	return func(fl *Flow) {
		if f == nil {
			return
		}
		fl.now = f
	}
}

// WithSignOptions 配置共享签发选项（WithIssuer 钉签发者、WithAudienceClaims
// 钉受众、WithNow/WithIssuedAt 注入签发时钟等），两令牌共享。**不得**含
// WithJTI（Manager.IssuePair 的显式 jti 会盖到两枚令牌上，破坏 jti 唯一性；
// jti 由库层自动生成）。选项入参 slices.Clone 拷贝（jwt #117 同款）。
func WithSignOptions(opts ...jwt.SignOption) FlowOption {
	return func(f *Flow) {
		f.signOpts = append(slices.Clone(f.signOpts), opts...)
	}
}

// WithAccessSignOptions 配置仅作用于 access 令牌的签发选项（RFC 9068 §2.1
// typ:at+jwt header 等 access-only 面——refresh 不是 RFC 9068 令牌，不适用）。
// 与 WithSignOptions 共享通道叠加：shared 选项先、本通道后（同键 last-wins）；
// IssuePair 与 RotateRefresh 全签发路径生效。不得含 WithJTI（与 WithSignOptions
// 同款纪律——显式 jti 会盖掉库层生成值，破坏 jti 唯一性）。空参为 no-op。
func WithAccessSignOptions(opts ...jwt.SignOption) FlowOption {
	return func(f *Flow) {
		f.accessSignOpts = append(slices.Clone(f.accessSignOpts), opts...)
	}
}

// WithRefreshSignOptions 同 WithAccessSignOptions，方向相反：只作用于 refresh
// 令牌。
func WithRefreshSignOptions(opts ...jwt.SignOption) FlowOption {
	return func(f *Flow) {
		f.refreshSignOpts = append(slices.Clone(f.refreshSignOpts), opts...)
	}
}

// WithParseOptions 配置共享解析选项（WithAudience（#66 fail-closed）、
// WithExpectedIssuer（#95）、WithLeeway 等），解析/轮换/登出全路径生效。
// 选项入参 slices.Clone 拷贝。
func WithParseOptions(opts ...jwt.ParseOption) FlowOption {
	return func(f *Flow) {
		f.parseOpts = append(slices.Clone(f.parseOpts), opts...)
	}
}

// isNilInterface 判定接口值是否为 nil（含 typed-nil，#405）：无类型 nil 直接
// 判等；指针/映射/切片/通道/函数等可 nil 类型用反射 IsNil 判定——与 authz
// 同款助手及 validator #150 的 isNilValidator 同口径（包内私有，不引入跨层依赖）。
func isNilInterface(v any) bool {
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

// NewFlow 构造认证流编排器。构造期 fail-fast（jwt.NewManagerRS256 同一哲学）：
// 依赖任一缺失、TTL 未配置/非正、ttlRefresh < ttlAccess 直接报错——这些零值
// 透传到第一次签发/轮换才炸出来毫无收益。sessions/rev 的 nil 判定含
// typed-nil（#405）：(*authz.MemRegistry)(nil) / (*authz.MemRevoker)(nil) 同样
// 在构造期拒绝，不推迟到首次轮换/撤销查询懒 panic。
func NewFlow(m *jwt.Manager, sessions authz.SessionRegistry, rev authz.Revoker, opts ...FlowOption) (*Flow, error) {
	if m == nil || isNilInterface(sessions) || isNilInterface(rev) {
		return nil, bizerrors.New("auth: NewFlow 需要非 nil 的 jwt.Manager / SessionRegistry / Revoker（typed-nil 同拒，#405）")
	}
	f := &Flow{
		jwt:        m,
		sessions:   sessions,
		revoker:    rev,
		rolesClaim: "roles",
		now:        time.Now,
	}
	for _, opt := range opts {
		opt(f)
	}
	if min(f.ttlAccess, f.ttlRefresh) <= 0 {
		return nil, bizerrors.Newf("auth: 双令牌 TTL 必须显式配置为正（access=%v refresh=%v）——配置零值透传签出永不过期令牌是最危险的缺省（jwt #65 同款纪律）", f.ttlAccess, f.ttlRefresh)
	}
	if f.ttlRefresh < f.ttlAccess {
		return nil, bizerrors.Newf("auth: ttlRefresh(%v) 必须 ≥ ttlAccess(%v)——会话登记/拉黑 TTL 以 refresh 寿命为两令牌寿命的上界", f.ttlRefresh, f.ttlAccess)
	}
	return f, nil
}

// IssuePair 签发尾段（#120）：成对签发 access+refresh（authx/jwt Manager
// IssuePair，token_type 分型 + 独立 jti）并登记在线会话（设备/会话维度）。
//
// 不变式：**签发与登记一次落地**——会话登记失败时把刚签出的双令牌直接拉黑
// 再上抛（宁可失败重试，不放行一对「签了名但不可吊销」的无主令牌）。
func (f *Flow) IssuePair(ctx context.Context, u *User, meta SessionMeta) (*TokenPair, error) {
	if u == nil || u.ID == "" {
		return nil, bizerrors.New("auth: IssuePair 的用户快照必须带 ID")
	}
	return f.issueTail(ctx, u, meta)
}

// RotateRefresh refresh 轮换 + 防重放（#120 核心不变式）：
//
//  1. 分型校验旧 refresh（ParseTyped，ParseOption 透传）；
//  2. 双层撤销判定：用户级截断命中 ⇒ ErrUnauthorized（改密/风控的账号级
//     吊销，覆盖重放分型——账号级事件优先于令牌级事件）；否则 token 级黑名
//     单命中 ⇒ ErrReplayed（已换出/已登出/已强踢的 refresh 二次使用，重放
//     信号）；
//  3. 会话认领前置（GetByRefreshHash：旧 refresh 必须仍挂在活会话上）；
//  4. GetByID 错误分型（ErrUserNotFound ⇒ 401；其余 ⇒ 500），RoleIDs 重取
//     （角色变更随轮换生效）；
//  5. **原子认领旧会话**（Kick，先拉黑双 hash 后删键）：恰一个轮换胜出，
//     败方/被强踢者 ⇒ ErrReplayed——旧 refresh 单次使用不靠时序运气；
//  6. 签发新对并登记新会话（issueTail）；**并发吊销栅栏复核**（#419）：
//     撤销检查前捕获用户级吊销代数，登记成功后若代数已变（并发 RevokeUser
//     的截断点已写入并先于 KickUser 生效）⇒ 立即 Kick 新会话 + 拉黑新双
//     令牌并返回 ErrUnauthorized——覆盖「KickUser 扫表时新会话尚未登记」的
//     逃逸窗口；
//  7. TouchLogin 尽力而为（失败只记日志）。
//
// 时序拍板（与 Manager.Refresh 的差异）：**先认领后签发**——Manager.Refresh
// 的 onRotate 钩子在签发之后触发，满足不了认领闸（并发轮换会双双签发成功）；
// 认领先行的代价是「认领成功但签发失败 ⇒ 需重新登录」（fail-closed，宁可
// 重登也不留旧令牌复活窗口）。
//
// 错误链：401 类（ErrUnauthorized/ErrReplayed/jwt.ErrInvalidToken 三向
// errors.Is）；500 类原样上抛不带 ErrUnauthorized。Kick 认领败方
// （authz.ErrKickContended：首段 ID 锁被占或拉黑后重锁失败，#403）归
// ErrReplayed 时双 %w 同时透传（#331）——
// errors.Is 对 ErrReplayed（401/重放面）与 authz.ErrKickContended
// （可重试临时态分流，session.go 契约）两判据同时成立。
func (f *Flow) RotateRefresh(ctx context.Context, repo UserRepo, refresh string, meta SessionMeta) (*TokenPair, *User, error) {
	if isNilInterface(repo) {
		return nil, nil, bizerrors.New("auth: RotateRefresh 需要非 nil UserRepo（typed-nil 同拒，#411）")
	}
	claims, err := f.jwt.ParseTyped(jwt.TokenRefresh, refresh, slices.Clone(f.parseOpts)...)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	}
	if claims.Subject == "" {
		return nil, nil, fmt.Errorf("%w: refresh 缺少 sub，无法定位用户", ErrUnauthorized)
	}
	// 撤销判定（见方法契约第 2 条：用户级命中优先于 token 级，账号级事件
	// 覆盖重放分型）。
	if revoked, err := f.revoker.RevokedUser(ctx, claims.Subject, iatOf(claims)); err != nil {
		return nil, nil, bizerrors.Wrapf(err, "auth: 用户级撤销查询失败")
	} else if revoked {
		return nil, nil, fmt.Errorf("%w: 用户级撤销（改密/风控）", ErrUnauthorized)
	}
	if revoked, err := authz.RevokedToken(ctx, f.revoker, refresh); err != nil {
		return nil, nil, bizerrors.Wrapf(err, "auth: 撤销查询失败")
	} else if revoked {
		return nil, nil, fmt.Errorf("%w: 旧 refresh 已在撤销黑名单", ErrReplayed)
	}
	old, err := f.sessions.GetByRefreshHash(ctx, authz.TokenHash(refresh))
	if err != nil {
		if errors.Is(err, authz.ErrSessionNotFound) {
			// 会话不在 = 已轮换/已强踢/已登出后的二次使用，或会话自然过期——
			// 按重放拒绝（fail-closed）。
			return nil, nil, fmt.Errorf("%w: 会话不在登记表", ErrReplayed)
		}
		return nil, nil, bizerrors.Wrapf(err, "auth: 查询会话失败")
	}
	user, err := repo.GetByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return nil, nil, fmt.Errorf("%w: %w", ErrUnauthorized, err)
		}
		return nil, nil, bizerrors.Wrapf(err, "auth: 查询用户失败")
	}
	if user == nil || user.ID == "" {
		return nil, nil, bizerrors.New("auth: GetByID 违约（nil/空 ID 用户）——查无此人请返回 ErrUserNotFound")
	}
	roles, err := repo.RoleIDs(ctx, user.ID)
	if err != nil {
		return nil, nil, bizerrors.Wrapf(err, "auth: 查询角色失败")
	}

	// 用户级吊销栅栏（#419）：在撤销检查前捕获该用户的吊销代数——
	// RevokeUser 写入截断点后会递增代数（先于 KickUser 生效），Register
	// 成功后复核代数，已变则说明并发强踢发生在检查之后，须立即回滚新会话。
	revFence := currentUserRevokeFence(f.revoker, claims.Subject)

	// 原子认领旧会话（防重放拍板点，见方法契约第 5 条）。
	kicked, err := f.sessions.Kick(ctx, old.ID)
	if err != nil {
		// ErrKickContended（首段 ID 锁被并发方占用，或拉黑已落地、登记删除
		// 被并发方抢先，#403）= 认领败方：会话已被对手方整体下线或正在被
		// 并发处理，本方旧 refresh 按契约归 ErrReplayed（
		// 「败方/被强踢者 ⇒ ErrReplayed」，本方法契约第 5 条），不作为内部
		// 错误上抛（#289：竞态窗口真实可达，此前硬上抛违反契约）。双 %w 同时
		// 透传两判据（#331）：ErrReplayed 保住 401/重放面，authz.ErrKickContended
		// 保住「可重试临时态」（session.go 契约原文）的分流能力——此前只包
		// ErrReplayed，轮换路径上 errors.Is(err, ErrKickContended) 恒 false。
		if errors.Is(err, authz.ErrKickContended) {
			return nil, nil, fmt.Errorf("%w: 旧会话已被并发认领（并发竞争败方）: %w", ErrReplayed, err)
		}
		return nil, nil, bizerrors.Wrapf(err, "auth: 旧会话下线失败")
	}
	if !kicked {
		return nil, nil, fmt.Errorf("%w: 旧会话已被并发轮换/强踢认领", ErrReplayed)
	}

	u := &User{ID: user.ID, Roles: roles, Claims: user.Claims}
	// #204：旧令牌的 aud 自动继承到新令牌——轮换不丢受众（OAuth 场景 =
	// 刷新后的令牌仍绑定同一 client，标准 aud 对接生态工具）。
	// aud 来自令牌内容（运行期数据，不是调用方配置）：先过滤空串再继承，
	// 否则空串会穿透 issueTail 的 jwt.WithAudienceClaims fail-fast panic
	//（HS256 同密钥任一签发方均可造 aud:""），全空则不继承（零参与）。
	if aud := nonEmptyAud(claims.Audience); len(aud) > 0 {
		u.Audience = aud
	}
	pair, err := f.issueTail(ctx, u, meta)
	if err != nil {
		// 旧会话已下线（fail-closed）：客户端重新登录。新令牌的无主残留由
		// issueTail 自身回收（拉黑）。
		return nil, nil, err
	}
	// 后置复核（#419）：并发 RevokeUser 在本次轮换通过撤销检查后递增了吊销
	// 代数（其 KickUser 扫表可能因新会话尚未 Register 而漏掉），立即回收
	// 逃逸的新会话与新令牌并拒绝，不得让改密/封禁后的会话存活。
	if currentUserRevokeFence(f.revoker, claims.Subject) != revFence {
		rollbackErr := f.rollbackRevokedRotation(ctx, pair)
		return nil, nil, errors.Join(
			fmt.Errorf("%w: 并发用户级吊销（改密/风控），轮换已回滚", ErrUnauthorized),
			rollbackErr,
		)
	}
	if err := repo.TouchLogin(ctx, user.ID); err != nil {
		log.CtxWarn(ctx, "TouchLogin failed (best-effort, ignored)",
			"user_id", user.ID, logx.ErrKey, err)
	}
	return pair, u, nil
}

// Logout 登出撤销（#120）：双 token 一次落地——会话下线（Kick：双 hash 拉黑
// + 删键）+ 呈现令牌直接拉黑（覆盖会话外/旧对的令牌，TTL 取配置寿命上界，
// 宁长勿短）。幂等：会话/令牌已不在照常成功。多步失败 errors.Join 聚合。
func (f *Flow) Logout(ctx context.Context, access, refresh string) error {
	var errs []error
	if s, err := f.sessions.GetByRefreshHash(ctx, authz.TokenHash(refresh)); err != nil {
		if !errors.Is(err, authz.ErrSessionNotFound) {
			errs = append(errs, bizerrors.Wrapf(err, "auth: 查询会话失败"))
		}
	} else if _, err := f.sessions.Kick(ctx, s.ID); err != nil {
		errs = append(errs, bizerrors.Wrapf(err, "auth: 会话下线失败"))
	}
	errs = append(errs, f.revokePair(ctx, "auth: 登出", access, refresh))
	return errors.Join(errs...)
}

// RevokeUser 用户级吊销编排（#121 改密陈旧吊销钩子；风控「封禁下线」同口）：
//
//  1. authz.Revoker.RevokeUser 截断点（at 之前签发的令牌判陈旧，落 #119
//     用户级撤销黑名单）——覆盖未登记/跨实例的存量令牌；写入后立即递增
//     用户级吊销代数栅栏（#419，先于 KickUser 生效），令并发的 RotateRefresh
//     在登记后复核回滚逃逸的新会话；
//  2. authz.SessionRegistry.KickUser 全会话强踢（双 hash 拉黑 + 删键）——
//     在线会话立即下线，不等陈旧判定逐请求拦截。
//
// 两步失败 errors.Join 聚合（部分落地也要报全，调用方决定重试口径）。
// at 取改密时刻（pwd.ApplyExpiryOnLogin/改密路径同源）。
func RevokeUser(ctx context.Context, rev authz.Revoker, sessions authz.SessionRegistry, userID string, at time.Time) error {
	if isNilInterface(rev) || isNilInterface(sessions) {
		return bizerrors.New("auth: RevokeUser 需要非 nil Revoker / SessionRegistry（typed-nil 同拒，#411）")
	}
	if userID == "" {
		return bizerrors.New("auth: RevokeUser 的 userID 不能为空")
	}
	var errs []error
	if err := rev.RevokeUser(ctx, userID, at); err != nil {
		errs = append(errs, bizerrors.Wrapf(err, "auth: 用户级截断失败"))
	}
	// 用户级吊销栅栏（#419）：截断点写入后、KickUser 生效前递增该用户吊销
	// 代数——RotateRefresh 过检查后 Register 前若被反转，后置复核命中并
	// 回滚新会话（失败也递增：fail-closed，宁可回滚并发轮换也不放行）。
	bumpUserRevokeFence(rev, userID)
	if _, err := sessions.KickUser(ctx, userID); err != nil {
		errs = append(errs, bizerrors.Wrapf(err, "auth: 强踢全会话失败"))
	}
	return errors.Join(errs...)
}

// 用户级吊销栅栏（#419）：按 Revoker 实例 + userID 记录吊销代数（seq）。
//
// 解决 RotateRefresh 与 RevokeUser 并发的「撤销检查已过、新会话尚未
// Register」窗口逃逸强踢：RevokeUser 写截断点后递增代数（先于 KickUser
// 生效）；RotateRefresh 在撤销检查前捕获代数、Register 成功后复核，代数
// 已变即 Kick 新会话 + revokePair 回收新令牌并返回 ErrUnauthorized。
//
// 状态放在 auth 包内部而非 authz.Revoker / SessionRegistry 接口上（不破坏
// 公共接口，自定义 Revoker 实现无需改动）；按 Revoker 身份分账使包级
// RevokeUser 与 Flow.RevokeUser 对同一状态面共享同一栅栏。
var (
	revokeFenceMu sync.Mutex
	revokeFence   = make(map[any]map[string]uint64)
)

// revokerPtrKey 是指针类 Revoker 的身份键（类型 + 地址）。
type revokerPtrKey struct {
	typ reflect.Type
	ptr uintptr
}

// revokerFenceKey 返回 Revoker 实例的身份键：指针类按类型+地址唯一标识；
// 可比较值直接用值本身；不可比较值退化为类型键（同类型实现共享栅栏，
// 方向偏收紧）。
func revokerFenceKey(rev authz.Revoker) any {
	rv := reflect.ValueOf(rev)
	switch rv.Kind() {
	case reflect.Pointer, reflect.Map, reflect.Chan, reflect.Func, reflect.Slice, reflect.UnsafePointer:
		return revokerPtrKey{typ: rv.Type(), ptr: rv.Pointer()}
	default:
		if rv.Type().Comparable() {
			return rev
		}
		return rv.Type()
	}
}

// currentUserRevokeFence 返回 userID 当前吊销代数（无记录为 0）。
func currentUserRevokeFence(rev authz.Revoker, userID string) uint64 {
	key := revokerFenceKey(rev)
	revokeFenceMu.Lock()
	defer revokeFenceMu.Unlock()
	return revokeFence[key][userID]
}

// bumpUserRevokeFence 递增 userID 的吊销代数（RevokeUser 截断点写入后调用）。
func bumpUserRevokeFence(rev authz.Revoker, userID string) {
	key := revokerFenceKey(rev)
	revokeFenceMu.Lock()
	defer revokeFenceMu.Unlock()
	users := revokeFence[key]
	if users == nil {
		users = make(map[string]uint64)
		revokeFence[key] = users
	}
	users[userID]++
}

// rollbackRevokedRotation 回收并发用户级吊销后逃逸的新会话与双令牌（#419）：
// Kick 新会话（已被并发 KickUser 踢掉视作成功）+ revokePair 拉黑新令牌。
func (f *Flow) rollbackRevokedRotation(ctx context.Context, pair *TokenPair) error {
	var errs []error
	if _, err := f.sessions.Kick(ctx, pair.Session.ID); err != nil {
		errs = append(errs, bizerrors.Wrapf(err, "auth: 回收逃逸新会话失败"))
	}
	if err := f.revokePair(ctx, "auth: 回收并发吊销后的新令牌", pair.Access, pair.Refresh); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// RevokeUser 是 Flow 装配形态的改密吊销钩子（见包级 RevokeUser）。
func (f *Flow) RevokeUser(ctx context.Context, userID string, at time.Time) error {
	return RevokeUser(ctx, f.revoker, f.sessions, userID, at)
}

// IsRevoked 组合撤销判定（#119 与 jwt 校验面的组合锚点）：token 级黑名单
// （TokenHash 键）或用户级截断（iat 陈旧，pwd.TokenStaleBefore 口径）任一
// 命中即真。查询故障原样上抛（消费侧归 500——不放行、不放大 401）。
func IsRevoked(ctx context.Context, rev authz.Revoker, token, userID string, iat time.Time) (bool, error) {
	if isNilInterface(rev) {
		return false, bizerrors.New("auth: IsRevoked 需要非 nil Revoker（typed-nil 同拒，#411）")
	}
	if hit, err := rev.Revoked(ctx, authz.TokenHash(token)); err != nil {
		return false, bizerrors.Wrapf(err, "auth: 撤销查询失败")
	} else if hit {
		return true, nil
	}
	if hit, err := rev.RevokedUser(ctx, userID, iat); err != nil {
		return false, bizerrors.Wrapf(err, "auth: 用户级撤销查询失败")
	} else if hit {
		return true, nil
	}
	return false, nil
}

// ParseAccess 资源侧消费面（#119「与 jwt 校验面可组合」的落地）：分型校验
// （ParseTyped access，ParseOption 在共享解析选项后追加、按调用项生效）+
// 双层撤销判定，返回 Claims。
//
// 错误分型：校验失败/已吊销 ⇒ ErrUnauthorized 链（401）；撤销查询故障 ⇒
// 原样上抛（500）。
func (f *Flow) ParseAccess(ctx context.Context, access string, opts ...jwt.ParseOption) (*jwt.Claims, error) {
	all := make([]jwt.ParseOption, 0, len(f.parseOpts)+len(opts))
	all = append(all, f.parseOpts...)
	all = append(all, opts...)
	claims, err := f.jwt.ParseTyped(jwt.TokenAccess, access, all...)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnauthorized, err)
	}
	if err := f.checkRevoked(ctx, access, claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// checkRevoked 双层撤销判定的共享出口（401 分型在此收口）。
func (f *Flow) checkRevoked(ctx context.Context, token string, claims *jwt.Claims) error {
	revoked, err := IsRevoked(ctx, f.revoker, token, claims.Subject, iatOf(claims))
	if err != nil {
		return err // 存储故障：归 500（既不放行也不放大 401）
	}
	if revoked {
		return fmt.Errorf("%w: 令牌已吊销", ErrUnauthorized)
	}
	return nil
}

// nonEmptyAud 过滤受众里的空串（与 jwt.pair.go 的 nonEmptyAud 同口径）：
// 轮换继承的 aud 是运行期令牌内容，空串不得喂进签发侧 fail-fast 的
// jwt.WithAudienceClaims（空受众 panic）。
func nonEmptyAud(aud []string) []string {
	out := make([]string, 0, len(aud))
	for _, a := range aud {
		if a != "" {
			out = append(out, a)
		}
	}
	return out
}

// iatOf 取签发时刻（无 iat 声明 ⇒ 零值——用户级陈旧判定 fail-closed 侧）。
func iatOf(claims *jwt.Claims) time.Time {
	if claims == nil || claims.IssuedAt == nil {
		return time.Time{}
	}
	return claims.IssuedAt.Time
}

// issueTail 签发 + 登记的共享尾段（IssuePair 与 RotateRefresh 同一份时序）。
func (f *Flow) issueTail(ctx context.Context, u *User, meta SessionMeta) (*TokenPair, error) {
	if _, ok := u.Claims[f.rolesClaim]; ok {
		return nil, bizerrors.Newf("auth: 用户 Claims 不得占用角色声明键 %q——Roles 字段是角色的唯一入口（#71 同款注入面纪律）", f.rolesClaim)
	}
	opts := make([]jwt.SignOption, 0, len(f.signOpts)+len(u.Claims)+2)
	opts = append(opts, f.signOpts...)
	for k, v := range u.Claims {
		opts = append(opts, jwt.WithClaim(k, v))
	}
	if len(u.Roles) > 0 {
		opts = append(opts, jwt.WithClaim(f.rolesClaim, slices.Clone(u.Roles)))
	}
	// #204：Audience 受众集翻译成 jwt 层 aud 声明（OAuth 场景 = client_id）。
	if len(u.Audience) > 0 {
		opts = append(opts, jwt.WithAudienceClaims(u.Audience...))
	}
	// 分型选项通道下沉（空通道零开销 no-op）。
	if len(f.accessSignOpts) > 0 {
		opts = append(opts, jwt.WithAccessOnly(f.accessSignOpts...))
	}
	if len(f.refreshSignOpts) > 0 {
		opts = append(opts, jwt.WithRefreshOnly(f.refreshSignOpts...))
	}
	kp, err := f.jwt.IssuePairWithJTI(u.ID, f.ttlAccess, f.ttlRefresh, opts...)
	if err != nil {
		return nil, bizerrors.Wrapf(err, "auth: 签发令牌对失败")
	}
	access, refresh := kp.Access, kp.Refresh
	// 两枚 jti 均直接取签发结果（#218 → #225 补齐 refresh 半边）：签发时已
	// 过期/时钟注入（WithIssuedAt）等合法形态会让复验报 token expired，把
	// 成功签发误判成失败——issueTail 旧实现回读 refresh 取 jti，正是这个
	// 误报面（IssuePair/RotateRefresh 共用本函数均受影响）。TokenPair 的
	// RefreshJTI 由 issueTyped 签发路径直出，与回读所得恒等（同一次
	// WithJTI 的值），回读是纯多余的一次复验。
	sid, err := sessionIDGen()
	if err != nil {
		revokeErr := f.revokePair(ctx, "auth: 回收无主令牌", access, refresh)
		return nil, errors.Join(err, revokeErr)
	}
	// 用户名从 User.Claims 注入（authx 不解析业务用户表，#218）——调用方未提供
	// username 时为空串，Session.Username 可空。
	username, _ := u.Claims["username"].(string)
	sess := authz.Session{
		ID:          sid,
		UserID:      u.ID,
		Device:      meta.Device,
		IP:          meta.IP,
		UA:          meta.UA,
		Username:    username,
		RefreshJTI:  kp.RefreshJTI,
		AccessJTI:   kp.AccessJTI,
		AccessHash:  authz.TokenHash(access),
		RefreshHash: authz.TokenHash(refresh),
		LoginAt:     f.now(),
	}
	if err := f.sessions.Register(ctx, sess, f.ttlRefresh); err != nil {
		// 签发与登记一次落地（IssuePair 契约）：登记失败回收刚签的双令牌，
		// 不放行无主（不可强踢）的令牌对。
		revokeErr := f.revokePair(ctx, "auth: 回收无主令牌", access, refresh)
		return nil, errors.Join(bizerrors.Wrapf(err, "auth: 会话登记失败"), revokeErr)
	}
	return &TokenPair{Access: access, Refresh: refresh, Session: sess}, nil
}

// revokePair 双令牌拉黑的单点实现（#131：Logout 的呈现令牌拉黑与 issueTail
// 失败路径的无主令牌回收共用同一份「access→ttlAccess / refresh→ttlRefresh」
// TTL 口径——改 ttl 语义不再需要同步两处）。op 是错误前缀，标识调用路径；
// access/refresh 为空串跳过该路；拉黑失败 errors.Join 聚合（错误链 %w 保留）。
func (f *Flow) revokePair(ctx context.Context, op, access, refresh string) error {
	var errs []error
	if access != "" {
		if err := authz.RevokeToken(ctx, f.revoker, access, f.ttlAccess); err != nil {
			errs = append(errs, bizerrors.Wrapf(err, "%s: 拉黑 access 失败", op))
		}
	}
	if refresh != "" {
		if err := authz.RevokeToken(ctx, f.revoker, refresh, f.ttlRefresh); err != nil {
			errs = append(errs, bizerrors.Wrapf(err, "%s: 拉黑 refresh 失败", op))
		}
	}
	return errors.Join(errs...)
}

// sessionIDGen 是会话 ID 生成的间接层，仅供测试注入必然失败的桩（uidgen
// randRead 同款纪律：运行期环境故障的 error 出口要能测，#154 不变量测试用）。
var sessionIDGen = newSessionID

// newSessionID 生成会话 ID（32 hex，uidgen 集中随机出口；rand 故障显式上抛
// ——会话 ID 不可降级（空 ID 会撞登记主键），也不 panic（请求路径有 error
// 出口就走 error，uidgen #87 同哲学）。
func newSessionID() (string, error) {
	id, err := uidgen.RandomHexE(16)
	if err != nil {
		return "", bizerrors.Wrapf(err, "auth: 生成会话 ID 失败（crypto/rand 故障）")
	}
	return id, nil
}
