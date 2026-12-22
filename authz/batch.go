package authz

import (
	"context"
	"time"

	"github.com/oekit/pkg/contextx"
	bizerrors "github.com/oekit/pkg/errors"
)

// BatchOpKind 是 Batcher 批量原语的操作类型（#357）。
type BatchOpKind uint8

const (
	// BatchGet 读取字符串键（对齐 SessionStore.Get）：结果 Value/OK。
	BatchGet BatchOpKind = iota + 1
	// BatchSetNX 原子写入（对齐 SessionStore.SetNX）：Key+Value+TTL（TTL 必须为正），结果 OK。
	BatchSetNX
	// BatchDel 原子删除（对齐 SessionStore.Del）：结果 OK=是否存在并被删除。
	BatchDel
	// BatchSAdd 加入集合并只延长 TTL（对齐 SessionStore.SAdd）：Key+Member+TTL（TTL 必须为正）。
	BatchSAdd
	// BatchSRem 移除集合成员（对齐 SessionStore.SRem）：Key+Member。
	BatchSRem
	// BatchTTL 读取剩余寿命（对齐 SessionStore.TTL）：结果 TTL/OK。
	BatchTTL
	// BatchDelIfEqual 原子比较删除（#357 新增原语）：Key 为字符串键且当前值
	// 与 Value 逐字节相等时删除并返回 OK=true；key 不存在 / 已过期 / 值不等
	// ⇒ OK=false（不是错误）。集合键不是该原语的合法目标（实现应返回 error）。
	BatchDelIfEqual
)

// BatchOp 描述一条批量原语；字段按 Kind 取用（未用字段忽略）：
//
//	BatchGet/BatchDel/BatchTTL  Key
//	BatchSetNX                  Key + Value + TTL
//	BatchSAdd                   Key + Member + TTL
//	BatchSRem                   Key + Member
//	BatchDelIfEqual             Key + Value（期望值，逐字节比较）
type BatchOp struct {
	Kind   BatchOpKind
	Key    string
	Member string
	Value  string
	TTL    time.Duration
}

// BatchResult 是一条批量原语的结果，与 BatchOp **按位置一一对应**：
//
//	BatchGet         Value=值；OK=key 是否存在
//	BatchSetNX       OK=是否写入成功
//	BatchDel         OK=key 是否存在并被删除
//	BatchTTL         TTL=剩余寿命；OK=key 是否存在且带过期时间
//	BatchDelIfEqual  OK=值匹配并已删除
//	BatchSAdd/BatchSRem 无返回（OK 恒 false）
type BatchResult struct {
	Value string
	OK    bool
	TTL   time.Duration
}

// delIfEqualStore 是 SessionStore 的非批量可选能力面：实现 DelIfEqual 的
// store 可在释放操作锁时用一次原子 compare-and-delete 收口；未实现时
// StoreRegistry 降级为 Get+比对+Del（尽力而为，锁 TTL 自愈兜底）。
type delIfEqualStore interface {
	DelIfEqual(ctx context.Context, key, expect string) (bool, error)
}

// Batcher 是 SessionStore 的**可选批量原语能力**（性能扩展面，#357）：实现方
// 支持时，StoreRegistry 把「互不依赖的连续原语组」收口为一次 Batch 调用（下游
// 可用 go-redis TxPipeline + Lua 落地为一次往返）；未实现时全部回退逐条调用，
// 行为零差异。
//
// 契约：
//   - 每条 op 的语义与 SessionStore 对应方法逐条一致（含 TTL<=0 报错、SetNX
//     原子性、SAdd 只延长不缩短等）；BatchDelIfEqual 为新增原子原语（只支持
//     字符串值键；比较为逐字节相等）。
//   - 批内按 ops 顺序生效；任一操作失败 ⇒ 返回 error（此前的操作可能已生效，
//     调用方不得依赖失败批次的回滚；与逐条调用在失败点中断的可观测终态一致）。
//   - err == nil 时 results 必须与 ops 等长且按位置对应；少回/多回属实现方
//     违约，调用方以点名违约的 error 上抛（对齐 MGetter 长度契约，#331），
//     不得裸索引 panic。
//   - ops 为空 ⇒ 返回空结果与 nil（不强制发生往返）。
type Batcher interface {
	Batch(ctx context.Context, ops []BatchOp) ([]BatchResult, error)
}

var _ Batcher = (*MemSessionStore)(nil)

// Batch 是 MemSessionStore 的 Batcher 参考实现：按 ops 顺序逐条原子执行
// （每条内部仍由 MemSessionStore 自身互斥锁保护），语义与逐条调用完全一致。
func (m *MemSessionStore) Batch(ctx context.Context, ops []BatchOp) ([]BatchResult, error) {
	// #231：nil ctx 归一 Background，裸 ctx.Err() 对 nil 接口即 panic。
	ctx = contextx.OrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	results := make([]BatchResult, len(ops))
	for i, op := range ops {
		switch op.Kind {
		case BatchGet:
			v, ok, err := m.Get(ctx, op.Key)
			if err != nil {
				return nil, err
			}
			results[i] = BatchResult{Value: v, OK: ok}
		case BatchSetNX:
			ok, err := m.SetNX(ctx, op.Key, op.Value, op.TTL)
			if err != nil {
				return nil, err
			}
			results[i] = BatchResult{OK: ok}
		case BatchDel:
			ok, err := m.Del(ctx, op.Key)
			if err != nil {
				return nil, err
			}
			results[i] = BatchResult{OK: ok}
		case BatchSAdd:
			if err := m.SAdd(ctx, op.Key, op.Member, op.TTL); err != nil {
				return nil, err
			}
		case BatchSRem:
			if err := m.SRem(ctx, op.Key, op.Member); err != nil {
				return nil, err
			}
		case BatchTTL:
			remaining, ok, err := m.TTL(ctx, op.Key)
			if err != nil {
				return nil, err
			}
			results[i] = BatchResult{TTL: remaining, OK: ok}
		case BatchDelIfEqual:
			deleted, err := m.delIfEqual(ctx, op.Key, op.Value)
			if err != nil {
				return nil, err
			}
			results[i] = BatchResult{OK: deleted}
		default:
			return nil, bizerrors.Newf("authz: 未知 BatchOpKind %d（ops[%d]）", op.Kind, i)
		}
	}
	return results, nil
}

// delIfEqual 原子比较删除字符串值键（BatchDelIfEqual 的内存实现）。
func (m *MemSessionStore) delIfEqual(ctx context.Context, key, expect string) (bool, error) {
	// #231：nil ctx 归一 Background，裸 ctx.Err() 对 nil 接口即 panic。
	ctx = contextx.OrBackground(ctx)
	if err := ctx.Err(); err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.sets.get(key); ok {
		return false, bizerrors.Newf("authz: MemSessionStore.Batch DelIfEqual 只支持字符串值键（%q 是集合键）", key)
	}
	value, ok := m.kv.get(key)
	if !ok || value != expect {
		return false, nil
	}
	m.kv.remove(key)
	return true, nil
}
