package uidgen

import (
	"testing"
	"time"
)

// TestSnowflake_Next_SeamDrivenRollbackPaths（WithNowFunc 缝回归）：注入
// 受控时刻序列即可确定性驱动时钟回拨的三条路径，不再依赖真实时钟回拨
// 或 lastTS 超前 tricks（2026-12-01 基础族审计条目 6：时钟缝缺失使 #72/
// #189 回拨路径不可确定性测试）。
func TestSnowflake_Next_SeamDrivenRollbackPaths(t *testing.T) {
	base := time.Now().UnixMilli()
	// 时刻序列：正常 → 回拨 100ms（容忍度 1s 内，持锁等待）→ 追平 → 正常推进
	feed := []int64{base, base - 100, base, base + 1, base + 2}
	i := 0
	s := &Snowflake{
		epoch:              snowflakeEpoch,
		machineID:          1,
		clockBackTolerance: time.Second,
	}
	var backs []time.Duration
	s.onClockBack = func(back time.Duration) { backs = append(backs, back) }
	s.nowMs = func() int64 {
		if i < len(feed) {
			v := feed[i]
			i++
			return v
		}
		return feed[len(feed)-1]
	}

	id1 := s.next() // base，正常
	if ExtractSnowflakeTime(id1) != time.UnixMilli(base).Truncate(time.Millisecond) {
		t.Fatalf("第一发时刻不符: %v", ExtractSnowflakeTime(id1))
	}
	id2 := s.next() // 回拨 100ms → 容忍内持锁等 → 缝给 base → 追平发号
	if ExtractSnowflakeTime(id2) != time.UnixMilli(base).Truncate(time.Millisecond) {
		t.Fatalf("容忍内回拨应等时钟追平（合成时刻=base）: %v", ExtractSnowflakeTime(id2))
	}
	if len(backs) != 0 {
		t.Fatalf("容忍内回拨不应触发 onClockBack: %v", backs)
	}
	if s.synthetic {
		t.Fatal("容忍内回拨不应进入进位生成模式")
	}
	id3 := s.next() // base+1：同 ms 不同号或推进
	if id3 == id2 {
		t.Fatal("缝推进后应产出新 ID")
	}
}

// TestSnowflake_Next_SeamDrivenSynthetic：回拨幅度超容忍度 → 进位生成
// （synthetic=true、onClockBack 以真实幅度触发一次），缝追平后退出进位。
func TestSnowflake_Next_SeamDrivenSynthetic(t *testing.T) {
	base := time.Now().UnixMilli()
	// 序列：正常 → 回拨 1h（超 5s 容忍）→ 追平（退出进位）
	feed := []int64{base, base - 3600_000, base}
	i := 0
	s := &Snowflake{
		epoch:              snowflakeEpoch,
		machineID:          1,
		clockBackTolerance: 5 * time.Second,
	}
	backCh := make(chan time.Duration, 1)
	s.onClockBack = func(back time.Duration) { backCh <- back }
	s.nowMs = func() int64 {
		if i < len(feed) {
			v := feed[i]
			i++
			return v
		}
		return feed[len(feed)-1]
	}

	_ = s.next()    // base，正常
	syn := s.next() // 回拨 1h → 进位生成（合成时刻 = base）
	select {
	case back := <-backCh:
		if back != time.Hour {
			t.Fatalf("onClockBack 幅度不符: %v", back)
		}
	default:
		t.Fatal("超限回拨未触发 onClockBack")
	}
	if !s.synthetic {
		t.Fatal("超限回拨应进入进位生成模式")
	}
	if got := ExtractSnowflakeTime(syn); got != time.UnixMilli(base).Truncate(time.Millisecond) {
		t.Fatalf("进位生成应以 lastTS 为基准发号: %v", got)
	}
	_ = s.next() // 缝追平 → 退出进位
	if s.synthetic {
		t.Fatal("真实时钟追平后应退出进位生成模式")
	}
}

// TestWithNowFunc_InitSurface：经 InitSnowflakeWith 注入缝的公开面可用
// （选项为 additive，不改变既有构造路径的缺省行为）。
func TestWithNowFunc_InitSurface(t *testing.T) {
	fixed := time.Now().UnixMilli()
	if err := InitSnowflakeWith(1, WithNowFunc(func() int64 { return fixed })); err != nil {
		t.Fatalf("InitSnowflakeWith(WithNowFunc): %v", err)
	}
	if ExtractSnowflakeTime(SnowflakeID()) != time.UnixMilli(fixed).Truncate(time.Millisecond) {
		t.Fatalf("注入缝未生效: %v", ExtractSnowflakeTime(SnowflakeID()))
	}
}

// TestSnowflake_Next_SequenceWrapUsesInjectedClock 回归：注入 nowFunc 后
// next() 的 sequence 回绕分支仍混用 time.Now（#2026 深挖）：常规回绕的等
// 下一 ms 必须由注入时钟驱动。假时钟在回绕后推进 1ms，ID 须落到下一毫秒、
// 不重号。
func TestSnowflake_Next_SequenceWrapUsesInjectedClock(t *testing.T) {
	base := time.Now().UnixMilli()
	calls := 0
	s := &Snowflake{
		epoch:              snowflakeEpoch,
		machineID:          1,
		clockBackTolerance: 5 * time.Second,
	}
	s.nowMs = func() int64 {
		calls++
		if calls <= 4098 {
			return base
		}
		return base + 1
	}
	seen := make(map[int64]struct{}, 4097)
	var lastID int64
	for i := 0; i < 4097; i++ {
		id := s.next()
		if _, dup := seen[id]; dup {
			t.Fatalf("第 %d 次发号出现重复 ID %d（回绕分支混用真实时钟）", i, id)
		}
		seen[id] = struct{}{}
		lastID = id
	}
	if got := ExtractSnowflakeTime(lastID).UnixMilli(); got != base+1 {
		t.Fatalf("回绕后应推进到注入时钟的下一毫秒，got ts=%d want %d", got, base+1)
	}
	if got := ExtractSnowflakeSequence(lastID); got != 0 {
		t.Fatalf("回绕后新毫秒首号 sequence = %d, want 0", got)
	}
}

// TestSnowflake_Next_SyntheticSequenceWrapAdvancesLastTS 回归：进位生成模式
// 下 sequence 用尽必须按注入时钟判定真实时钟仍落后（synthetic 推进 lastTS），
// 不得读真实 time.Now 把进位基准判成已追平而重号。
func TestSnowflake_Next_SyntheticSequenceWrapAdvancesLastTS(t *testing.T) {
	base := time.Now().UnixMilli()
	old := base - 3_600_000
	first := true
	s := &Snowflake{
		epoch:              snowflakeEpoch,
		machineID:          1,
		clockBackTolerance: 5 * time.Second,
	}
	s.nowMs = func() int64 {
		if first {
			first = false
			return base
		}
		return old
	}
	seen := make(map[int64]struct{}, 4097)
	var lastID int64
	for i := 0; i < 4097; i++ {
		id := s.next()
		if _, dup := seen[id]; dup {
			t.Fatalf("第 %d 次进位发号出现重复 ID %d（回绕分支混用真实时钟）", i, id)
		}
		seen[id] = struct{}{}
		lastID = id
	}
	if !s.synthetic {
		t.Fatal("注入时钟仍落后，应保持进位生成模式")
	}
	if got := ExtractSnowflakeTime(lastID).UnixMilli(); got != base+1 {
		t.Fatalf("进位回绕应合成推进 lastTS 到 %d，got ts=%d", base+1, got)
	}
	if got := ExtractSnowflakeSequence(lastID); got != 1 {
		t.Fatalf("进位回绕后 sequence = %d, want 1", got)
	}
}
