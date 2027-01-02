# API 兼容策略与生命周期分级

> 口径单源见 oekit/matrix-tools/docs/api-lifecycle-guide.md
> （三档分级、breaking 定义、since 复算公式、嵌套模块边界与 symbols remove 纪律）；
> 本文件是其在本仓的实例化，字段语义以单源口径书为准。

> 写给两拨人：**消费方开发者**——升级 kitx 前想知道「哪个包敢随便升、哪个
> 要读 CHANGELOG」；**改本仓的 AI 代理与维护者**——改代码前先知道「这个级别
> 允许我改什么」。
>
> 本文件是 `api-lifecycle.yaml` 的**口径书**：分级的语义在这里定义，清单登记
> 事实，机器门禁保证两边不漂。

## 三档分级

| 级别 | 承诺什么 | 消费方该怎么用 |
|---|---|---|
| **Stable** | 同一 minor 线内只允许 additive（新增导出符号、新增方法且给零值默认实现、新增错误值）；跨 minor 需要破坏性变更时，先走降级流程（降为 Experimental + 公告）再改 | 可以直接升级；升 minor 时读 CHANGELOG 的 BREAKING 段 |
| **Experimental** | 可随时改、删、拆，不承诺任何兼容；升级风险自负 | 锁版本；用到就包一层自己的适配层 |
| **Deprecated** | 本身仍按 Stable 兼容，但必须给替代符号与迁移路径；删除只发生在 minor 版本边界，且 CHANGELOG 必须带 BREAKING 段 | 立刻迁到 replacement，别等删 |

**降级是承诺的兑现方式，不是违约**：一个 Stable 包要改坏行为时，正确做法是先
降为 Experimental 并在 CHANGELOG 公告，而不是直接改——直接改才是违约。

## 什么算 breaking

```
breaking = 改已有导出符号的签名 / 改可观测语义 / 改默认值 / 删导出符号
```

不算 breaking 的（additive 允许）：

- 新增导出符号、新增方法（且新方法给零值默认实现，零值调用方不受影响）；
- 新增错误值（调用方按 `errors.Is` 判定，未识别的错误值走默认分支）；
- 内部实现替换（等价、不改变可观测行为的重写）与性能优化；
- 向文档已声明语义收敛的 bug 修复（fail-closed 收口到既有契约、拆除「静默
  崩坏」失败模式等）。

算 breaking 的：

- 已有导出符号改签名（哪怕参数可选化）；
- 改可观测语义（错误分类、缺省行为、日志组件名、令牌校验缺省等）；
- 删导出符号；
- 改默认值（调用方不传就走的那个值——默认值是对外承诺的一部分）；
- 仓/module 改名（v0.14.0 kitx→authx 先例：import 前缀与 require 全量迁移）。

## 本仓承诺

本仓无嵌套模块（仅根 `go.mod`），生产包共 10 个，清单全覆盖。

**v0.14.0 基线**：仓与 module 改名 kitx → authx，CHANGELOG 显式公告「破坏性
变更」（消费方必须改 import 前缀并抬到 v0.14.0；旧路径 `github.com/oekit/kitx`
冻结在 v0.13.0）。当前 module 路径 `github.com/oekit/kitx` 的版本承诺只能从
改名后起算——v0.13.0 及更早的「承诺」是旧路径语义，对现 module 不构成承诺。
因此 v0.14.0 时已存在的全部包，`since` ≥ v0.15.0（根包另有 v0.15.0 观测面
breaking ⇒ v0.16.0；identity 为改名后新包，取首次落地版）。
**v0.27.0 基线（2027-01-01 改回 kitx）**：仓与 module 改名 authx → kitx（反向
v0.14.0 的 kitx→authx），CHANGELOG 显式公告「破坏性变更」（消费方改 import 前缀
与 require 并抬到 v0.27.0；旧路径 `github.com/oekit/authx` 冻结在 v0.26.4）。
下表 `since` 值保持不变（包级承诺面无语义变更；新 module 路径的承诺自 v0.27.0 起算）。

下表 `since` 列即**承诺起点**，与 `api-lifecycle.yaml` 逐行严格一致
（`--check-compat-doc` 门禁核对）：

| 包 | 级别 | since | 说明 |
|---|---|---|---|
| `.`（包名 `kitx`） | Experimental | v0.16.0 | 文档伞包（仅 doc.go），零导出面，不承诺兼容 |
| `auth` | Experimental | v0.15.0 | 认证流编排原语，零外部生产消费方，升级风险自负 |
| `authz` | Experimental | v0.15.0 | 双 token 状态面原语，零外部生产消费方，升级风险自负 |
| `authz/authztest` | Experimental | v0.15.0 | authz 存储契约套件（测试辅助件），升级风险自负 |
| `authz/routecatalog` | Experimental | v0.27.0 | 通用路由权限匹配与覆盖核对，零外部生产消费方 |
| `hash` | Experimental | v0.15.0 | 非密码学哈希助手，零外部消费方，升级风险自负 |
| `identity` | Experimental | v0.16.0 | 协议中立身份契约（新包），不承诺兼容 |
| `jwt` | Experimental | v0.23.0 | JWT 签发与校验，零外部生产消费方，升级风险自负；v0.23.0 清理不可达 MapClaims 回退分支（行为零变化） |
| `jwt/jwks` | Experimental | v0.20.0 | JWKS 拉取/缓存/轮换选钥助手（#343，新包），不承诺兼容 |
| `pwd` | Experimental | v0.15.0 | 密码策略与改密陈旧判定，零外部生产消费方，升级风险自负 |
| `uidgen` | Experimental | v0.15.0 | 唯一 ID 与随机串，零外部生产消费方，升级风险自负 |
| `validator` | Stable | v0.22.0 | validator 接口化门面：同一 minor 线内只 additive |

本波无 Deprecated 包，也无已标 `// Deprecated:` 的导出符号，`symbols` 段留空。
后续符号退役按四件套登记（`since` / `remove` / `reason` / `replacement`），
`remove` 到期未删即门禁红。

## 分级依据（2026-12-09 实测）

定级不靠拍脑袋，逐包核两把尺：**实测下游消费方** + **历史 breaking**。

消费方口径：`/Users/zhangyi/XiaomiMiMoProjects/oekit` 下除 `kitx` 自身外的
全部 git 仓，逐仓扫 HEAD 源码里 `github.com/oekit/kitx` 及其子包的 Go import
（伞仓 `oekit/matrix.go` 的 BOM 元数据字符串不算 import）；「仓数 + import
文件数」均写入 `api-lifecycle.yaml` 的 `reason`，测试文件单列。`since` 逐包按
口径书第二节单一公式复算，并以 v0.14.0 module 改名为全仓承诺基线（见上）。

- **validator**：1 个消费仓 / 1 个生产 import 文件（`oekit/hertz`：
  validatorh/handler.go）。最老工具原语之一，v0.6.0 注册面 fail-closed 后
  导出面长期冻结，v0.14.0 module 改名为最后已公告 breaking，v0.15.0 后零变更；
  v0.22.0 BREAKING 兼容清理：删除可选接口 `VarValidatorWithName` 兼容回退，
  将 `ValidateVarNamed` 提升为 `Validator` 接口必需方法（自定义实现须实现该
  方法；包级 `ValidateVarNamed` 不再回退到 `ValidateVar` 把字段名退化为
  "value"）⇒ **Stable**，承诺自 **v0.22.0** 起算。
- **identity**：1 个消费仓 / 2 个生产 import 文件（`oekit/middleware`：
  authx.go、auth.go 适配壳）。v0.16.0 新落地（2026-11-30）、发布面仅一个版本
  波，契约面虽刻意收窄仍按「新包默认 Experimental」⇒ **Experimental**，
  `since` 记首次落地版 **v0.16.0**；Stable 晋升候选。
- **auth / authz / authz/authztest / hash / pwd / uidgen**：oekit 工作区
  外部生产消费 0 仓 / 0 文件（kitx 仓内 auth↔jwt/authz/uidgen 编排互用、
  authztest 仓内自用均不计入消费方）⇒ 按口径默认 **Experimental**；v0.14.0
  module 改名为各自最后已公告 breaking，`since` 统一记 **v0.15.0**（各自改名
  前的 breaking——uidgen v0.13.0 snowflake fail-closed 等——发生在旧 kitx
  路径版本线上，详见 `api-lifecycle.yaml` reason）。
- **jwt**：oekit 工作区外部生产消费 0 仓 / 0 文件（kitx 仓内 auth 编排自用
  不计入）⇒ 按口径默认 **Experimental**；v0.14.0 module 改名为最后已公告
  breaking；v0.23.0 清理 `claimsFromToken` 中不可达的 `gojwt.MapClaims`/值
  形态兼容回退分支（解析侧统一经 `*zeroTimeClaims`，未导出函数无第三方直接
  调用路径，行为零变化）⇒ `since` 记本波目标发布版本 **v0.23.0**。
- **根包 `.`**：文档伞包（仅 doc.go），零导出面、零消费方 ⇒ **Experimental**；
  另有 v0.15.0 改名残留清理（package 名 kitx→authx、logx 组件名变更，显式
  公告「观测面 breaking」）⇒ `since` 记 **v0.16.0**。

> 口径边界：本表只统计 oekit 工作区内可复算的 Go import。矩阵外的下游若出现，
> 应先把该仓纳入同一口径统计，再按「有真实下游 + 接口面定型」评估晋升，而不是
> 凭感知把 Experimental 提前写成 Stable。

## 门禁怎么跑

```bash
# 判据脚本住治理仓 matrix-tools；本仓 data/matrix_tools_ref 钉不可变 SHA
python3 <matrix-tools>/scripts/api_lifecycle_gate.py --repo . --check-compat-doc
```

本仓 CI 的 `api-lifecycle` job 按 `data/matrix_tools_ref` 声明的 40 位 commit
SHA 取判据脚本（不按分支名取源），再跑门禁（含 `--check-compat-doc`，核对本
文件承诺表与 `api-lifecycle.yaml` 的 level / since 逐行一致）+ 门禁自测。判据
覆盖三面：清单 ↔ 包注释 `// 生命周期: <级别>` 标记 ↔ 全部生产包目录，双向判
差；新增包不登记、标记缺失/重复/与清单不一致、since 形态非法、reason 为空都
会判红。

## 新增/变更包的纪律

- 新增生产包 ⇒ 同步登记 `api-lifecycle.yaml` + 在 package doc 紧邻 `package`
  声明前的注释块加且仅加一行 `// 生命周期: <级别>`；
- 改 Stable 包的导出签名或可观测语义 ⇒ 先按降级流程处理（降 Experimental +
  CHANGELOG 公告），或把变更攒到下一个 minor 并在 CHANGELOG 写 BREAKING；
- 删包 ⇒ 同步删清单登记（门禁会报幽灵登记）。
