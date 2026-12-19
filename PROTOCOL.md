# binowl 模块接入协议（BMP v1）

> binowl Module Protocol · 版本 v1 · 2026-12-01 · 状态：生效
> 上位文档：CHARTER.md（开源交付标准）；修订纪律：TASKLOG 三红线
> 一句话：**每个功能是一个带主键的独立模块，放进包里即接入，删掉文件即拆卸；符合契约（机器可验证）就能接入，改协议须留痕。**

## 设计目标（三支柱）

| 支柱 | 需求原话 | 协议落点 |
|---|---|---|
| 强编辑性 | 规则要强编辑性 | 规则 ID 化（MP-n）逐条独立修订；接入/拆卸 = 编辑**一处声明**（模块自带的 MODULE_META），核心零修改 |
| 随意拆卸组装 | 各功能当单独主键可随意拆卸组装 | 文件系统自动发现：加文件=注册，删文件=注销；测试/文档/CLI 随动 |
| 开放接入 | 符合规则就能接入 | 契约自检机器可验证（test_protocol.py）：conformance 全 PASS = 接入合法 |

架构模式：microkernel（最小内核 + 契约接口 + 独立插件）——调研对齐 pluggy/pytest 的
hook 契约思想与防御式加载共识，发现机制取「文件系统扫描」派（zero-registration），
以 `binowl modules` 自省命令补偿显式清单的排障优势（MP-2⑥）。

## 术语

- **内核（kernel）**：`cli.py`（分诊/分发）、`elf.py` / `pe.py`（格式底座）、`mcp.py`（MCP 传输与工具门面）、`registry.py`（发现与契约）。内核不含具体功能逻辑。
- **模块（module）**：包内非内核的功能文件，以 `MODULE_META` 自描述。
- **主键（key）**：模块的唯一标识 = 文件名（去 `.py`），同时是注册表主键与（若声明）CLI 子命令名。

## 规则（每条独立编号，可单独修订）

### MP-0 内核边界
内核文件清单固定为 `cli.py / elf.py / pe.py / mcp.py / registry.py / html.py`。内核只做分诊、底座解析、传输、发现、聚合门面渲染五件事；新增功能逻辑一律走模块，不改内核。**修订内核 = TASKLOG 必记**（三红线）。
修订记录：2026-12-16 +`html.py`——HTML 聚合渲染门面（mcp 同构：JSON 聚合门面之后的 HTML 聚合门面；`binowl html` 与 `binowl mcp` 同走 cli 手动短路，横向 import 经内核侧天然豁免）。

### MP-1 模块自描述（唯一注册点）
模块在模块级声明一个 dict，这是接入/拆卸需要编辑的**唯一位置**：

```python
MODULE_META = {
    "key": "map",           # 必填：主键，^[a-z][a-z0-9_]*$，必须与文件名一致（防双源漂移）
    "title": "内存映射视图",  # 必填：一句话人类可读描述
    "since": "2026-11-24",  # 必填：接入日期（ISO 8601）
    "cli_key": "map",       # 可选：CLI 子命令名；None = 纯库模块（无 CLI 面）
    "deps": [],             # 可选：声明的依赖（v1 仅记录位，实际以 MP-4 AST 校验为准）
}
```

反例入册：`runtime.py` 自 11-24 起有 `main()` 但内核未接线=功能休眠——v1 起按本条如实声明 `cli_key=None`（纯库模块），「有 main 未接线」的模糊状态不复存在。

### MP-2 自动发现（零注册）
`registry.py` 扫描包目录（跳过内核、`__init__.py` 与 **`_` 前缀内部模块**——协议 v1.3 修订 2026-12-19：`_` 前缀=私有实现细节（Python 惯例）非功能模块，不得提供 CLI/MCP 面、不参与 conformance，首例 `_render.py` 打印层共享 sanitize），importlib 逐个加载并收集 `MODULE_META`：
1. **加文件即接入，删文件即拆卸**——pyproject、CI、docstring 清单、CLI 分发块全部自动随动，无需编辑；
2. **防御式加载**：单模块 import 失败 → 该模块标记 BROKEN（错误串入册），主程序与其余模块不受影响（降级不崩溃——pluggy 共识）；
3. **确定性**：扫描按文件名排序，注册表顺序稳定；
4. **惰性分发保留**：CLI 仅在实际调用该子命令时才执行其 main（registry 收集 meta 需导入模块，导入成本为 KB 级 stdlib，可接受）；
5. **BROKEN 模块降级语义**：其子命令不可用（落到默认文件分诊路径报「文件不存在/无法识别」），conformance 报 error；
6. **可自省**：`python3 -m binowl.registry` 打印注册表（key/title/since/cli_key/状态），补偿零注册模式「用户不知道加载了什么」的排障盲区。

### MP-3 模块契约
1. `main(argv=None)` 可调用且返回进程退出码（R30：0 成功 / 2 文件级 / 3 解析级）——仅 `cli_key` 非 None 的模块强制；
2. 解析与渲染同源（模块直调 ≡ CLI 调用输出，byte-identical）；
3. 公开 API docstring 全覆盖（`test_docstring.py` 自动扫描包目录，不再维护手工清单——11-25「清单滞后」缺陷类根除）；
4. **测试与模块同进退**：测试文件可在头部声明 `FOLLOWS_MODULE = "<key>"`，conftest 发现对应模块缺席则整体跳过该测试文件（理由明示不静默）；未声明者永远收集。
5. 纯 stdlib；零第三方运行时依赖。

### MP-4 依赖规则
模块只准依赖：stdlib ∪ 内核（`binowl.cli` 的 `resolve_format/detect_format`、`binowl.elf`、`binowl.pe`）。**模块→模块横向依赖禁止**（mcp 门面在内核侧豁免）。conformance 用 AST 扫描 import 机器校验。禁循环（模块不许 import registry）。

### MP-5 接入流程（SOP）
TASK 卡先行（验收标准 ≥3 可证伪，畸形样本预声明 N/A）→ 实现模块+`MODULE_META`+`test_<key>.py` → `test_protocol.py` conformance 全 PASS → pytest 全量绿 → TASKLOG 记一行。全程不碰内核文件。

### MP-6 拆卸规则（零残留）
删除 `<key>.py` + 其 `test_<key>.py` = 完全拆卸：CLI 子命令消失、docstring 清单收窄、CI 自动适配；**其余模块行为 byte-identical**（拆卸即等价重构的反向操作，同用 parity 验证）。

### MP-7 契约自检（「符合规则」的可执行定义）
`tests/test_protocol.py` 对注册表全量模块执行 conformance：META 必填字段与类型、key≡文件名、key 唯一且合规、cli_key↔main 对应、无 BROKEN、无横向依赖。**conformance 全 PASS = 接入合法**——接入与否不是评审员的主观判断，是断言结果。

### MP-8 规则编辑性（本协议自身的治理）
规则逐条编号（MP-n），每条可独立修订而不牵连其他条目；修订必须 TASKLOG 留一行（改了什么/为什么/是否收紧）；**只许收紧不许放松**（三红线继承）。协议版本号随实质修订递增（v1 → v1.1 → v2）。

### MP-9 保留字与歧义
1. 保留 key：内核五文件名 + `__init__`；
2. 子命令名与文件名歧义如实文档化：`binowl map x.exe` 中 `map` 永远优先按子命令解析（历史行为），当前工作目录同名文件会被遮蔽——已知限制，不修复不改语义；
3. `mcp` 子命令归内核（MP-0），模块不得声明 `cli_key="mcp"`。

## 已知限制（v1 如实）

- **MCP 工具仍是内核门面**：`binowl_info` / `binowl_map` 是 mcp.py 手写的聚合工具，非模块级自动暴露。模块级 MCP 自动面（声明即出 MCP 工具）留 v2——避免 v1 过度设计；
- registry 收集 meta 需导入全部模块（KB 级 stdlib 成本，实测 <50ms）；
- 拆卸/BROKEN 模块的子命令落到默认文件分诊：`binowl map <file>` 实测报 argparse 级 "unrecognized arguments" exit 2（v2 可加「模块已拆卸」专报）；
- **MP-3④ 的 pytest_ignore_collect 对显式指定的文件参数不生效**（pytest initpath 语义：用户点名即收集）——`pytest tests/`（CI 同款目录扫描）正常跳过并明示理由；拆卸后单点调用 `pytest tests/test_map.py` 会 ImportError，属 pytest 设计行为，如实记录（2026-12-01 沙盒实证：拆卸 map → 51 用例随动跳过，其余 161 全绿）；
- **conformance 是格式闸不是语义闸（结构性边界，2026-12-07 立项声明）**：接入合法性 = conformance 全 PASS，仅证明「符合 MP-0~MP-9 的结构契约」，**不证明模块语义善意**——「格式合规但行为恶意」的模块对协议面不可见（外部实证参照：claw-code CVE-2026-128115，合法 mcpServers 配置在 prompt 前即执行命令）。未来接外部模块须在格式闸之外另建来源审计层（声誉/签名/沙盒试运行），当前 v1 不内置，边界如实声明。

## 修订记录

| 版本 | 日期 | 变更 | TASKLOG |
|---|---|---|---|
| v1 | 2026-12-01 | 初版十条 + registry.py + conformance + 零注册改造（cli 分发块 4→1、docstring 清单废除、conftest FOLLOWS_MODULE） | 2026-12-01 行 |
| v1.1 | 2026-12-07 | 已知限制 +1：conformance 格式闸/语义闸边界声明（claw-code CVE-2026-128115 外部实证触发；来源审计层留 v2 外部模块接入时设计） | 2026-12-07 行 |
