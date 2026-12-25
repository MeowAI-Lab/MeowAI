# 模板 2：纯 Harness 模板 — 工程设计清单

> **一句话定位**：极简 `while` 循环，重型外围载具  
> **适用业务**：无法提前穷举步骤的高自治任务（Coding Agent、复杂排障运维、深度调研、数据分析与文档生成）  
> **技术栈基线**：零重型图编排框架（~80 行透明手写 `while` 循环 + `RecoveryState`）+ 沙箱工作区（ACI 原子工具 / `Sandbox as a Tool`）+ 分层压缩与 Prompt Cache 稳定性监控 + 确定性 Hooks/权限/`PlanMode` + `SKILL.md` 懒加载 + `Subagent` 隔离 + 强制客观验证器（Verifier）

---

## 一、核心架构蓝图：极简主循环 + 重型外围载具

```text
┌──────────────────────────────────────────────────────────────────────────────┐
│                 受信任宿主机控制面（Trusted Host Harness）                     │
│  密钥 / 凭据 / 模型网关 / 审批决策 / 账单与审计永远留在宿主，绝不进入沙箱       │
├──────────────────────────────────────────────────────────────────────────────┤
│  1. 极简主循环核心（~80 行透明 while True + RecoveryState 微观保命机）          │
│     • has_tool_use(blocks) 续行判据 + 6 类 stop_reason + 1-to-1 ID 配对       │
│     • 四维硬预算（步数/Token/Fraction精确美元/墙钟）+ LOOP_DETECTED 熔断       │
├──────────────────────────────┬───────────────────────────────────────────────┤
│  2. 上下文与缓存引擎          │  3. 确定性 6+4 钩子与权限/PlanMode 门禁       │
│  • 静态前缀 + GSSC 6 抽屉锚点 │  • SessionStart / UserPromptSubmit            │
│  • Prompt Cache 字节Diff监控 │  • PreToolUse（AST拆Shell/路径锁/PlanMode写锁）│
│  • 四步压缩(卸载→迟滞→微压→摘)│  • PostToolUse（秒级Lint/大输出告警/审计）     │
│  • truncate防413 + L1红线不压 │  • PreCompact / Stop（强制 Verifier 验收）     │
├──────────────────────────────┼───────────────────────────────────────────────┤
│  4. 知识与长程脚手架          │  5. 上下文隔离协作层（按需开启）               │
│  • SKILL.md L1/L2/L3 懒加载  │  • 默认单层空白 Subagent（depth=1 + 4要素Brief）│
│  • scripts/ 零上下文确定性执行│  • 多写者隔离 git worktree（Fail-Closed）     │
│  • 四文件(AGENTS/PLANS/GOALS)│  • 进阶按需升 Dynamic Workflows / Dispatcher   │
└──────────────┬───────────────┴───────────────────────┬───────────────────────┘
               │ 受控工具协议（零凭据）                  │ 独立只读/双容器判分
               ▼                                       ▼
┌────────────────────────────────────┐  ┌──────────────────────────────────────┐
│ 6. 沙箱工作区（Sandbox as a Tool）   │  │ 7. 强制客观验证器（Separate Verifier）│
│ • ACI原子工具: Read/Edit/rg/Shell  │  │ • 编译/类型/Lint/单测子采样/业务不变量│
│ • 可选 CodeAct / PTC / 浏览器 MCP  │  │ • 报错即Prompt([VIOLATION]+[FIX])    │
│ • OS /sandbox 或 gVisor/MicroVM    │  │ • 双容器/只读测试隔离防Reward Hacking │
│ • 默认断网 + 只读根盘 + 资源硬配额   │  │ • 四探针(oracle/nop/mutant/shortcut) │
└────────────────────────────────────┘  └──────────────────────────────────────┘
```

### 推荐目录骨架（零框架依赖，模块正交可替换）

```text
pure_harness_agent/
├── loop/
│   ├── engine.py            # 极简 while 主循环、6 类 stop_reason、tool_call_id 配对与优雅收尾
│   ├── recovery.py          # RecoveryState：max_tokens 二阶恢复、429/529 退避切换、prompt_too_long 急救
│   ├── budget.py            # 四维硬预算控制器（Fraction 精确美元 + Fail-Closed + LOOP_DETECTED）
│   └── session.py           # JSONL 转录持久化、/rewind 四模式草稿回退与 busy_input_mode 队列
├── context/
│   ├── prompt_builder.py    # 静态前缀 / 半静态 / 动态尾部装配（GSSC 6 抽屉 + @file 懒指针）
│   ├── cache_monitor.py     # Prompt Cache 命中率监控 + 连续两轮字节前缀 Diff 巡检告警
│   ├── compaction.py        # 四步分层压缩（offload → 迟滞 snip → 锯齿 micro → 头尾不动 summary）
│   └── artifacts.py         # .task_outputs/ 大输出落盘卸载与 TTL 回收
├── hooks/
│   ├── registry.py          # 6+4 生命周期钩子注册表（command 确定性脚本 + prompt 轻模型双引擎）
│   ├── policy.py            # 声明式 YAML/Starlark 权限、tools vs allowed_tools、tree-sitter Shell AST
│   └── plan_mode.py         # PlanMode 物理写锁状态机（只读探索 → 方案审批 → 解锁写权限）
├── tools/
│   ├── registry.py          # 静态全集工具定义（固定排序保缓存）与错误自愈格式化
│   ├── fs_edit.py           # Read(行范围) / Edit(精确替换+乐观锁) / ApplyPatch / Glob / rg
│   ├── shell.py             # 显式 workdir、硬超时、进程组清理(killpg)、输出截断与破坏性命令黑名单
│   └── codeact.py           # 可选 Python CodeAct/PTC（import 白名单 + excluded 降载）
├── sandbox/
│   ├── interface.py         # 统一 Sandbox / OpenEnv 四原语接口（reset/step/state/close）
│   ├── local_os.py          # 本地 OS 级沙箱适配（macOS Seatbelt / Linux Bubblewrap+seccomp）
│   └── remote_vm.py         # 生产零密钥远程沙箱适配（Docker/gVisor/E2B/Modal/Daytona + finally 清理）
├── skills/
│   ├── loader.py            # SKILL.md L1 frontmatter 索引、L2 按需注入、L3 scripts/ 零上下文执行
│   └── scaffolding.py       # AGENTS.md / PLANS.md / GOALS.md 四文件长程引导与冒烟开机仪式
├── subagents/
│   ├── runner.py            # 单层空白 Subagent（depth=1、剥离派生工具、四要素 Brief、disallowedTools）
│   ├── worktree.py          # 宿主专管 git worktree 并发写隔离（Fail-Closed，不暴露 remove 给模型）
│   └── workflow.py          # 可选轻量 Dynamic Workflows（parallel 闭环 + SHA-256 WorkflowJournal）
├── verifier/
│   ├── stop_gate.py         # Stop Hook 强制验收闸门 + /goal 独立无工具判断器 + 双逃生出口
│   ├── harbor_runner.py     # Separate Verifier 双容器/只读测试隔离（nobody + python -I）
│   └── probes.py            # Verifier 反向质检四探针（oracle / nop / mutant / shortcut + reward_valid）
├── telemetry/
│   └── otel.py              # OTel GenAI 追踪、单侧记账、Trace 归因与 Headless CI 输出协议
└── evals/                   # Harness-Aware 三层评测集（Mock 单测 / 红队 / 真实全量 Harness pass^k）
```

---

## 二、按实际开发流程拆解的设计清单（8 阶段）

### 阶段 0：任务定界、V0 基线与“为什么纯 Harness”核验

- [ ] **确认真正属于高自治不可穷举场景**：明确目标任务是否无法事先画死 DAG（如修未知 Bug、跨多日志排查根因、多源深度调研、探索性数据分析）。若核心路径固定合规（如订单审批/退款），应回退选用 [模板 1](./TEMPLATE1_DESIGN_CHECKLIST.md)。
- [ ] **确认“客观 Verifier”存在性（成败第一性前提）**：提前找齐任务的机器可验证信号（编译器、单测、SQL 对账不变量、Schema 校验、数据总账核对）——工程实证表明外部验证反馈解释任务成败方差的 `R² = 0.94–0.99`。没有客观 Verifier 的场景不要盲目追求高自治循环。
- [ ] **坚持零重型框架与 V0 最小可用起步**：先跑通“~80 行 `while` 循环 + `Read`/`Edit`/`rg`/`Shell` 4 个原生工具 + 本地沙箱 + 单测 Verifier”的 V0 闭环，再逐层加装压缩、Cache 监控、Hooks、Skills 与 Subagent，避免一上来造黑盒框架稀释旗舰模型推理上限。
- [ ] **提前定好“模型-载具耦合”测试基线**：同一模型换一套 Harness 往往拉出 **40+ pp** 的表现差；从第一天起就把模型快照 ID 与 Harness 配置绑在一起评测，不把模型能力和工具契约分开孤立调优。

---

### 阶段 1：极简 `while` 主循环与微观保命状态机

- [ ] **严格按内容块判定循环续行**：主循环是否继续执行工具，**必须检查响应体中是否真实存在工具调用块**（`has_tool_use(blocks)` / `type == "function_call"`），**绝不能仅靠 `stop_reason == "tool_use"` 判断**（部分流式/代理或混合输出场景会出现不一致）。
- [ ] **完整分支处理 6 类 `stop_reason`**：显式兜底 `stop`/`end_turn`（进入 Stop Hook 验收）、`tool_calls`/`tool_use`（派发工具）、`pause_turn`（原样续传未完成服务端回合）、`requires_action`（交接外部审批/动作）、`length`/`max_tokens`（走截断恢复，**严禁强行 `json.loads` 解析半截工具参数**）、`content_filter`/`refusal`（触发合规审计或安全 Fallback）。
- [ ] **协议级严格配对与推理态无损回传**：保证每个 `tool_use_id` / `tool_call_id` 都有唯一对应的 `tool_result`（即使工具被 Hook 拦下或报错也必须补齐错误回执，绝不漏回导致下轮 API 400 崩溃）；跨工具轮次完整保留并原样回传模型专属 `thinking` / reasoning signature 块（切模型 Fallback 时再显式剥离）。
- [ ] **四维引擎硬预算（与单轮 API `max_tokens`/`timeout` 严格解耦）**：
  - `max_steps`（最大主循环轮数）、`max_total_tokens`、`max_wall_seconds`（单任务总墙钟上限）；
  - `max_cost_usd`：基于 `fractions.Fraction` 精确核算美元 + **底层 SDK 强制 `max_retries=0`** + 调用前最坏情况事前 `reserve` + 异常/超时 **Fail-Closed 永久 `block()` 不退预扣** + 严守 **`output_tokens` 已含 `reasoning_tokens` 绝不重复累加**；
  - **死循环检测（`LOOP_DETECTED`）**：维护规范化 `(tool_name, args_hash)` 的 `failed_calls` 集合与连续报错计数器，同类失败达阈值直接由代码层硬熔断（*“文件用来思考，引擎用来兑现承诺”*）。
- [ ] **内建 `RecoveryState` 微观故障恢复机与三类错误分流**：
  - **`max_tokens` 截断二阶恢复**：先自动拉高输出上限重试（如 8K→16K），仍截断再喂入受次数上限约束的 `CONTINUATION_PROMPT`；
  - **通道容灾**：`429` 指数退避 + 随机抖动；`529`/5xx 连续 2 次触发切 Fallback 模型；
  - **`prompt_too_long` 急救**：立刻触发单次 `reactive_compact` 急救压缩后重试（单轮限 1 次防无限压缩死循环）；
  - **三类错误分流**：瞬态基建错（引擎静默退避）vs 工具参数/业务错（返回结构化可操作错误让模型自纠）vs 认证/预算/安全红线错（立即 Fail-Closed 终止）。
- [ ] **触顶优雅收尾与并发输入治理**：
  - 达到 `max_steps` 时不要直接静默抛异常，再做最后 1 次 `tool_choice="none"` 调用让模型基于已收集证据汇总当前进展与阻塞点；
  - 长程会话支持 `busy_input_mode`（`interrupt` 即时打断 vs `queue` 排队执行），以及双轨状态保存：**草稿反悔用 `/rewind` 四模式**（全回退 / 只回对话 / 只回代码 / 从此处摘要，牢记其不管 Bash 外部副作用、无 `redo`），**正式节点必须打干净的 `git commit`**。

---

### 阶段 2：沙箱工作区与模型工学工具箱（ACI + Sandbox as a Tool）

- [ ] **设计高信噪比原生原子工具（ACI 优先，宁精勿滥）**：
  - **`Read`（按行区间读）**：强制带行号输出与默认行数上限，禁止一次 `cat` 整份万行日志；
  - **`Edit` / `ApplyPatch`（默认局部精确替换）**：日常 90% 源码修改用精确 `old_str`→`new_str` 局部替换（带歧义检测），批量跨块改用容错 Diff Patch；仅新建或 ≤150 行短文件允许整文件重写（防模型偷懒写 `// ...省略`）；**强制 Read-before-Write 乐观锁校验**（记录文件 mtime/hash，写入前核对未漂移）；
  - **`Glob` + `rg`（动态实时检索优先）**：在代码探索与排障场景中，直接用 `glob`/`rg` 实时搜盘在精度与时效性上显著优于易过时的静态向量 Code RAG；
  - **`Shell`（工程化强管控终端）**：强制显式 `workdir`、单命令墙钟超时、`Popen(..., start_new_session=True)` + `os.killpg` 整棵进程组防孤儿泄漏、stdout/stderr 截断落盘；**物理拦截破坏性工作区命令**（如 `git reset --hard`、`git checkout --`、`rm -rf /`）；
  - **`TodoWrite`（任务外化）**：让模型把多步拆解与状态外化为结构化清单，供尾部注意力复述；
  - **可选 CodeAct / PTC**：面对数据分析、日志聚合或大批量过滤，提供受限 Python 执行器，强制白名单 `additional_authorized_imports=[...]`，若使用托管 PTC 配置 `response_inclusion="excluded"` 避免中间巨量数据污染上下文。
- [ ] **落实“Sandbox as a Tool”零密钥物理分家**：
  - **受信任宿主独占**：主循环、API Key、数据库密码、企业内网凭据、Hooks 与审批状态机**永远不进沙箱**；
  - **沙箱退化为纯算力面**：仅向宿主暴露最小受限接口（`Manifest` + `Shell()` + `ApplyPatch()`），云端自托管回连只发极小权限短效 Executor Token；
  - **本地必补 OS 级 `/sandbox`（Seatbelt / Bubblewrap）**：纯应用层写死 `Read(*.env)` Deny 规则会被模型调 `Bash` 执行 `cat .env` 瞬间绕过，必须靠内核/OS 级沙箱锁死读写目录与网络。
- [ ] **生产容器六项硬加固与“三层同镜像”演进**：
  - 隔离层级按威胁选型：本地单人开发用 OS 沙箱 → 内网受控脚本用加固 Docker → **多租户/不可信代码/无人值守 CI 必用 gVisor 或 Firecracker MicroVM（E2B / Modal / Daytona）**；
  - 六项硬参数基线：`--network none --cap-drop all --security-opt no-new-privileges --pids-limit 64 --read-only` + 只读输入/受限 `tmpfs` 输出物理分离 + CPU/内存/磁盘/输出字节硬限；若因拉包或调接口需联网，走外部 TLS Egress Proxy 域名白名单并警惕 **Port 53 DNS 隧道外泄**；
  - 同一份 Dockerfile 平滑跨 Tier 1（Docker 单机）→ Tier 2（Modal 等 Serverless 沙箱）→ Tier 3（K8s Pod-per-Session + Redis 租户校验 + Standby 预热池）；
  - **生命周期零泄漏**：删除云端 API Session 不会自动关停底层算力，所有沙箱创建必须包在 `try...finally` 显式销毁；
  - **严明安全边界**：切勿把 `git worktree`、`os.killpg`、`env -i` 或应用层命令白名单当成安全沙箱（它们只解并发与防误操作，防不住内核/宿主机越权）；有离线评测/RL 规划时提前封装 **OpenEnv 四原语（`reset`/`step`/`state`/`close`）** 实现一套环境三处复用。

---

### 阶段 3：分层上下文压缩与 Prompt Cache 稳定性监控

- [ ] **严格分层装配上下文（三层前缀 + GSSC 6 抽屉首尾双锚点）**：
  - **绝对静态头部（Prefix Cache 圣地）**：固定 System Prompt + L1 不可压缩安全红线 + **固定顺序、永不中途增删的 `tools` 全集定义**。严禁在头部放当前时间戳、随机数、请求 ID 或每轮变化的状态；
  - **半静态中段**：项目静态规则（`AGENTS.md`）与激活的 Skill 正文；
  - **动态尾部**：当前对话、用户提及 `@file` 时先注入 `<system-reminder>` 路径指针按需懒读（不盲目全量内联），并在**尾部追加 `Todo Recap` 与当前目标提醒**——利用头尾双锚点对抗 RoPE 中段衰减与稀疏注意力剪枝。
- [ ] **上线 Prompt Cache 稳定性监控（模板 2 的头号成本防线）**：
  - 每轮记录并看板展示 `cache_hit_ratio = cache_read_input_tokens / (input_tokens + cache_read_input_tokens)`；
  - **内建“连续两轮字节前缀 Diff 巡检器”**：自动对比第 `t` 轮与第 `t-1` 轮请求体前缀序列化字节，一旦公共前缀在意外位置断裂（如动态改写了 tool schema、重排了字段或头部混入动态变量），CI 直接报错、线上立刻告警；
  - **修正真实水位计算公式**：触发压缩的 Token 水位**必须累加 `input_tokens + cache_read_input_tokens`**（以及多段返回时的 `usage.iterations`），只看 `input_tokens` 会导致水位永远偏低直至骤然报 `prompt_too_long`。
- [ ] **实现四步“确定性优先”分层压缩管线（能算术清理绝不烧模型摘要）**：
  1. **Step 1 — `tool_result_budget`（大结果落盘卸载 Offloading）**：单条工具输出超过阈值（如 >30K 字符 / >2K 行 / >50KB）自动写入 `.task_outputs/<id>.log`（配定期 TTL 清理），上下文仅留头尾预览 + 路径与行号提示；
  2. **Step 2 — `snip_compact`（迟滞区间批量归档）**：设定**迟滞区间（Hysteresis，例如积攒到 50 轮才一次性裁回 30 轮）**，杜绝 50→49→50 锯齿抖动轮轮击穿缓存；归档全量历史采用独占 **`"x"` 模式**写入 `.transcripts/*.jsonl` 防覆盖；**铁律：绝不劈开 `tool_use` 与 `tool_result` 原子对**；
  3. **Step 3 — `micro_compact` + `fit_tool_results`（保护未读 + 锯齿批清）**：保护模型本轮尚未读过的最新工具结果，保留最近 `KEEP_RECENT_RESULTS = 3` 条，更早的只读工具输出批量压缩为路径/摘要占位符；
  4. **Step 4 — `compact_history` + `reactive_compact`（头尾不动压中段 + 急救）**：
     - 仅当前三步仍超水位或收到 `prompt_too_long` 时调 LLM 压缩，坚持**保头留尾只压中段**（如保头 3 轮 + 留尾 4 轮）；
     - 压缩后由**确定性代码在摘要最顶部硬拼 `<original_question>`**（防多轮压缩后目标漂移）；
     - 摘要标记为只读快照，**严禁对已有摘要递归二次摘要**（防信息雪崩）；
     - **客户端必须执行 `truncate_to_last_compaction()`** 截断旧消息，防止即便开了服务端摘要、客户端仍持续发送历史消息导致 32MB `413` 载荷炸裂；
     - **安全红线永不进压缩层（OpenClaw 事故教训）**：一切权限禁令、安全边界必须常驻不可压缩的 L1 System 与独立 Hook 层，绝不依赖“压缩摘要还记得红线”。
- [ ] **建立 Context Rot（上下文腐化）熔断纪律**：监控同一问题是否连续经历 **> 2 次人工纠正或测试返工**，一旦触发立即建议/执行 `/rewind`、`/clear` 或切干净子 Agent 重开，绝不在充满错误尝试的脏上下文里继续盲打补丁。

---

### 阶段 4：确定性 Hooks、权限治理与 `PlanMode` 物理锁

- [ ] **落地主循环零侵入的 6+4 生命周期 Hooks 注册表**：
  - **6 大必选钩子**：`SessionStart`（环境检查/注入基线）→ `UserPromptSubmit`（自动补 Git 分支/工单号、拦截误贴密钥）→ `PreToolUse`（权限门禁/参数改写/危险命令拦截）→ `PostToolUse`（单文件自动 Format/Lint + >100K 字符大输出告警 + 审计落盘）→ `PreCompact`（压前保存关键未决决策与转录）→ `Stop`（强制 Verifier 验收与未达标强制续轮）；
  - **4 大生产扩展钩子**：`PermissionRequest`（弹窗前自动裁决）、`Notification`（长任务挂起/待审批推送 IM）、`SubagentStop`（子代理交付验真）、`SessionEnd`（资源清理与审计封存）。
- [ ] **确立 Hooks 双引擎、退出码契约与快慢分层铁律**：
  - **`command`（零 Token 毫秒确定性脚本）**管路径黑名单、命令审计与格式化；**`prompt`（轻量模型语义判定）**管正则写不死的验收完整性或复杂合规边界；
  - 规范 `stdin` JSON 输入与退出码协议：**`exit 0`** 放行且支持输出 `updatedInput`（强制补安全参数）或 `additionalContext`；**`exit 2`** 硬阻断并将 `stderr` 原文喂回模型触发自纠；**铁律：任何钩子返回的 `allow` 永不可绕过全局 `deny`/`ask` 规则**；
  - **快慢分层**：`PostToolUse` 只跑**秒级单文件**格式化/Lint；**全量编译与单测**下沉至 `Stop` Hook；重型集成回归与红队扫描留给 CI。
- [ ] **严格分离 `tools` 与 `allowed_tools`，并实现 4 种权限模式与 `PlanMode` 物理锁**：
  - `tools` 定义静态能力全集（锁死不动保缓存），`allowed_tools` 控制当前阶段/角色免审批白名单；
  - 实现 4 种模式切换：`Default/Ask`、`Auto-Accept Edits`、**`PlanMode`（Harness 物理级写锁：在 `PreToolUse` 层强拦截全部文件写工具与含副作用的 Shell 命令，强迫 Agent 先只读探索、产出书面修改计划并经人类显式点击批准，再解锁写权限）**、`Bypass/YOLO`（**仅限零密钥断网 MicroVM 沙箱内允许开启，宿主机本地物理禁止**）。
- [ ] **堵死权限规则 4 个高频绕过漏洞**：
  1. **Shell 复合命令偷渡**：严禁纯正则匹配命令开头，用声明式 YAML/Starlark 规则 + **`tree-sitter` AST 解析**拆解 `&&`、`;`、`|`、`$()`、`bash -lc` 等子命令逐段校验；
  2. **路径穿越与兄弟目录前缀绕过**：一律用 `Path(target).resolve().is_relative_to(workspace_root.resolve())` 判定，拒绝 `../workspace-private` 与符号链接逃逸；
  3. **前缀空格匹配陷阱**：警惕 `Bash(ls*)` 误放行 `lsof`/`lsblk`，前缀匹配必须包含空格边界 `Bash(ls *)`；
  4. **MCP 权限盲信**：绝不轻信远端 MCP Server 自报的 `readOnlyHint=true`，外部 MCP 工具仍须纳管进本地工具白名单与高危审批流。

---

### 阶段 5：`SKILL.md` 懒加载与长程自治脚手架

- [ ] **设计三级渐进式披露（Progressive Disclosure）的 `SKILL.md` 引擎**：
  - **L1（元数据索引）**：启动仅加载所有 Skill 的 YAML frontmatter（`name` + `description`），**强制在 `description` 中显式写明 `USE FOR:` 与 `DO NOT USE FOR:`**，防止 Skill Description 冲突与提示劫持；
  - **L2（按需加载正文）**：任务命中后注入对应 `SKILL.md` 正文，支持高阶键管控——`allowed-tools`（激活期临时放权）、`model`（指定专属模型）、`context: fork`（隔离运行防污染）、`disable-model-invocation`（高危发布类 SOP 禁止模型自动拉起，仅限人工显式触发）与 `hooks(once: true)`；
  - **L3（确定性脚本与浅层引用）**：区分 **`Script(Run)`**（`scripts/` 源码零上下文消耗，宿主执行仅回传精简 `stdout`，一切算账/体检/格式校验下沉为脚本）与 **`Reference(Read)`**（`references/` 全文进上下文，深度严控 ≤1 跳防递归读取）；**所有外部第三方 Skill 视同可执行代码走安全审计**。
- [ ] **规避“Skills 缓存悖论”（不为了拆而拆）**：实证显示高频稳定单轮任务全量静态 Prompt 可达 ~87% 缓存命中，强拆动态 Skill 反而可能把缓存击穿到 ~1%、账单反涨 ~70%。仅当 SOP 库规模大、领域互斥、需跨仓库版本化分发或携带确定性脚本时，才放入懒加载 Skill（满足 4 大沉淀信号：同类 Prompt 贴 ≥3 次 / Review 反复纠同错 / 跨工具 SOP / 专家隐性排障经验）。
- [ ] **搭建四文件长程自治脚手架与跨窗口双阶段接力**：
  - `AGENTS.md`（精简至 **60–120 行**，只写项目构建测试命令、目录约束与硬规矩，**显式声明 Stale-doc 防腐原则**：文档与源码/测试冲突时一律以磁盘实证为准）；
  - `PLANS.md`（自包含活文档 ExecPlans，记录架构决策、当前进度与待解风险，支撑 7+ 小时跨窗口作业）；
  - `GOALS.md`（服务 `/goal` 长程目标闭环与客观验收清单）；
  - `PROMPTS.md`（随仓库入 Git 的角色与任务模板）；
  - **超长任务双阶段交接模式**：**Initializer Agent** 首轮搭建 `init.sh` + 结构化 `features.json`（比自由 Markdown 更抗误删改）+ `progress.txt` + Git 基线 → 后续每轮 **Execution Agent** 固定开机仪式（查目录/读日志 → 跑 **5–15 秒冒烟测试**确认主干未“一通电就冒烟” → 每次**仅认领 1 个特性** → 验证变绿后更新状态并打干净 `git commit`）。
- [ ] **规划持续熵管理（防止 AI 高速产出导致仓库腐化）**：配套后台定期 GC 重构清理、比对 Git 变更自动提 PR 修文档的 `Doc-gardening` 机制，以及每周 30 分钟规则/豁免白名单体检。

---

### 阶段 6：`Subagent` 上下文隔离与按需协作扩展

- [ ] **默认形态：一次性单层隔离 Subagent（守住“薄主会话”≤8K）**：
  - 主会话充当 **Thin Controller**（严禁亲自读 50 个大文件或把大日志倒回主上下文；大产物一律落盘按路径流转）；
  - 探索/检索/日志定位/独立 Code Review 委派给**空白 `messages[]` 的一次性 Subagent**，**默认剥离派生工具把嵌套深度锁死在 `depth = 1`**（防套娃失控）；
  - 每次委派必须传入**四要素 Brief**：① 明确目标与边界、② 期望输出结构/落盘路径、③ 允许使用的工具与目录、④ 禁止越界事项；子代理完工仅向主会话带回精炼结论或产物指针，且严格贯彻**“裁判与选手分离”**（写代码与写红灯测试/审查必须走不同干净上下文，防过拟合）。
- [ ] **提前堵死 Subagent 四大线上深坑**：
  1. **MCP 隐式丢失坑**：在子代理上显式配置 `tools` 白名单往往会把全局挂载的 MCP 工具一并剔除；若希望保留只读 MCP、仅禁用写操作，优先改用 **`disallowedTools`**；
  2. **权限越级继承坑**：严禁把父会话的 `bypassPermissions` 或放宽授权无条件继承给子代理，子代理应按最小权限重新收口；
  3. **后台异步局限**：`background: true` 的后台子代理无法中途弹出追问或发起交互式授权，必须保证其 Brief 自包含且工具全在免批白名单内；
  4. **并发写冲突与 Worktree 边界**：若需多个子代理同时修改同一代码仓，必须由宿主为其分配独立 **`git worktree`**（创建失败或工作树异常直接 **Fail-Closed** 拒跑）；**`remove_worktree` 永远由宿主掌管，不暴露给模型**，防未提交改动被误删。
- [ ] **严禁暴露轮询工具，并按克制阶梯按需升级**：
  - **绝不向模型暴露 `check_inbox` 类轮询工具**（模型会空转烧 Token），异步唤醒与结果收集一律由宿主事件循环代劳；
  - 按需升级路径：**单循环 → 一次性隔离 Subagent → 批量同构分片用 Dynamic Workflows**（Python `parallel([lambda x=x: ...])` 注意默认参数绑定防闭包晚绑定陷阱 + 0 Token 代码过滤汇总 + SHA-256 **`WorkflowJournal`** 断点重放）→ **超复杂长程项目再上三平面混合架构**（**`Dispatcher` + `state.json` 单写者控制平面**统筹调度计算平面与异步协作 Team）。

---

### 阶段 7：强制验证器（Verifier）、Harness-Aware 评测与无头运维

- [ ] **把客观验证焊死在 `Stop` Hook（反压闭环）**：
  - 主模型不再发起工具调用时，绝不直接宣告完工，先过 `Stop` Hook 强制验收链：**廉价静态检查（语法/类型/Lint）→ 确定性测试子采样（单机先跑 1%–10% 快测破解“时间盲区”，全量并发后置）→ 领域不变量校验（如数据分析总账核对、`Read-after-write`）→ 可选无工具独立 `/goal` 判断器**；
  - **“Linter 报错即 Prompt”**：所有自定义校验器输出强制采用 **`[VIOLATION] + [FIX] + [DOC]`** 结构，控制台抑噪（详尽日志落盘，仅回传精准错误行与路径），返回 `exit 2` 逼迫主循环自动修复；
  - **双出口防无限空转**：外部强制叠加全局 `max_turns` 与 `Stop` Hook 连续拦截次数上限，超限交还人类并保留现场，绝不把“无法判定”伪装成“已完成”。
- [ ] **构建防 Reward Hacking 的隔离验证防线（Harbor 铁律）**：
  - 严守核心安全法则：**“Agent 能写的地方不拿来当证据，Agent 能读到的东西都当成公开的”**；
  - 隐藏验收测试、黄金断言与判分脚本绝不放入 Agent 可写工作区（生产评测采用 **Harbor 双容器 `Separate Verifier`**，仅传递声明的 `artifacts`）；
  - 运行不可信候选脚本时实施三重降权加固：**降权至 `nobody` + `python -I` 隔离模式**（防 Agent 在工作目录伪造 `pytest.py` / `sitecustomize.py` 劫持导入）+ 报告目录仅 root 可写；**测试报告缺失一律判失败**（绝不单凭退出码 0 判过）。
- [ ] **Verifier 反向质检四探针与 Harness-Aware 三层评测**：
  - 每新增/修改一套 Verifier，先跑四探针质检：**`oracle`**（标准解必过）、**`nop`**（空改动必挂）、**`mutant`**（注错必拦）、**`shortcut`**（删断言/硬编码返回值必抓），并单独上报 **`reward_valid`** 把环境/网络故障从模型能力分里剥离；
  - 建立 **Harness-Aware 三层 CI 评测**：L1 零成本本地 Mock LLM 断言循环/预算/压缩/Hook 逻辑 → L2 红队安全与间接注入测试 → L3 在**完整生产 Harness**（含真实压缩、沙箱、缓存策略）下跑 **`pass^k`**（生产连续稳定性）与轨迹 6 项指标，绝不只看单次 `pass@1`。
- [ ] **无头 CI/CD 接入硬红线与全链路演进飞轮**：
  - 无头模式（Headless CLI / API）严防四连坑：① 必设 **`stdin=subprocess.DEVNULL`** 防终端挂死；② 隔离专属 `CONFIG_DIR` 防本机全局配置污染；③ 非交互密钥鉴权无 OAuth 弹窗；④ 结构化 JSON 输出加显式哨兵边界 + Schema 强校验，**非零退出或解析失败绝不静默伪装成“0 缺陷”**；
  - **CI 双 Job 凭据硬隔离铁律**：严禁在同一个执行不可信 PR/仓库代码的 Job 中同时暴露 `API_KEY` 与 `contents: write`（Job 1 断写权限、跳 Forked PR 只产 `.patch`/报告 Artifact；Job 2 无任何 LLM 密钥，校验 Artifact 路径白名单后凭最小写权限开 Draft PR）；
  - **全链路观测与三阶人工确认进化**：通过 OTel GenAI 采集每轮 Cache 命中率、工具失败率、压缩频次与单任务精确美元账单；沉淀排障与研发经验遵循 **`lesson`（单次教训）→ `pattern`（复现模式）→ `instinct`（固化进 Hook/Skill/规则）** 三级演进，每级晋升均须**人工确认**防错误自强化。

---

## 三、模板 1 vs 模板 2 核心设计分工对照

| 维度 | [模板 1：编排框架 + 可插拔 Harness 零件](./TEMPLATE1_DESIGN_CHECKLIST.md) | 模板 2：纯 Harness 模板 |
|---|---|---|
| **核心驱动** | LangGraph 确定性 `StateGraph` + Checkpointer | 零框架极简 `while` 循环 + `RecoveryState` |
| **设计重心** | 宏观合规主干、审批门 `interrupt()`、跨系统 Saga 幂等 | Prompt Cache 稳定性、四步压缩、沙箱 ACI、Hooks 与强制 Verifier |
| **安全与审批** | OPA/YAML + 独立审批门节点 + TOCTOU/双权威验签 | 6+4 Hooks + `PlanMode` 物理写锁 + AST Shell 解析 + OS/MicroVM 零密钥沙箱 |
| **上下文策略** | 局部节点 ≤5 步，按中间件插槽按需摘要 | 极长回合（几十～上百步），四步确定性优先压缩 + 字节 Diff 缓存守护 + 空白 Subagent 隔噪 |
| **验收机制** | `response_format` + 下游业务校验节点 | `Stop` Hook 强制客观验证 + Harbor 双容器/只读防作弊隔离 |
| **对应典型仓库** | `MeowFlow`（企业工单/财务审批/风控流） | `MeowHarness`（Coding Agent / 运维排障 / 深度调研 / 数据分析） |
