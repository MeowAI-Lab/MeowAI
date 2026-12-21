# MeowVoice — 企业级「实时全双工语音 / 音视频」通用服务模板（`:8030`）

`MeowVoice` 是企业级 AI 模板矩阵的第 7 根独立支柱，专用于 **实时语音客服、合规智能外呼、现场摄像头辅助排障与实时音视频陪练助手**。

## 能力就绪度矩阵（Capability Readiness Matrix）

| 能力模块 | 当前状态 | 说明 |
| --- | --- | --- |
| 会话绑定一次性 `stream_token`、Twilio/Plivo 表单 Webhook 验签、Kill Switch 鉴权/Fail-Closed、Docker 环境变量对齐 | `Production-Ready` | 零主密钥泄露，全量通过安全负向门禁。 |
| OpenAI Realtime / Gemini Live WS 协议桥、Twilio Media Streams 双向 μ-law 编解码与 `clear`/`mark` 桥、`AiortcWebRtcPeerBridge`、`RedisVoiceSessionStore` | `Production-Ready` | 内置标准 JSON/音频帧协议桥；按需 `uv sync --extra webrtc` 启用 `aiortc`、`--extra production` 启用 Redis 跨副本会话。 |
| 双脑委派/串行级联/外呼混合状态机、VAD/截断参考管线、AG-UI SSE 与 WS 协议壳 | `Local-Reference` | 本地零 Docker 完整联调协议与控制流。 |

## 核心架构亮点

- **双引擎 + 2026 双范式 + 外呼混合漏斗**：
  - `Native S2S`（OpenAI Realtime / Gemini Live / Azure Voice Live 统一 Profile 适配 + 并行审计转写）
  - `Streaming Cascade`（VAD → Streaming STT → LLM Stream → 单连接 WebSocket Streaming TTS，修复工具执行期插话破坏 `function_call/function_response` 配对与取消死锁）
  - **2026 范式 A（双脑客户端委派）**：低延迟语音前台 + 强推理后端（`MeowFlow` / `MeowRAG` / `MeowWiki`），内置三级防漏委派兜底（Native → `MeowGate` 实时转写纠偏 → 1.8s 静音兜底）、单调 `revision` 先持久化与 `Echo Brief` 乱序口述复述
  - **2026 范式 B（低帧率多模态团队）**：严格 0.5–1 FPS 抽帧 + pHash >98% 去重 + 4 层 DoS 保护 + 实拍取证图与 AI 示意图物理隔离
  - **外呼混合漏斗**：高速分类器 + 确定性 FSM → 异议无缝交 LLM + `LegalComplianceSpeechStore` Top-1 法务话术原文硬替换
- **毫秒级打断与电信媒体物理**：
  - **Provisional Server VAD**（咳嗽/键盘噪声自动删除误触项并无缝续播不吞字）+ `0.25s` 预卷防吞首字
  - 双端精准 `PlaybackTracker`（浏览器 AudioWorklet 延迟校准 + 电话 160ms 运营商 Mark Pacer + 30ms 线性淡出 + CJK 字形标点权重截断 + 及时 GC 防泄漏）
  - 静音隐私硬复位（奇偶世代号 + `CaptureBoundary` + DSP 全清零 + 合成 Opus 静默包 + 控制队列满直接断线）
  - WebRTC Sideband 隔离（拒 3xx 重定向）+ Twilio HMAC-SHA1 / Telnyx Ed25519 防重放 / Plivo V3 / DTMF 1.5s & `#` + 跨副本会话接管
  - **Audio-Stripped AG-UI 1.0 SSE 控制总线**，无缝直连 `MeowConsole` (`:3000`)
- **防哑巴压缩、双轨 HITL、强合规与三阶评测**：
  - `AntiMuteAudioCompactor` 强制旧摘要使用 `role="system"` + `RetainedAudioBudget`（64 MiB + 跨采样率整数配额）+ 两阶段不可变 Voice↔Text 移交
  - 工具并发槽（`give_back`/`take_back` + `DeliveryFloor` + 1.2s 填充词）+ 独立无工具 `VoiceConsentVerifier` + `MeowConsole` HMAC-SHA256/Ed25519 L2 审批桥
  - Guardian 音频防注入、`strictReasoningTags`、`exact-speech-protocol`、PCI-DSS 零字节停录闸门、3 级 Kill Switch、`Fraction` 精确美元硬预算、OTel `metadata_only` 瀑布追踪
  - `Crawl → Walk → Run` 三阶语音评测（严格贯彻 `Transcript != ground truth` + `pass^k`）

## 快速上手（零 Docker / 零 API 费用）

```bash
uv sync --extra dev
uv run meowvoice info
uv run meowvoice eval --runs 3
uv run meowvoice serve --port 8030
```

## 质量与 CI 门禁

```bash
uv run pytest
uv run ruff check src tests
uv run mypy src
```
