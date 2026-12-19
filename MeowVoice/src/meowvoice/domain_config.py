"""Domain-agnostic injectable configuration contract for MeowVoice.

Vertical business applications (such as an external domain pack) inject brand name,
legal verbatim compliance scripts, exact-speech allowlists, and complexity hints here
without modifying MeowVoice core engine files.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class VoiceDomainConfig:
    """Injectable business-domain configuration for realtime inbound & outbound voice."""

    brand_name: str = "MeowVoice"
    default_tenant_id: str = "tenant_default"
    watermark_label: str = "AI生成语音/MeowVoice"
    opening_disclosure: str = (
        "您好，这里是 MeowVoice AI 语音助手，本次通话为保障服务质量将会录音，如需转人工请随时告知。"
    )
    default_fault_code: str = ""
    default_sku_code: str = ""
    default_site_label: str = ""
    complex_troubleshoot_hints: tuple[str, ...] = (
        "err-sys",
        "402",
        "故障",
        "异常",
        "审批",
        "政策",
        "赔偿",
        "合同",
        "方案",
        "预算",
    )
    exact_speech_allowlist: frozenset[str] = field(
        default_factory=lambda: frozenset(
            {
                "您好，这里是 MeowVoice AI 语音助手，本次通话将会录音，如需转人工请随时告知。",
                "系统已暂停通话录音以保护您的敏感信息。",
                "该高危操作已提交值班主管加密审批，请稍候。",
                "当前语音服务已进入应急保护模式，正在为您转接人工坐席。",
            }
        )
    )
