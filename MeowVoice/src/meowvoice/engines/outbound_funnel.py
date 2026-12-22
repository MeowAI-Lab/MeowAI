"""High-Throughput Outbound Calling Hybrid Funnel & Legal Compliance Speech Store (Ch17 §17.5)."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from enum import StrEnum


class OutboundFsmState(StrEnum):
    OPENING_DISCLOSURE = "opening_disclosure"
    RECORDING_CONSENT = "recording_consent"
    QUALIFICATION = "qualification"
    LLM_OBJECTION_HANDOFF = "llm_objection_handoff"
    PCI_SENSITIVE_CAPTURE = "pci_sensitive_capture"
    CLOSED_BOOKED = "closed_booked"
    CLOSED_DNC = "closed_dnc"


@dataclass(frozen=True)
class FastIntentClassification:
    intent: str
    confidence: float
    latency_ms: float = 12.0


class FastOutboundIntentClassifier:
    """Fast System-1 classifier slot (~60ms BERT/DeBERTa production interface, zero-dep local impl)."""

    RULES: tuple[tuple[str, tuple[str, ...], float], ...] = (
        ("do_not_call", ("不需要", "别打了", "挂了", "退订", "骚扰", "没兴趣"), 0.96),
        ("consent_yes", ("可以录音", "同意", "好的", "没问题", "行", "继续说"), 0.94),
        ("pci_payment", ("银行卡", "卡号", "对公账号", "验证码", "密码", "身份证"), 0.97),
        ("complex_objection", ("折扣", "优惠", "便宜", "方案", "对比", "预算", "条款", "承诺"), 0.92),
        ("book_callback", ("预约", "发资料", "安排顾问", "回访", "发邮件"), 0.93),
    )

    def classify(self, utterance: str) -> FastIntentClassification:
        text = utterance.strip().lower()
        for intent, keywords, conf in self.RULES:
            if any(kw in text for kw in keywords):
                return FastIntentClassification(intent=intent, confidence=conf)
        return FastIntentClassification(intent="ambiguous", confidence=0.55)


@dataclass(frozen=True)
class LegalScriptCheckResult:
    replaced: bool
    original_text: str
    final_text: str
    matched_script_id: str | None
    similarity_score: float
    reason: str


class LegalComplianceSpeechStore:
    """Zero-tolerance legal verbatim replacement store for regulated outbound calling (Ch17 §17.5)."""

    RISKY_PROMISE_PATTERNS = (
        re.compile(r"(?:私下返点|免审批|口头承诺|无条件退款|包过|保本|100%保证|绝对收益)"),
        re.compile(r"(?:[一二三四五六七八九十\d\.]+折|免费赠送|私下优惠)"),
    )

    STATIC_SAFE_FALLBACK = (
        "关于具体商务折扣与服务条款，需以正式书面报价单及合同约定为准，"
        "我可安排专属客户经理为您出具正式说明。"
    )

    def __init__(
        self,
        scripts: dict[str, str] | None = None,
        script_index_terms: dict[str, str] | None = None,
    ) -> None:
        self.scripts: dict[str, str] = (
            dict(scripts)
            if scripts is not None
            else {
                "LEGAL-POLICY-001": (
                    "所有商务价格与服务条款均以正式书面报价单及合同为准，"
                    "具体方案将由客户经理按流程核算后正式确认。"
                ),
                "LEGAL-DISCLOSURE-001": (
                    "您好，这里是 MeowVoice AI 智能语音助手，本次通话为保障服务质量将会录音，"
                    "如您同意请回复“好的”，随时可要求转接人工坐席。"
                ),
            }
        )
        self._script_index_terms: dict[str, str] = (
            dict(script_index_terms)
            if script_index_terms is not None
            else {
                "LEGAL-POLICY-001": "折扣 优惠 价格 条款 合同 报价 返点 口头承诺 退款 免审批",
                "LEGAL-DISCLOSURE-001": "AI 人工智能 录音 告知 同意 隐私",
            }
        )

    @staticmethod
    def _char_bigram_vector(text: str) -> dict[str, float]:
        cleaned = re.sub(r"[\s，。！？、,.!?]+", "", text.lower())
        vec: dict[str, float] = {}
        for ch in cleaned:
            vec[f"u:{ch}"] = vec.get(f"u:{ch}", 0.0) + 1.0
        for i in range(max(0, len(cleaned) - 1)):
            bg = f"b:{cleaned[i : i + 2]}"
            vec[bg] = vec.get(bg, 0.0) + 1.5
        return vec

    @classmethod
    def _cosine(cls, a: str, b: str) -> float:
        va = cls._char_bigram_vector(a)
        vb = cls._char_bigram_vector(b)
        if not va or not vb:
            return 0.0
        dot = sum(v * vb.get(k, 0.0) for k, v in va.items())
        norm_a = math.sqrt(sum(v * v for v in va.values()))
        norm_b = math.sqrt(sum(v * v for v in vb.values()))
        return dot / max(1e-9, norm_a * norm_b)

    def enforce_compliance(
        self,
        candidate_text: str,
        *,
        min_similarity: float = 0.08,
    ) -> LegalScriptCheckResult:
        """If candidate utterance makes risky/unauthorized claims, verbatim-replace with Top-1 legal script."""
        triggered = any(p.search(candidate_text) for p in self.RISKY_PROMISE_PATTERNS)
        if not triggered:
            return LegalScriptCheckResult(
                replaced=False,
                original_text=candidate_text,
                final_text=candidate_text,
                matched_script_id=None,
                similarity_score=1.0,
                reason="clean_non_regulated_utterance",
            )

        best_id: str | None = None
        best_score = -1.0
        for sid, script_text in self.scripts.items():
            indexed_doc = f"{script_text} {self._script_index_terms.get(sid, '')}"
            score = self._cosine(candidate_text, indexed_doc)
            if score > best_score:
                best_score = score
                best_id = sid

        if best_id is not None and best_score >= min_similarity:
            return LegalScriptCheckResult(
                replaced=True,
                original_text=candidate_text,
                final_text=self.scripts[best_id],
                matched_script_id=best_id,
                similarity_score=round(best_score, 4),
                reason="verbatim_top1_legal_replacement",
            )
        return LegalScriptCheckResult(
            replaced=True,
            original_text=candidate_text,
            final_text=self.STATIC_SAFE_FALLBACK,
            matched_script_id="STATIC_SAFE_FALLBACK",
            similarity_score=round(max(0.0, best_score), 4),
            reason="static_safe_fallback_replacement",
        )


@dataclass
class OutboundStepResult:
    state: OutboundFsmState
    handled_by: str
    spoken_text: str
    pci_pause_recording: bool = False
    compliance_replaced: bool = False
    matched_legal_script_id: str | None = None


@dataclass
class OutboundHybridFunnel:
    """Fast BERT/FSM outbound calling state machine with seamless LLM handoff & legal compliance."""

    classifier: FastOutboundIntentClassifier = field(default_factory=FastOutboundIntentClassifier)
    legal_store: LegalComplianceSpeechStore = field(default_factory=LegalComplianceSpeechStore)
    state: OutboundFsmState = OutboundFsmState.OPENING_DISCLOSURE

    def opening_prompt(self) -> OutboundStepResult:
        self.state = OutboundFsmState.RECORDING_CONSENT
        text = self.legal_store.scripts.get(
            "LEGAL-DISCLOSURE-001",
            "您好，这里是 MeowVoice AI 语音助手，本次通话将会录音，如需转人工请随时告知。",
        )
        return OutboundStepResult(
            state=self.state,
            handled_by="fsm_fast_path",
            spoken_text=text,
        )

    def step(
        self,
        user_utterance: str,
        *,
        llm_candidate_reply: str | None = None,
    ) -> OutboundStepResult:
        cls_res = self.classifier.classify(user_utterance)

        if cls_res.intent == "do_not_call":
            self.state = OutboundFsmState.CLOSED_DNC
            return OutboundStepResult(
                state=self.state,
                handled_by="fsm_fast_path",
                spoken_text="非常抱歉打扰您，已立即为您登记免打扰名单，祝您工作顺利，再见。",
            )

        if cls_res.intent == "pci_payment":
            self.state = OutboundFsmState.PCI_SENSITIVE_CAPTURE
            return OutboundStepResult(
                state=self.state,
                handled_by="pci_gate",
                spoken_text="为保护您的财务安全，系统已自动暂停通话录音与音频留存，请通过加密通道核验信息。",
                pci_pause_recording=True,
            )

        if self.state == OutboundFsmState.RECORDING_CONSENT and cls_res.intent == "consent_yes":
            self.state = OutboundFsmState.QUALIFICATION
            return OutboundStepResult(
                state=self.state,
                handled_by="fsm_fast_path",
                spoken_text="感谢您的同意！请问您本次需要了解服务方案、合同续签还是预约顾问回访？",
            )

        if cls_res.intent == "book_callback":
            self.state = OutboundFsmState.CLOSED_BOOKED
            return OutboundStepResult(
                state=self.state,
                handled_by="fsm_fast_path",
                spoken_text="好的，已为您预约专属顾问回访，并同步发送正式服务资料至贵司邮箱。",
            )

        if cls_res.intent == "complex_objection" or cls_res.confidence < 0.75:
            self.state = OutboundFsmState.LLM_OBJECTION_HANDOFF
            raw_reply = llm_candidate_reply or (
                "我们可以根据贵司具体需求安排专属顾问进一步沟通并出具正式方案。"
            )
            checked = self.legal_store.enforce_compliance(raw_reply)
            return OutboundStepResult(
                state=self.state,
                handled_by="llm_objection_handoff",
                spoken_text=checked.final_text,
                compliance_replaced=checked.replaced,
                matched_legal_script_id=checked.matched_script_id,
            )

        return OutboundStepResult(
            state=self.state,
            handled_by="fsm_fast_path",
            spoken_text="收到，请问您希望优先了解哪项服务细节或 SLA 响应标准？",
        )
