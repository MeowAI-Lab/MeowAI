"""Engine 1 exports: Deterministic-first extraction, Path A crop, EXIF strip & 0-LLM compliance rules."""

from meowgate.engines.extraction.compliance_rules import (
    CompiledPolicyBundle,
    ComplianceEvaluationResult,
    ComplianceRuleSpec,
    OfflinePolicyCompiler,
    RuleAssertionOutcome,
    ZeroLlmComplianceEngine,
)
from meowgate.engines.extraction.document_and_vision import (
    DeterministicInvoiceTableParser,
    ExtractionTier,
    InvoiceLineItem,
    MimeAndPageCostRouter,
    PageProbeResult,
    ParsedInvoiceRecord,
    compute_server_resized_size,
    estimate_vit_tokens,
    inject_vlm_placeholder_text,
    is_real_success,
    map_crop_to_original,
    strip_egress_file_metadata,
    strip_jpeg_exif_and_comments,
    strip_pdf_metadata_annotations,
)

__all__ = [
    "CompiledPolicyBundle",
    "ComplianceEvaluationResult",
    "ComplianceRuleSpec",
    "DeterministicInvoiceTableParser",
    "ExtractionTier",
    "InvoiceLineItem",
    "MimeAndPageCostRouter",
    "OfflinePolicyCompiler",
    "PageProbeResult",
    "ParsedInvoiceRecord",
    "RuleAssertionOutcome",
    "ZeroLlmComplianceEngine",
    "compute_server_resized_size",
    "estimate_vit_tokens",
    "inject_vlm_placeholder_text",
    "is_real_success",
    "map_crop_to_original",
    "strip_egress_file_metadata",
    "strip_jpeg_exif_and_comments",
    "strip_pdf_metadata_annotations",
]
