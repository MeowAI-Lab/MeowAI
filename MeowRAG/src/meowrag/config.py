"""MeowRAG ServiceSettings inheriting MeowCore fail-closed MeowBaseSettings."""

from __future__ import annotations

from typing import Literal

from meowcore.config_base import MeowBaseSettings
from pydantic import AliasChoices, Field
from pydantic_settings import SettingsConfigDict


class RAGSettings(MeowBaseSettings):
    model_config = SettingsConfigDict(env_prefix="MEOWRAG_", env_file=".env", extra="ignore")

    service_name: str = "meowrag"
    host: str = "127.0.0.1"
    port: int = 8000
    chunk_max_tokens: int = Field(default=512, ge=64, le=4096)
    chunk_overlap_tokens: int = Field(default=64, ge=0, le=512)
    chunk_strategy: Literal["recursive", "parent_child", "sentence_window", "semantic"] = "recursive"
    split_on_page_boundary: bool = True
    faq_cache_threshold: float = Field(
        default=0.93,
        ge=0.5,
        le=1.0,
        validation_alias=AliasChoices("MEOWRAG_FAQ_CACHE_THRESHOLD", "faq_cache_threshold"),
    )
    faq_cache_ttl_seconds: int = Field(
        default=3600,
        ge=10,
        le=86400,
        validation_alias=AliasChoices("MEOWRAG_FAQ_CACHE_TTL_SECONDS", "faq_cache_ttl_seconds"),
    )
    enable_self_query: bool = Field(
        default=False,
        validation_alias=AliasChoices("MEOWRAG_ENABLE_SELF_QUERY", "enable_self_query"),
    )
    enable_hyde: bool = Field(
        default=False,
        validation_alias=AliasChoices("MEOWRAG_ENABLE_HYDE", "enable_hyde"),
    )
    rerank_candidate_pool: int = Field(
        default=18,
        ge=4,
        le=100,
        validation_alias=AliasChoices("MEOWRAG_RERANK_CANDIDATE_POOL", "rerank_candidate_pool"),
    )
    post_retrieval_refinement: Literal["mmr", "rse"] = Field(
        default="mmr",
        validation_alias=AliasChoices("MEOWRAG_POST_RETRIEVAL_REFINEMENT", "post_retrieval_refinement"),
    )
    enable_pre_rerank_dedup: bool = Field(
        default=True,
        validation_alias=AliasChoices("MEOWRAG_ENABLE_PRE_RERANK_DEDUP", "enable_pre_rerank_dedup"),
    )
    enable_contextual_compression: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "MEOWRAG_ENABLE_CONTEXTUAL_COMPRESSION", "enable_contextual_compression"
        ),
    )
    compression_trigger_tokens: int = Field(
        default=6000,
        ge=200,
        le=64000,
        validation_alias=AliasChoices("MEOWRAG_COMPRESSION_TRIGGER_TOKENS", "compression_trigger_tokens"),
    )
    max_chunks_per_doc: int | None = Field(
        default=None,
        ge=1,
        le=20,
        validation_alias=AliasChoices("MEOWRAG_MAX_CHUNKS_PER_DOC", "max_chunks_per_doc"),
    )
    enable_pre_llm_refusal_gate: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "MEOWRAG_ENABLE_PRE_LLM_REFUSAL_GATE", "enable_pre_llm_refusal_gate"
        ),
    )
    enable_nli_faithfulness_gate: bool = Field(
        default=True,
        validation_alias=AliasChoices(
            "MEOWRAG_ENABLE_NLI_FAITHFULNESS_GATE", "enable_nli_faithfulness_gate"
        ),
    )
    synthesis_mode: Literal["stuff", "refine", "compact", "tree_summarize", "auto"] = Field(
        default="stuff",
        validation_alias=AliasChoices("MEOWRAG_SYNTHESIS_MODE", "synthesis_mode"),
    )
    strict_xml_fence_all_tools: bool = Field(
        default=False,
        validation_alias=AliasChoices(
            "MEOWRAG_STRICT_XML_FENCE_ALL_TOOLS", "strict_xml_fence_all_tools"
        ),
    )
    allowed_egress_domains: str = Field(
        default="",
        validation_alias=AliasChoices("MEOWRAG_ALLOWED_EGRESS_DOMAINS", "allowed_egress_domains"),
    )
    embedding_dimension: int = Field(
        default=1536,
        ge=8,
        le=16000,
        validation_alias=AliasChoices(
            "MEOWRAG_EMBEDDING_DIMENSION",
            "MEOW_LLM_EMBEDDING_DIMENSION",
            "embedding_dimension",
        ),
    )
    embedding_query_instruction: str = Field(
        default="",
        validation_alias=AliasChoices("MEOWRAG_EMBEDDING_QUERY_INSTRUCTION", "embedding_query_instruction"),
    )
    embedding_document_instruction: str = Field(
        default="",
        validation_alias=AliasChoices("MEOWRAG_EMBEDDING_DOCUMENT_INSTRUCTION", "embedding_document_instruction"),
    )
    embedding_task_type_mode: Literal["prefix", "gemini_task_type", "input_type"] = Field(
        default="prefix",
        validation_alias=AliasChoices("MEOWRAG_EMBEDDING_TASK_TYPE_MODE", "embedding_task_type_mode"),
    )
    spill_dir: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_SPILL_DIR", "spill_dir"),
    )
    state_dir: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_STATE_DIR", "state_dir"),
    )
    jwt_secret: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_JWT_SECRET", "jwt_secret"),
    )
    sqlite_path: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_SQLITE_PATH", "sqlite_path"),
    )
    database_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_DATABASE_URL", "DATABASE_URL", "database_url"),
    )
    redis_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_REDIS_URL", "REDIS_URL", "redis_url"),
    )
    meowwiki_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices("MEOWRAG_MEOWWIKI_URL", "MEOWWIKI_URL", "meowwiki_url"),
    )
    meowontology_url: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "MEOWRAG_MEOWONTOLOGY_URL", "MEOWONTOLOGY_URL", "meowontology_url"
        ),
    )
    enable_tc_rag_stack: bool = Field(
        default=True,
        validation_alias=AliasChoices("MEOWRAG_ENABLE_TC_RAG_STACK", "enable_tc_rag_stack"),
    )
    enable_atomic_apis: bool = Field(
        default=True,
        validation_alias=AliasChoices("MEOWRAG_ENABLE_ATOMIC_APIS", "enable_atomic_apis"),
    )
