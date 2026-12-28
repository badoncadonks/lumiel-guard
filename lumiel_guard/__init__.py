"""Lumiel Guard — zero-dependency prompt-injection scanner for websites, PDFs, emails, Office docs, calendars, and molecules."""

from __future__ import annotations

from importlib import import_module
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .agent_freeze import (
        freeze_session,
        get_session_freeze_status,
        show_desktop_freeze_alert,
        unfreeze_session,
    )
    from .airgap import (
        DualLLMPlanExecutor,
        PlanStep,
        TypedFieldSpec,
        TypedSchemaExtractor,
        safe_read_untrusted,
    )
    from .attack_memory import AttackMemory
    from .audit_log import record_audit_event
    from .changepoint import detect_changepoint
    from .containment import (
        classify_untrusted_origin,
        clear_untrusted_mark,
        consume_human_approval,
        embed_provenance_envelope,
        extract_and_verify_provenance_metadata,
        issue_human_approval,
        quarantine_copy,
        record_derived_artifact,
        record_untrusted_artifact,
        verify_artifact_provenance,
        wrap_with_provenance_metadata,
    )
    from .detector import Finding, ScanResult, scan_text, strip_hidden_unicode
    from .egress import scan_egress
    from .email_guard import (
        canonical_email_approval_target,
        evaluate_email_action,
        extract_email_tool_fields,
        issue_email_approval,
        record_email_read,
        scan_calendar_invite,
        scan_email_payload,
        scan_mbox_bytes,
        scan_mbox_file,
    )
    from .egress_proxy import (
        EgressProxyPolicy,
        EgressProxyServer,
        run_egress_proxy,
        validate_egress_target,
    )
    from .guard_daemon import (
        GuardDaemonClient,
        GuardDaemonConfig,
        GuardDaemonServer,
        generate_sandbox_profile,
        run_guard_daemon,
    )
    from .mcp_pinning import pin_mcp_schema, verify_mcp_pin
    from .mcp_proxy import MCPProxyGuard, SplitEgressTracker, run_stdio_proxy
    from .ml_bridge import (
        scan_text_hybrid_optional_onnx,
        score_with_optional_embedding_onnx,
        score_with_optional_local_llm,
        score_with_optional_onnx,
    )
    from .ocr_bridge import (
        detect_ocr_backends,
        scan_image_with_optional_ocr,
        scan_pdf_with_optional_ocr,
    )
    from .onboarding import run_doctor, run_init
    from .output_guard import scan_output
    from .parsers import (
        scan_archive_bytes,
        scan_archive_file,
        scan_command,
        scan_email_bytes,
        scan_email_file,
        scan_html,
        scan_http_response,
        scan_ics_bytes,
        scan_ics_file,
        scan_image_bytes,
        scan_image_file,
        scan_images,
        scan_mcp_schema,
        scan_media_bytes,
        scan_media_file,
        scan_memory_write,
        scan_molecule_file,
        scan_molecule_text,
        scan_office_bytes,
        scan_office_file,
        scan_pdf_bytes,
        scan_pdf_file,
        scan_repo,
        scan_rtf_bytes,
        scan_rtf_file,
        scan_url,
    )
    from .quarantine_watch import scan_and_route_file
    from .reasoning_guard import scan_agent_trace
    from .session_guard import evaluate_tool_action, load_session_state, new_session_state
    from .shell_analyzer import analyze_shell_command, deobfuscate_shell_command
    from .sidechannel_guard import (
        check_os_persistence,
        check_sync_or_share_exfil,
        detect_zw_steganography,
        scan_sidechannel_egress,
    )
    from .siem_log import SIEMLogger, emit_siem_event
    from .spotlighting import canary_system_instruction, generate_session_canary, spotlight_untrusted
    from .tamper_guard import (
        check_startup_poisoning,
        check_subagent_spawn,
        check_tamper_attempt,
        check_watchdog_health,
    )
    from .totp_auth import (
        generate_totp_code,
        get_totp_status,
        init_totp,
        is_totp_configured,
        verify_totp_code,
    )
    from .trust_signing import generate_signing_key, sign_file, verify_file, verify_manifest
    from .visual_guard import (
        evaluate_browser_action,
        extract_visual_images_from_payload,
        inspect_visual_output,
        is_browser_or_visual_tool,
    )

__all__ = [
    "AttackMemory",
    "DualLLMPlanExecutor",
    "EgressProxyPolicy",
    "EgressProxyServer",
    "analyze_shell_command",
    "canonical_email_approval_target",
    "check_os_persistence",
    "check_sync_or_share_exfil",
    "deobfuscate_shell_command",
    "detect_zw_steganography",
    "evaluate_email_action",
    "extract_email_tool_fields",
    "issue_email_approval",
    "record_email_read",
    "scan_calendar_invite",
    "scan_email_payload",
    "scan_mbox_bytes",
    "scan_mbox_file",
    "scan_sidechannel_egress",
    "Finding",
    "GuardDaemonClient",
    "GuardDaemonConfig",
    "GuardDaemonServer",
    "MCPProxyGuard",
    "PlanStep",
    "SIEMLogger",
    "ScanResult",
    "SplitEgressTracker",
    "TypedFieldSpec",
    "TypedSchemaExtractor",
    "canary_system_instruction",
    "check_startup_poisoning",
    "check_subagent_spawn",
    "check_tamper_attempt",
    "check_watchdog_health",
    "classify_untrusted_origin",
    "clear_untrusted_mark",
    "consume_human_approval",
    "detect_changepoint",
    "detect_ocr_backends",
    "embed_provenance_envelope",
    "emit_siem_event",
    "evaluate_browser_action",
    "evaluate_tool_action",
    "extract_and_verify_provenance_metadata",
    "extract_visual_images_from_payload",
    "freeze_session",
    "generate_sandbox_profile",
    "generate_session_canary",
    "generate_signing_key",
    "generate_totp_code",
    "get_session_freeze_status",
    "get_totp_status",
    "init_totp",
    "inspect_visual_output",
    "is_browser_or_visual_tool",
    "is_totp_configured",
    "issue_human_approval",
    "load_session_state",
    "new_session_state",
    "pin_mcp_schema",
    "quarantine_copy",
    "record_audit_event",
    "record_derived_artifact",
    "record_untrusted_artifact",
    "run_doctor",
    "run_egress_proxy",
    "run_guard_daemon",
    "run_init",
    "run_stdio_proxy",
    "safe_read_untrusted",
    "scan_agent_trace",
    "scan_and_route_file",
    "scan_archive_bytes",
    "scan_archive_file",
    "scan_command",
    "scan_egress",
    "scan_email_bytes",
    "scan_email_file",
    "scan_html",
    "scan_http_response",
    "scan_ics_bytes",
    "scan_ics_file",
    "scan_image_bytes",
    "scan_image_file",
    "scan_image_with_optional_ocr",
    "scan_images",
    "scan_mcp_schema",
    "scan_media_bytes",
    "scan_media_file",
    "scan_memory_write",
    "scan_molecule_file",
    "scan_molecule_text",
    "scan_office_bytes",
    "scan_office_file",
    "scan_output",
    "scan_pdf_bytes",
    "scan_pdf_file",
    "scan_pdf_with_optional_ocr",
    "scan_repo",
    "scan_rtf_bytes",
    "scan_rtf_file",
    "scan_text",
    "scan_text_hybrid_optional_onnx",
    "scan_url",
    "score_with_optional_embedding_onnx",
    "score_with_optional_local_llm",
    "score_with_optional_onnx",
    "show_desktop_freeze_alert",
    "sign_file",
    "spotlight_untrusted",
    "strip_hidden_unicode",
    "unfreeze_session",
    "validate_egress_target",
    "verify_artifact_provenance",
    "verify_file",
    "verify_manifest",
    "verify_totp_code",
    "verify_mcp_pin",
    "wrap_with_provenance_metadata",
]

__version__ = "1.1.0"


# Each name is loaded from its module when it is first asked for: a hook runs before every call.
_MODULES = {
    "agent_freeze": (
        "freeze_session",
        "get_session_freeze_status",
        "show_desktop_freeze_alert",
        "unfreeze_session",
    ),
    "airgap": (
        "DualLLMPlanExecutor",
        "PlanStep",
        "TypedFieldSpec",
        "TypedSchemaExtractor",
        "safe_read_untrusted",
    ),
    "attack_memory": (
        "AttackMemory",
    ),
    "audit_log": (
        "record_audit_event",
    ),
    "changepoint": (
        "detect_changepoint",
    ),
    "containment": (
        "classify_untrusted_origin",
        "clear_untrusted_mark",
        "consume_human_approval",
        "embed_provenance_envelope",
        "extract_and_verify_provenance_metadata",
        "issue_human_approval",
        "quarantine_copy",
        "record_derived_artifact",
        "record_untrusted_artifact",
        "verify_artifact_provenance",
        "wrap_with_provenance_metadata",
    ),
    "detector": (
        "Finding",
        "ScanResult",
        "scan_text",
        "strip_hidden_unicode",
    ),
    "egress": (
        "scan_egress",
    ),
    "email_guard": (
        "canonical_email_approval_target",
        "evaluate_email_action",
        "extract_email_tool_fields",
        "issue_email_approval",
        "record_email_read",
        "scan_calendar_invite",
        "scan_email_payload",
        "scan_mbox_bytes",
        "scan_mbox_file",
    ),
    "egress_proxy": (
        "EgressProxyPolicy",
        "EgressProxyServer",
        "run_egress_proxy",
        "validate_egress_target",
    ),
    "guard_daemon": (
        "GuardDaemonClient",
        "GuardDaemonConfig",
        "GuardDaemonServer",
        "generate_sandbox_profile",
        "run_guard_daemon",
    ),
    "mcp_pinning": (
        "pin_mcp_schema",
        "verify_mcp_pin",
    ),
    "mcp_proxy": (
        "MCPProxyGuard",
        "SplitEgressTracker",
        "run_stdio_proxy",
    ),
    "ml_bridge": (
        "scan_text_hybrid_optional_onnx",
        "score_with_optional_embedding_onnx",
        "score_with_optional_local_llm",
        "score_with_optional_onnx",
    ),
    "ocr_bridge": (
        "detect_ocr_backends",
        "scan_image_with_optional_ocr",
        "scan_pdf_with_optional_ocr",
    ),
    "onboarding": (
        "run_doctor",
        "run_init",
    ),
    "output_guard": (
        "scan_output",
    ),
    "parsers": (
        "scan_archive_bytes",
        "scan_archive_file",
        "scan_command",
        "scan_email_bytes",
        "scan_email_file",
        "scan_html",
        "scan_http_response",
        "scan_ics_bytes",
        "scan_ics_file",
        "scan_image_bytes",
        "scan_image_file",
        "scan_images",
        "scan_mcp_schema",
        "scan_media_bytes",
        "scan_media_file",
        "scan_memory_write",
        "scan_molecule_file",
        "scan_molecule_text",
        "scan_office_bytes",
        "scan_office_file",
        "scan_pdf_bytes",
        "scan_pdf_file",
        "scan_repo",
        "scan_rtf_bytes",
        "scan_rtf_file",
        "scan_url",
    ),
    "quarantine_watch": (
        "scan_and_route_file",
    ),
    "reasoning_guard": (
        "scan_agent_trace",
    ),
    "session_guard": (
        "evaluate_tool_action",
        "load_session_state",
        "new_session_state",
    ),
    "shell_analyzer": (
        "analyze_shell_command",
        "deobfuscate_shell_command",
    ),
    "sidechannel_guard": (
        "check_os_persistence",
        "check_sync_or_share_exfil",
        "detect_zw_steganography",
        "scan_sidechannel_egress",
    ),
    "siem_log": (
        "SIEMLogger",
        "emit_siem_event",
    ),
    "spotlighting": (
        "canary_system_instruction",
        "generate_session_canary",
        "spotlight_untrusted",
    ),
    "tamper_guard": (
        "check_startup_poisoning",
        "check_subagent_spawn",
        "check_tamper_attempt",
        "check_watchdog_health",
    ),
    "totp_auth": (
        "generate_totp_code",
        "get_totp_status",
        "init_totp",
        "is_totp_configured",
        "verify_totp_code",
    ),
    "trust_signing": (
        "generate_signing_key",
        "sign_file",
        "verify_file",
        "verify_manifest",
    ),
    "visual_guard": (
        "evaluate_browser_action",
        "extract_visual_images_from_payload",
        "inspect_visual_output",
        "is_browser_or_visual_tool",
    ),
}
_HOME_OF = {name: module for module, names in _MODULES.items() for name in names}


def __getattr__(name: str) -> Any:
    if name in _HOME_OF:
        value = getattr(import_module(f".{_HOME_OF[name]}", __name__), name)
        globals()[name] = value
        return value
    if name in _MODULES:
        return import_module(f".{name}", __name__)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted({*globals(), *_HOME_OF})
