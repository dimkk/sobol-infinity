#!/usr/bin/env python3
"""Repository validation gate for dimkk/sobol-infinity.

Validates:
1. AgentX v2 capability index files (matryoshkas/*/agentx/capability-index.json)
2. AgentX v2 contract files (matryoshkas/*/agentx/contract.v2.yaml) + 1-for-1 parity
3. Matryoshka YAML manifests (matryoshkas/REGISTRY.yaml, matryoshkas/*/MATRYOSHKA.yaml)
4. INFINITY-XX proposal structure (proposals/INFINITY-*.md)
5. D1219-01 public-repository hygiene across agentx files and all text-suffixed files under the validation root
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

MAX_INDEX_BYTES = 2048

ALLOWED_SURFACES = frozenset({"cli", "mcp", "http", "library"})
ALLOWED_MUTABILITY = frozenset({"read_only", "mutating"})
ALLOWED_KINDS = frozenset(
    {
        "validate",
        "plan",
        "apply",
        "rollback",
        "verify",
        "doctor",
        "probe",
        "query",
        "discover",
        "other",
    }
)
ALLOWED_VERIFICATION_STATUS = frozenset({"NOT_RUN", "PASSED", "FAILED"})
ALLOWED_SCENARIO_STATUS = frozenset({"supported", "gated", "unsupported"})

INDEX_REQUIRED_KEYS = frozenset(
    {"version", "product", "surface", "capabilities", "truncated", "total"}
)
INDEX_ALLOWED_KEYS = INDEX_REQUIRED_KEYS | frozenset({"value", "verification"})
INDEX_VALUE_KEYS = frozenset({"audience", "outcome", "why", "not_for"})
INDEX_VERIFICATION_REQUIRED_KEYS = frozenset(
    {"method", "criteria", "status", "evidence"}
)
INDEX_VERIFICATION_ALLOWED_KEYS = INDEX_VERIFICATION_REQUIRED_KEYS | frozenset(
    {"drift_status", "freshness"}
)
INDEX_CAPABILITY_REQUIRED_KEYS = frozenset({"name", "intent", "mutability", "kind"})
INDEX_CAPABILITY_ALLOWED_KEYS = INDEX_CAPABILITY_REQUIRED_KEYS | frozenset(
    {"input_schema_ref", "requires_confirmation", "aliases"}
)

CONTRACT_REQUIRED_KEYS = frozenset(
    {
        "contract_version",
        "version",
        "provenance",
        "role_id",
        "mode",
        "tag",
        "product_id",
        "display_name",
        "inherited_from",
        "active_mechanisms",
        "value",
        "scenarios",
        "capabilities",
        "constraints",
        "verification",
        "feedback",
    }
)

CANONICAL_PROPOSAL_HEADERS = (
    "## 1. Проблема или возможность",
    "## 2. Предлагаемое решение",
    "## 3. Детали: как к этому пришли",
    "## 4. Результаты практической проверки",
    "## 5. Постановка задачи на реализацию",
)

# Historical pre-template v1 proposal preserved untouched on main.
LEGACY_PROPOSAL_FILES = frozenset({"INFINITY-01-sobol4-vs-sobol5.md"})

PRODUCT_NAME_RE = re.compile(r"^[a-z][a-z0-9-]{1,31}$")
CAPABILITY_NAME_RE = re.compile(r"^[a-z][a-z0-9_]{1,47}$")
INPUT_SCHEMA_REF_RE = re.compile(r"^[A-Za-z0-9_./:#-]{1,128}$")

TEXT_SCAN_SUFFIXES = frozenset({".md", ".yaml", ".yml", ".json", ".py", ".txt"})
SKIP_DIR_NAMES = frozenset({".git", "__pycache__", ".venv", "venv", "node_modules"})

# Hygiene patterns constructed from fragments to prevent self-match on this file.
_SECRET_PATTERN = re.compile(
    "(?:"
    + r"\bs" + "k-(?:(?:ant|proj|live|test)-)?[A-Za-z0-9_-]{20,}"
    + "|"
    + "gh" + "p_[A-Za-z0-9]{10,}"
    + "|"
    + "github" + "_pat_[A-Za-z0-9_]{10,}"
    + "|"
    + "AK" + "IA[0-9A-Z]{16}"
    + "|"
    + "BEG" + "IN[^\\n]*PRI" + "VATE KEY"
    + ")"
)
_LOCAL_PATH_REPO_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\" + "Us" + r"ers\\|[A-Za-z]:/" + "Us" + r"ers/|/" + "Us" + r"ers/)"
)
_LOCAL_PATH_STRICT_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\" + "Us" + r"ers\\|[A-Za-z]:/" + "Us" + r"ers/|/"
    + "Us" + r"ers/|/" + "ho" + r"me/)"
)
_UUID_PATTERN = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_MCP_THREAD_PATTERN = re.compile("mc" + r"p:[A-Za-z0-9_:%-]+")
_IPV4_PATTERN = re.compile(
    r"(?<![0-9A-Za-z._-])"
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
    r"(?![0-9A-Za-z._-])"
)
_EMAIL_PATTERN = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PLACEHOLDER_PATTERN = re.compile(
    r"\b(?:" + "TO" + "DO|" + "TB" + "D|" + "FIX" + "ME|" + "XX" + "X)" + r"\b"
)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_strict_int(value: Any) -> bool:
    return type(value) is int


def _rel(path: Path, root: Path) -> str:
    try:
        return path.relative_to(root).as_posix()
    except ValueError:
        return path.as_posix()


def _read_text_checked(
    path: Path,
    root: Path,
    *,
    allow_crlf: bool,
    errors: list[str],
) -> tuple[bytes | None, str | None]:
    rel = _rel(path, root)
    try:
        raw = path.read_bytes()
    except OSError as exc:
        errors.append(f"{rel}: failed to read file: {exc}")
        return None, None

    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"{rel}: UTF-8 BOM is forbidden")

    if not allow_crlf and b"\r" in raw:
        errors.append(f"{rel}: CRLF/CR line endings are forbidden (LF-only required)")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{rel}: invalid UTF-8: {exc}")
        return raw, None

    return raw, text


def _validate_with_jsonschema(
    data: Any,
    schema_path: Path,
    rel: str,
    errors: list[str],
) -> None:
    try:
        import jsonschema  # type: ignore[import-not-found]
    except ImportError:
        errors.append(
            f"{rel}: jsonschema package is required when schema path is supplied"
        )
        return

    try:
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        errors.append(f"{rel}: failed to load schema {schema_path}: {exc}")
        return

    validator = jsonschema.Draft202012Validator(schema)
    for err in sorted(validator.iter_errors(data), key=lambda e: list(e.path)):
        loc = ".".join(str(p) for p in err.path) or "<root>"
        errors.append(f"{rel}: schema error at {loc}: {err.message}")


def validate_capability_index(
    path: Path,
    root: Path,
    *,
    allow_crlf: bool,
    schema_path: Path | None,
) -> tuple[dict[str, Any] | None, list[str]]:
    errors: list[str] = []
    rel = _rel(path, root)
    raw, text = _read_text_checked(path, root, allow_crlf=allow_crlf, errors=errors)
    if text is None or raw is None:
        return None, errors

    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        errors.append(f"{rel}: invalid JSON: {exc}")
        return None, errors

    if not isinstance(data, dict):
        errors.append(f"{rel}: top-level JSON value must be an object")
        return None, errors

    keys = set(data.keys())
    missing = sorted(INDEX_REQUIRED_KEYS - keys)
    if missing:
        errors.append(f"{rel}: missing required keys: {', '.join(missing)}")

    extra = sorted(keys - INDEX_ALLOWED_KEYS)
    if extra:
        errors.append(f"{rel}: forbidden extra keys: {', '.join(extra)}")

    version = data.get("version")
    if not _is_strict_int(version) or version not in (1, 2):
        errors.append(f"{rel}: version must be integer 1 or 2")

    product = data.get("product")
    if not isinstance(product, str) or not PRODUCT_NAME_RE.match(product):
        errors.append(f"{rel}: product must match ^[a-z][a-z0-9-]{{1,31}}$")

    surface = data.get("surface")
    if not isinstance(surface, str) or surface not in ALLOWED_SURFACES:
        errors.append(
            f"{rel}: surface must be one of {sorted(ALLOWED_SURFACES)}, got {surface!r}"
        )

    if version == 2:
        value = data.get("value")
        if not isinstance(value, dict):
            errors.append(f"{rel}: version 2 requires 'value' object")
        else:
            v_keys = set(value.keys())
            v_missing = sorted(INDEX_VALUE_KEYS - v_keys)
            v_extra = sorted(v_keys - INDEX_VALUE_KEYS)
            if v_missing:
                errors.append(f"{rel}: value missing keys: {', '.join(v_missing)}")
            if v_extra:
                errors.append(f"{rel}: value has forbidden extra keys: {', '.join(v_extra)}")
            for field in sorted(INDEX_VALUE_KEYS):
                if field in value and not _is_non_empty_str(value[field]):
                    errors.append(f"{rel}: value.{field} must be a non-empty string")

        verification = data.get("verification")
        if not isinstance(verification, dict):
            errors.append(f"{rel}: version 2 requires 'verification' object")
        else:
            ver_keys = set(verification.keys())
            ver_missing = sorted(INDEX_VERIFICATION_REQUIRED_KEYS - ver_keys)
            ver_extra = sorted(ver_keys - INDEX_VERIFICATION_ALLOWED_KEYS)
            if ver_missing:
                errors.append(
                    f"{rel}: verification missing keys: {', '.join(ver_missing)}"
                )
            if ver_extra:
                errors.append(
                    f"{rel}: verification has forbidden extra keys: {', '.join(ver_extra)}"
                )
            if not _is_non_empty_str(verification.get("method")):
                errors.append(f"{rel}: verification.method must be a non-empty string")
            criteria = verification.get("criteria")
            if (
                not isinstance(criteria, list)
                or len(criteria) < 1
                or not all(_is_non_empty_str(item) for item in criteria)
            ):
                errors.append(
                    f"{rel}: verification.criteria must be a non-empty list of strings"
                )
            status = verification.get("status")
            if not isinstance(status, str) or status not in ALLOWED_VERIFICATION_STATUS:
                errors.append(
                    f"{rel}: verification.status must be in "
                    f"{sorted(ALLOWED_VERIFICATION_STATUS)}, got {status!r}"
                )
            evidence = verification.get("evidence")
            if not isinstance(evidence, list) or not all(
                _is_non_empty_str(item) for item in evidence
            ):
                errors.append(
                    f"{rel}: verification.evidence must be a list of non-empty strings"
                )
            elif status == "NOT_RUN" and len(evidence) != 0:
                errors.append(
                    f"{rel}: verification.status == NOT_RUN requires empty evidence list"
                )
            elif status in ("PASSED", "FAILED") and len(evidence) < 1:
                errors.append(
                    f"{rel}: verification.status == {status} requires >= 1 evidence item"
                )

    capabilities = data.get("capabilities")
    if not isinstance(capabilities, list) or not (1 <= len(capabilities) <= 48):
        errors.append(f"{rel}: capabilities must be a list of length 1..48")
    else:
        for idx, cap in enumerate(capabilities):
            if not isinstance(cap, dict):
                errors.append(f"{rel}: capabilities[{idx}] must be an object")
                continue
            cap_keys = set(cap.keys())
            cap_missing = sorted(INDEX_CAPABILITY_REQUIRED_KEYS - cap_keys)
            cap_extra = sorted(cap_keys - INDEX_CAPABILITY_ALLOWED_KEYS)
            if cap_missing:
                errors.append(
                    f"{rel}: capabilities[{idx}] missing keys: {', '.join(cap_missing)}"
                )
            if cap_extra:
                errors.append(
                    f"{rel}: capabilities[{idx}] forbidden extra keys: {', '.join(cap_extra)}"
                )
            name = cap.get("name")
            if not isinstance(name, str) or not CAPABILITY_NAME_RE.match(name):
                errors.append(
                    f"{rel}: capabilities[{idx}].name must match ^[a-z][a-z0-9_]{{1,47}}$"
                )
            intent = cap.get("intent")
            if (
                not isinstance(intent, str)
                or not intent.strip()
                or not (1 <= len(intent) <= 120)
            ):
                errors.append(
                    f"{rel}: capabilities[{idx}].intent must be 1..120 non-empty chars"
                )
            mutability = cap.get("mutability")
            if not isinstance(mutability, str) or mutability not in ALLOWED_MUTABILITY:
                errors.append(
                    f"{rel}: capabilities[{idx}].mutability must be in "
                    f"{sorted(ALLOWED_MUTABILITY)}"
                )
            kind = cap.get("kind")
            if not isinstance(kind, str) or kind not in ALLOWED_KINDS:
                errors.append(
                    f"{rel}: capabilities[{idx}].kind must be in {sorted(ALLOWED_KINDS)}"
                )
            if "requires_confirmation" in cap and not isinstance(
                cap["requires_confirmation"], bool
            ):
                errors.append(
                    f"{rel}: capabilities[{idx}].requires_confirmation must be bool"
                )
            if "input_schema_ref" in cap:
                ref = cap["input_schema_ref"]
                if not isinstance(ref, str) or not INPUT_SCHEMA_REF_RE.match(ref):
                    errors.append(
                        f"{rel}: capabilities[{idx}].input_schema_ref has invalid format"
                    )
            if "aliases" in cap:
                aliases = cap["aliases"]
                if not isinstance(aliases, list) or len(aliases) > 4:
                    errors.append(
                        f"{rel}: capabilities[{idx}].aliases must be <=4 unique capability names"
                    )
                elif (
                    not all(
                        isinstance(a, str) and CAPABILITY_NAME_RE.match(a)
                        for a in aliases
                    )
                    or len(set(aliases)) != len(aliases)
                ):
                    errors.append(
                        f"{rel}: capabilities[{idx}].aliases must be <=4 unique capability names"
                    )

    truncated = data.get("truncated")
    total = data.get("total")
    if not isinstance(truncated, bool):
        errors.append(f"{rel}: truncated must be a boolean")
    if not _is_strict_int(total) or total < 0:
        errors.append(f"{rel}: total must be a non-negative integer")
    elif (
        truncated is False
        and isinstance(capabilities, list)
        and total != len(capabilities)
    ):
        errors.append(
            f"{rel}: truncated is False requires total ({total}) == len(capabilities) ({len(capabilities)})"
        )

    raw_size_bytes = raw.replace(b"\r\n", b"\n") if allow_crlf else raw
    if len(raw_size_bytes) > MAX_INDEX_BYTES:
        errors.append(
            f"{rel}: raw UTF-8 byte length {len(raw_size_bytes)} exceeds {MAX_INDEX_BYTES}"
        )

    compact_bytes = json.dumps(
        data, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    if len(compact_bytes) > MAX_INDEX_BYTES:
        errors.append(
            f"{rel}: compact UTF-8 JSON length {len(compact_bytes)} exceeds {MAX_INDEX_BYTES}"
        )

    if schema_path is not None:
        _validate_with_jsonschema(data, schema_path, rel, errors)

    return data, errors


def validate_contract_v2(
    path: Path,
    root: Path,
    *,
    allow_crlf: bool,
    schema_path: Path | None,
    sibling_index: dict[str, Any] | None,
) -> list[str]:
    errors: list[str] = []
    rel = _rel(path, root)
    _raw, text = _read_text_checked(path, root, allow_crlf=allow_crlf, errors=errors)
    if text is None:
        return errors

    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        errors.append(f"{rel}: invalid YAML: {exc}")
        return errors

    if not isinstance(data, dict):
        errors.append(f"{rel}: top-level YAML document must be a mapping")
        return errors

    missing = sorted(CONTRACT_REQUIRED_KEYS - set(data.keys()))
    if missing:
        errors.append(f"{rel}: missing required keys: {', '.join(missing)}")

    if not _is_strict_int(data.get("contract_version")) or data.get("contract_version") != 2:
        errors.append(f"{rel}: contract_version must be integer 2")

    if data.get("version") != "2":
        errors.append(f"{rel}: version must be string '2', got {data.get('version')!r}")

    value = data.get("value")
    if not isinstance(value, dict):
        errors.append(f"{rel}: value must be a mapping")
    else:
        if not _is_non_empty_str(value.get("audience")):
            errors.append(f"{rel}: value.audience must be a non-empty string")
        if not _is_non_empty_str(value.get("not_for")):
            errors.append(f"{rel}: value.not_for must be a non-empty string")

    scenarios = data.get("scenarios")
    if not isinstance(scenarios, list) or len(scenarios) == 0:
        errors.append(f"{rel}: scenarios must be a non-empty list")
    else:
        for idx, sc in enumerate(scenarios):
            if not isinstance(sc, dict):
                errors.append(f"{rel}: scenarios[{idx}] must be a mapping")
                continue
            for field in ("id", "title", "summary"):
                if not _is_non_empty_str(sc.get(field)):
                    errors.append(
                        f"{rel}: scenarios[{idx}].{field} must be a non-empty string"
                    )
            scenario_status = sc.get("status")
            if (
                not isinstance(scenario_status, str)
                or scenario_status not in ALLOWED_SCENARIO_STATUS
            ):
                errors.append(
                    f"{rel}: scenarios[{idx}].status must be in "
                    f"{sorted(ALLOWED_SCENARIO_STATUS)}"
                )
            guidance = sc.get("guidance")
            if not isinstance(guidance, dict):
                errors.append(f"{rel}: scenarios[{idx}].guidance must be a mapping")
            else:
                steps = guidance.get("steps")
                if not isinstance(steps, list) or len(steps) == 0:
                    errors.append(
                        f"{rel}: scenarios[{idx}].guidance.steps must be a non-empty list"
                    )
                else:
                    for s_idx, step in enumerate(steps):
                        if not isinstance(step, dict) or not _is_non_empty_str(
                            step.get("action")
                        ):
                            errors.append(
                                f"{rel}: scenarios[{idx}].guidance.steps[{s_idx}] "
                                "must be a mapping with non-empty 'action'"
                            )

        if "total" in data:
            total = data["total"]
            if not _is_strict_int(total) or total != len(scenarios):
                errors.append(
                    f"{rel}: total ({total!r}) must equal len(scenarios) ({len(scenarios)})"
                )
        if "counts" in data:
            counts = data["counts"]
            if (
                not isinstance(counts, dict)
                or set(counts.keys()) != set(ALLOWED_SCENARIO_STATUS)
                or not all(
                    isinstance(k, str)
                    and k in ALLOWED_SCENARIO_STATUS
                    and _is_strict_int(v)
                    and v >= 0
                    for k, v in counts.items()
                )
            ):
                errors.append(
                    f"{rel}: counts must map {sorted(ALLOWED_SCENARIO_STATUS)} "
                    "to non-negative ints"
                )
            else:
                actual_counts = {status_name: 0 for status_name in ALLOWED_SCENARIO_STATUS}
                for sc in scenarios:
                    if not isinstance(sc, dict):
                        continue
                    sc_status = sc.get("status")
                    if isinstance(sc_status, str) and sc_status in actual_counts:
                        actual_counts[sc_status] += 1
                for status_name in sorted(ALLOWED_SCENARIO_STATUS):
                    if counts[status_name] != actual_counts[status_name]:
                        errors.append(
                            f"{rel}: counts.{status_name} ({counts[status_name]}) "
                            f"must equal scenarios status count "
                            f"({actual_counts[status_name]})"
                        )

    capabilities = data.get("capabilities")
    if not isinstance(capabilities, list) or len(capabilities) == 0:
        errors.append(f"{rel}: capabilities must be a non-empty list")
    elif sibling_index is not None and isinstance(sibling_index.get("capabilities"), list):
        contract_tuples = [
            (
                c.get("name"),
                c.get("mutability"),
                c.get("kind"),
                c.get("intent"),
            )
            for c in capabilities
            if isinstance(c, dict)
        ]
        index_tuples = [
            (
                c.get("name"),
                c.get("mutability"),
                c.get("kind"),
                c.get("intent"),
            )
            for c in sibling_index["capabilities"]
            if isinstance(c, dict)
        ]
        if len(contract_tuples) != len(capabilities) or contract_tuples != index_tuples:
            errors.append(
                f"{rel}: capabilities do not match sibling capability-index.json "
                "(exact 1-for-1 ordered parity on name, mutability, kind, intent required)"
            )

    constraints = data.get("constraints")
    if not isinstance(constraints, dict):
        errors.append(f"{rel}: constraints must be a mapping")
    else:
        if not isinstance(constraints.get("roles"), list):
            errors.append(f"{rel}: constraints.roles must be a list")
        policies = constraints.get("policies")
        if not isinstance(policies, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in policies.items()
        ):
            errors.append(f"{rel}: constraints.policies must be a mapping of str -> str")
        if not isinstance(constraints.get("limitations"), list):
            errors.append(f"{rel}: constraints.limitations must be a list")

    verification = data.get("verification")
    if not isinstance(verification, dict):
        errors.append(f"{rel}: verification must be a mapping")
    else:
        if not _is_non_empty_str(verification.get("method")):
            errors.append(f"{rel}: verification.method must be a non-empty string")
        criteria = verification.get("criteria")
        if (
            not isinstance(criteria, list)
            or len(criteria) < 1
            or not all(_is_non_empty_str(item) for item in criteria)
        ):
            errors.append(
                f"{rel}: verification.criteria must be a non-empty list of non-empty strings"
            )
        status = verification.get("status")
        if not isinstance(status, str) or status not in ALLOWED_VERIFICATION_STATUS:
            errors.append(
                f"{rel}: verification.status must be in "
                f"{sorted(ALLOWED_VERIFICATION_STATUS)}, got {status!r}"
            )
        evidence = verification.get("evidence")
        if not isinstance(evidence, list):
            errors.append(f"{rel}: verification.evidence must be a list")
        else:
            if not all(_is_non_empty_str(item) for item in evidence):
                errors.append(
                    f"{rel}: verification.evidence must be a list of non-empty strings"
                )
            if status == "NOT_RUN" and evidence != []:
                errors.append(
                    f"{rel}: verification.status == NOT_RUN requires evidence == []"
                )
            elif status in ("PASSED", "FAILED") and len(evidence) < 1:
                errors.append(
                    f"{rel}: verification.status == {status} requires >= 1 evidence item"
                )

    feedback = data.get("feedback")
    if not isinstance(feedback, dict):
        errors.append(f"{rel}: feedback must be a mapping")
    else:
        if not isinstance(feedback.get("enabled"), bool):
            errors.append(f"{rel}: feedback.enabled must be a bool")
        if not _is_non_empty_str(feedback.get("tool_name")):
            errors.append(f"{rel}: feedback.tool_name must be a non-empty string")
        if not isinstance(feedback.get("auto_report_on_run"), bool):
            errors.append(f"{rel}: feedback.auto_report_on_run must be a bool")
        if not _is_non_empty_str(feedback.get("sink")):
            errors.append(f"{rel}: feedback.sink must be a non-empty string")
        if not _is_non_empty_str(feedback.get("reason")):
            errors.append(f"{rel}: feedback.reason must be a non-empty string")

    if schema_path is not None:
        _validate_with_jsonschema(data, schema_path, rel, errors)

    return errors


def validate_matryoshka_yaml(
    path: Path,
    root: Path,
    *,
    allow_crlf: bool,
) -> list[str]:
    errors: list[str] = []
    rel = _rel(path, root)
    _raw, text = _read_text_checked(path, root, allow_crlf=allow_crlf, errors=errors)
    if text is None:
        return errors
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        errors.append(f"{rel}: invalid YAML: {exc}")
        return errors
    if not isinstance(data, dict):
        errors.append(f"{rel}: top-level YAML document must be a mapping")
    return errors


def validate_proposal(
    path: Path,
    root: Path,
    *,
    allow_crlf: bool,
    notes: list[str],
) -> list[str]:
    errors: list[str] = []
    rel = _rel(path, root)
    _raw, text = _read_text_checked(path, root, allow_crlf=allow_crlf, errors=errors)
    if text is None:
        return errors

    if path.name in LEGACY_PROPOSAL_FILES:
        notes.append(
            f"{rel}: grandfathered historical pre-template v1 proposal (4-section format)"
        )
        return errors

    h2_lines = [line.strip() for line in text.splitlines() if line.startswith("## ")]
    positions: list[int] = []
    for header in CANONICAL_PROPOSAL_HEADERS:
        if header not in h2_lines:
            errors.append(f"{rel}: missing canonical section header: {header!r}")
        else:
            positions.append(h2_lines.index(header))

    if len(positions) == len(CANONICAL_PROPOSAL_HEADERS) and positions != sorted(
        positions
    ):
        errors.append(
            f"{rel}: canonical proposal section headers must appear in exact order 1..5"
        )

    return errors


def _scan_text_patterns(
    text: str,
    rel: str,
    patterns: list[tuple[str, re.Pattern[str]]],
) -> list[str]:
    hits: list[str] = []
    for line_no, line in enumerate(text.splitlines(), start=1):
        for label, regex in patterns:
            if regex.search(line):
                hits.append(f"{rel}:{line_no}: D1219-01 hygiene hit ({label})")
    return hits


def validate_hygiene(
    root: Path,
    *,
    allow_crlf: bool,
) -> tuple[list[str], int, int]:
    errors: list[str] = []
    strict_patterns = [
        ("secret_or_key", _SECRET_PATTERN),
        ("local_path", _LOCAL_PATH_STRICT_PATTERN),
        ("ipv4", _IPV4_PATTERN),
        ("email", _EMAIL_PATTERN),
        ("uuid", _UUID_PATTERN),
        ("mcp_thread_id", _MCP_THREAD_PATTERN),
        ("placeholder", _PLACEHOLDER_PATTERN),
    ]
    repo_patterns = strict_patterns

    agentx_files = sorted(
        p for p in root.glob("matryoshkas/*/agentx/*") if p.is_file()
    )
    for path in agentx_files:
        rel = _rel(path, root)
        _raw, text = _read_text_checked(path, root, allow_crlf=allow_crlf, errors=errors)
        if text is not None:
            errors.extend(_scan_text_patterns(text, rel, strict_patterns))

    agentx_set = set(agentx_files)
    repo_files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in SKIP_DIR_NAMES for part in path.relative_to(root).parts):
            continue
        if path.suffix.lower() in TEXT_SCAN_SUFFIXES:
            repo_files.append(path)

    for path in repo_files:
        if path in agentx_set:
            continue
        rel = _rel(path, root)
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"{rel}: failed to decode UTF-8 during hygiene scan: {exc}")
            continue
        errors.extend(_scan_text_patterns(text, rel, repo_patterns))

    return errors, len(agentx_files), len(repo_files)


def run_validation(
    root: Path,
    *,
    allow_crlf: bool = False,
    index_schema: Path | None = None,
    contract_schema: Path | None = None,
) -> tuple[dict[str, list[str]], list[str]]:
    results: dict[str, list[str]] = {
        "root": [],
        "capability_index": [],
        "contract_v2": [],
        "matryoshka_manifests": [],
        "proposals": [],
        "hygiene": [],
    }
    notes: list[str] = []

    if not root.exists() or not root.is_dir():
        results["root"].append(
            f"{root}: repository root does not exist or is not a directory"
        )
        notes.append("validation aborted: invalid repository root")
        return results, notes

    parsed_indices: dict[Path, dict[str, Any]] = {}
    index_files = sorted(root.glob("matryoshkas/*/agentx/capability-index.json"))
    if not index_files:
        results["capability_index"].append(
            "matryoshkas/*/agentx/capability-index.json: "
            "at least one required file is missing"
        )
    for idx_path in index_files:
        data, errs = validate_capability_index(
            idx_path, root, allow_crlf=allow_crlf, schema_path=index_schema
        )
        results["capability_index"].extend(errs)
        if data is not None:
            parsed_indices[idx_path.parent] = data

    contract_files = sorted(root.glob("matryoshkas/*/agentx/contract.v2.yaml"))
    if not contract_files:
        results["contract_v2"].append(
            "matryoshkas/*/agentx/contract.v2.yaml: "
            "at least one required file is missing"
        )
    for c_path in contract_files:
        sibling_index = parsed_indices.get(c_path.parent)
        errs = validate_contract_v2(
            c_path,
            root,
            allow_crlf=allow_crlf,
            schema_path=contract_schema,
            sibling_index=sibling_index,
        )
        results["contract_v2"].extend(errs)

    manifest_files: list[Path] = []
    registry = root / "matryoshkas" / "REGISTRY.yaml"
    if registry.is_file():
        manifest_files.append(registry)
    else:
        results["matryoshka_manifests"].append(
            "matryoshkas/REGISTRY.yaml: required file is missing"
        )
    matryoshka_files = sorted(root.glob("matryoshkas/*/MATRYOSHKA.yaml"))
    if not matryoshka_files:
        results["matryoshka_manifests"].append(
            "matryoshkas/*/MATRYOSHKA.yaml: at least one required file is missing"
        )
    manifest_files.extend(matryoshka_files)
    for m_path in manifest_files:
        results["matryoshka_manifests"].extend(
            validate_matryoshka_yaml(m_path, root, allow_crlf=allow_crlf)
        )

    proposal_files = sorted(root.glob("proposals/INFINITY-*.md"))
    if not proposal_files:
        results["proposals"].append(
            "proposals/INFINITY-*.md: at least one required file is missing"
        )
    for p_path in proposal_files:
        results["proposals"].extend(
            validate_proposal(p_path, root, allow_crlf=allow_crlf, notes=notes)
        )

    hygiene_errors, agentx_count, repo_count = validate_hygiene(
        root, allow_crlf=allow_crlf
    )
    results["hygiene"].extend(hygiene_errors)
    notes.append(
        f"scanned files: index={len(index_files)}, contract={len(contract_files)}, "
        f"manifests={len(manifest_files)}, proposals={len(proposal_files)}, "
        f"agentx_hygiene={agentx_count}, repo_hygiene={repo_count}"
    )

    return results, notes


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate dimkk/sobol-infinity repository contracts, manifests, proposals, and D1219-01 hygiene."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument(
        "--index-schema",
        type=Path,
        default=None,
        help="Optional JSON Schema (Draft 2020-12) for capability-index.json.",
    )
    parser.add_argument(
        "--contract-schema",
        type=Path,
        default=None,
        help="Optional JSON Schema (Draft 2020-12) for contract.v2.yaml.",
    )
    parser.add_argument(
        "--allow-crlf",
        action="store_true",
        help="Allow CRLF line endings (useful on Windows checkouts with core.autocrlf=true).",
    )
    args = parser.parse_args(argv)

    root = args.root.resolve()
    results, notes = run_validation(
        root,
        allow_crlf=args.allow_crlf,
        index_schema=args.index_schema,
        contract_schema=args.contract_schema,
    )

    total_errors = 0
    for check_name, errs in results.items():
        status = "PASS" if not errs else "FAIL"
        print(f"[{status}] {check_name}: {len(errs)} error(s)")
        for err in errs:
            print(f"  - {err}")
        total_errors += len(errs)

    for note in notes:
        print(f"[INFO] {note}")

    if total_errors == 0:
        print("RESULT: PASS (0 errors)")
        return 0

    print(f"RESULT: FAIL ({total_errors} error(s))")
    return 1


if __name__ == "__main__":
    sys.exit(main())
