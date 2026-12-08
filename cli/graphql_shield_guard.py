#!/usr/bin/env python3
"""GraphQL Shield Guard — Zero-Dependency OWASP GraphQL Schema (SDL) Security Auditor."""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List, Tuple


SEVERITY_PENALTY = {
    "CRITICAL": 20,
    "HIGH": 15,
    "MEDIUM": 10,
    "LOW": 5,
}

PAGINATION_ARGS_RE = re.compile(r"\b(first|last|limit|take|pageSize|after|before|offset)\s*:", re.IGNORECASE)
AUTH_DIRECTIVE_RE = re.compile(r"@(auth|hasRole|requireAuth|authenticated|scope|authorize|protected)\b", re.IGNORECASE)
COST_DIRECTIVE_RE = re.compile(r"@(cost|complexity|rateLimit)\b", re.IGNORECASE)
SENSITIVE_MUTATION_RE = re.compile(r"^(delete|update|create|admin|transfer|reset|grant|revoke|remove|drop)", re.IGNORECASE)
SENSITIVE_FIELD_RE = re.compile(
    r"^(password|passwordHash|passwd|secret|apiKey|accessToken|refreshToken|ssn|creditCard|privateKey|salt)$",
    re.IGNORECASE,
)
DEBUG_FIELD_RE = re.compile(r"^(_?debug|rawSql|rawQuery|exec|eval|internalDump)", re.IGNORECASE)


@dataclass
class Finding:
    rule_id: str
    severity: str
    category: str
    message: str
    remediation: str


def strip_comments(sdl: str) -> str:
    # Remove triple-quoted docstrings and # line comments
    no_docs = re.sub(r'"""[\s\S]*?"""', " ", sdl)
    no_hash = re.sub(r"#[^\r\n]*", " ", no_docs)
    return no_hash


def extract_blocks(sdl: str) -> List[Tuple[str, str, str]]:
    """Return list of (kind, name, body) for type/input/interface definitions."""
    cleaned = strip_comments(sdl)
    blocks: List[Tuple[str, str, str]] = []
    pattern = re.compile(r"\b(type|input|interface)\s+([A-Za-z_][A-Za-z0-9_]*)[^{]*\{([^}]*)\}")
    for m in pattern.finditer(cleaned):
        blocks.append((m.group(1), m.group(2), m.group(3)))
    return blocks


def audit_sdl(sdl: str) -> Dict[str, Any]:
    cleaned = strip_comments(sdl)
    blocks = extract_blocks(sdl)
    findings: List[Finding] = []

    unpaginated_lists: List[str] = []
    unprotected_mutations: List[str] = []
    sensitive_exposures: List[str] = []
    recursive_risks: List[str] = []
    debug_fields: List[str] = []
    unbounded_json_inputs: List[str] = []

    field_re = re.compile(
        r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:\s*(\[?\s*[A-Za-z_][A-Za-z0-9_!]*\s*\]?!?)(.*)$"
    )

    for kind, type_name, body in blocks:
        for raw_line in body.splitlines():
            line = raw_line.strip()
            if not line:
                continue
            m = field_re.match(line)
            if not m:
                continue
            fname, args_str, ret_type, trailing = m.group(1), m.group(2) or "", m.group(3).strip(), m.group(4) or ""
            base_ret = re.sub(r"[\[\]!\s]", "", ret_type)
            is_list = ret_type.startswith("[")

            if kind == "type":
                # GQL-001: Unpaginated list fields
                if is_list and not PAGINATION_ARGS_RE.search(args_str):
                    unpaginated_lists.append(f"{type_name}.{fname}")

                # GQL-002: Sensitive Mutation without auth directive
                if type_name == "Mutation" and SENSITIVE_MUTATION_RE.match(fname):
                    if not AUTH_DIRECTIVE_RE.search(trailing):
                        unprotected_mutations.append(f"Mutation.{fname}")

                # GQL-003: Secret/PII field exposed on output types
                if SENSITIVE_FIELD_RE.match(fname):
                    sensitive_exposures.append(f"{type_name}.{fname}")

                # GQL-004: Self-referential / recursive type without pagination or cost directive
                if base_ret == type_name and not (PAGINATION_ARGS_RE.search(args_str) or COST_DIRECTIVE_RE.search(trailing)):
                    recursive_risks.append(f"{type_name}.{fname} -> {ret_type}")

                # GQL-005: Debug/internal root fields
                if type_name in {"Query", "Mutation"} and DEBUG_FIELD_RE.match(fname):
                    debug_fields.append(f"{type_name}.{fname}")

                # GQL-006: Unbounded JSON/Any in Mutation arguments
                if type_name == "Mutation" and re.search(r":\s*(JSON|Any)\b", args_str):
                    unbounded_json_inputs.append(f"Mutation.{fname}")

            elif kind == "input":
                if base_ret in {"JSON", "Any"}:
                    unbounded_json_inputs.append(f"{type_name}.{fname}")

    if unpaginated_lists:
        findings.append(
            Finding(
                rule_id="GQL-001",
                severity="CRITICAL",
                category="Pagination / DoS",
                message=f"{len(unpaginated_lists)} unpaginated list field(s): {', '.join(unpaginated_lists[:5])}.",
                remediation="Add Relay/limit pagination arguments (e.g., first: Int = 20, after: String) to all list fields.",
            )
        )

    if unprotected_mutations:
        findings.append(
            Finding(
                rule_id="GQL-002",
                severity="CRITICAL",
                category="Authorization",
                message=f"{len(unprotected_mutations)} sensitive mutation(s) lack an auth directive: {', '.join(unprotected_mutations[:5])}.",
                remediation="Enforce explicit authorization directives (e.g., @auth(requires: ADMIN)) on all state-changing mutations.",
            )
        )

    if sensitive_exposures:
        findings.append(
            Finding(
                rule_id="GQL-003",
                severity="CRITICAL",
                category="PII & Secret Exposure",
                message=f"{len(sensitive_exposures)} sensitive credential/PII field(s) exposed on output types: {', '.join(sensitive_exposures[:5])}.",
                remediation="Remove secrets/password hashes from GraphQL output types and gate PII behind field-level RBAC.",
            )
        )

    if recursive_risks:
        findings.append(
            Finding(
                rule_id="GQL-004",
                severity="HIGH",
                category="Query Depth DoS",
                message=f"{len(recursive_risks)} recursive self-referential field(s) without pagination/@cost: {', '.join(recursive_risks[:5])}.",
                remediation="Enforce server-side query depth limits, pagination args, and @cost/@complexity directives.",
            )
        )

    if debug_fields:
        findings.append(
            Finding(
                rule_id="GQL-005",
                severity="HIGH",
                category="Attack Surface",
                message=f"{len(debug_fields)} internal/debug root field(s) exposed: {', '.join(debug_fields[:5])}.",
                remediation="Remove debug/raw-query fields from production schemas and disable public introspection.",
            )
        )

    if unbounded_json_inputs:
        findings.append(
            Finding(
                rule_id="GQL-006",
                severity="HIGH",
                category="Input Validation",
                message=f"{len(unbounded_json_inputs)} unbounded JSON/Any input(s) bypass GraphQL type safety: {', '.join(unbounded_json_inputs[:5])}.",
                remediation="Replace arbitrary JSON/Any scalars with strictly typed GraphQL input objects.",
            )
        )

    # GQL-007: @deprecated without reason
    if re.search(r"@deprecated(?!\s*\(\s*reason\s*:)", cleaned):
        findings.append(
            Finding(
                rule_id="GQL-007",
                severity="MEDIUM",
                category="Schema Governance",
                message="Found @deprecated directive without an explicit 'reason:' migration path.",
                remediation="Specify @deprecated(reason: \"Use newField instead\") for safe client migration.",
            )
        )

    # GQL-008: Missing @rateLimit / @cost / @complexity governance
    if blocks and not COST_DIRECTIVE_RE.search(cleaned):
        findings.append(
            Finding(
                rule_id="GQL-008",
                severity="MEDIUM",
                category="Cost & Rate Governance",
                message="Schema defines no @cost, @complexity, or @rateLimit directives for query budget enforcement.",
                remediation="Annotate expensive resolvers with @cost/@complexity or @rateLimit directives.",
            )
        )

    penalty = sum(SEVERITY_PENALTY.get(f.severity, 10) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 85 and not any(f.severity == "CRITICAL" for f in findings):
        grade = "HARDENED"
    elif score >= 50:
        grade = "NEEDS_HARDENING"
    else:
        grade = "VULNERABLE"

    return {
        "typeCount": len(blocks),
        "score": score,
        "grade": grade,
        "findingCount": len(findings),
        "findings": [asdict(f) for f in findings],
    }


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="GraphQL Shield Guard — OWASP GraphQL Schema (SDL) Security Auditor"
    )
    parser.add_argument("schema_file", help="Path to .graphql / .gql SDL file")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Output JSON report")
    parser.add_argument("--min-score", type=int, default=85, help="Minimum passing score (default: 85)")
    args = parser.parse_args(argv)

    path = Path(args.schema_file)
    if not path.is_file():
        print(f"Error: file not found: {path}", file=sys.stderr)
        return 2

    sdl = path.read_text(encoding="utf-8-sig")
    report = audit_sdl(sdl)
    report["file"] = str(path)

    if args.as_json:
        print(json.dumps(report, indent=2))
    else:
        print(f"GraphQL Shield Guard — {path.name}")
        print(f"Types: {report['typeCount']} | Score: {report['score']}/100 ({report['grade']}) | Findings: {report['findingCount']}")
        if not report["findings"]:
            print("PASS: All OWASP GraphQL schema security checks satisfied.")
        else:
            for f in report["findings"]:
                print(f"  [{f['severity']}] {f['rule_id']} ({f['category']}): {f['message']}")
                print(f"      Fix: {f['remediation']}")

    return 0 if report["score"] >= args.min_score else 1


if __name__ == "__main__":
    raise SystemExit(main())
