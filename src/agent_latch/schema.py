"""JSON Schemas for `agent-latch --format json`.

- `REPORT_SCHEMA`: the static scan (report_schema `agentlatch.report/1`), `docs/report-schema.json`.
- `RUNTIME_SCHEMA`: `--runtime-result --format json` (report_schema
  `agentlatch.runtime-report/1`), `docs/runtime-report-schema.json`.
- `ASSESSMENT_SCHEMA`: `scan PROJECT --runtime-result CSV --format json` (report_schema
  `agentlatch.assessment/1`), `docs/assessment-schema.json`. It embeds the other two unchanged.

The schema is the contract for anything that reads the report: a dashboard, a CI step or another
tool. It is checked against real reports in the tests, so a change to the report that is not
reflected here fails a test. Keeping it in code (not only as a file) means it ships in the wheel
without package-data configuration and cannot drift from the generated copy in
`docs/report-schema.json`.

`python -I -m agent_latch.schema > docs/report-schema.json` and
`python -I -m agent_latch.schema runtime > docs/runtime-report-schema.json` and
`python -I -m agent_latch.schema assessment > docs/assessment-schema.json` regenerate the files.

The schema checks shape, not truth: a report that passes still needs a human to read its findings.

The runtime and assessment schemas allow properties they do not name, so a reader that validates
against today's file keeps accepting a report that gains a field. Removing or renaming a field, or
changing its meaning, bumps the version in ``report_schema``.
"""

from __future__ import annotations

import copy
import json
from typing import Any

SCHEMA_ID = "https://github.com/AgentLatch/agent-latch/blob/main/docs/report-schema.json"
RUNTIME_SCHEMA_ID = (
    "https://github.com/AgentLatch/agent-latch/blob/main/docs/runtime-report-schema.json"
)
ASSESSMENT_SCHEMA_ID = (
    "https://github.com/AgentLatch/agent-latch/blob/main/docs/assessment-schema.json"
)

_SEVERITIES = ["critical", "high", "medium", "low", "info", "unknown"]
_CONFIDENCES = ["high", "medium", "low"]
_VERDICTS = ["strong", "probable", "needs_review"]
_SKIP_REASONS = ["symlink", "too_large", "binary", "unreadable"]


def _path_list() -> dict[str, Any]:
    return {
        "type": "object",
        "required": ["count", "paths"],
        "additionalProperties": False,
        "properties": {
            "count": {"type": "integer", "minimum": 0},
            "paths": {"type": "array", "items": {"type": "string"}},
        },
    }


REPORT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": SCHEMA_ID,
    "title": "AgentLatch scan report",
    "type": "object",
    "required": [
        "report_schema",
        "scanner",
        "scan_target",
        "finding_count",
        "suppressed_count",
        "hidden_below_min_severity",
        "scan_coverage",
        "findings",
        "owasp_agentic",
        "disclaimer",
    ],
    "properties": {
        "report_schema": {"const": "agentlatch.report/1"},
        "scanner": {
            "type": "object",
            "required": ["name", "version"],
            "properties": {"name": {"const": "AgentLatch"}, "version": {"type": "string"}},
        },
        "scan_target": {"type": "string"},
        "manifest": {"type": ["string", "null"]},
        "finding_count": {"type": "integer", "minimum": 0},
        "suppressed_count": {"type": "integer", "minimum": 0},
        "min_severity": {"type": ["string", "null"]},
        "hidden_below_min_severity": {"type": "integer", "minimum": 0},
        "changed_from": {"type": ["string", "null"]},
        "hidden_unchanged": {"type": "integer", "minimum": 0},
        "dependency_audit": {
            "type": ["object", "null"],
            "required": ["status", "manifest_count", "note"],
            "properties": {
                "status": {"enum": ["completed", "no_supported_manifests"]},
                "manifest_count": {"type": "integer", "minimum": 0},
                "note": {"type": "string"},
            },
        },
        "scan_coverage": {
            "type": ["object", "null"],
            "required": [
                "files_seen",
                "files_read",
                "python_files",
                "python_unparsed",
                "yaml_files",
                "yaml_unparsed",
                "prompt_files",
                "unreadable_directories",
                "skipped",
                "skipped_paths",
                "installed_environments_skipped",
                "size_limit_bytes",
                "complete",
                "note",
            ],
            "additionalProperties": False,
            "properties": {
                "files_seen": {"type": "integer", "minimum": 0},
                "files_read": {"type": "integer", "minimum": 0},
                "python_files": {"type": "integer", "minimum": 0},
                "python_unparsed": _path_list(),
                "yaml_files": {"type": "integer", "minimum": 0},
                "yaml_unparsed": _path_list(),
                "prompt_files": {"type": "integer", "minimum": 0},
                "javascript_files": {"type": "integer", "minimum": 0},
                "javascript_unparsed": _path_list(),
                "javascript_not_checked": {"type": "integer", "minimum": 0},
                "unreadable_directories": _path_list(),
                "skipped": {
                    "type": "object",
                    "required": _SKIP_REASONS,
                    "additionalProperties": False,
                    "properties": {
                        reason: {"type": "integer", "minimum": 0} for reason in _SKIP_REASONS
                    },
                },
                "skipped_paths": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["reason", "path"],
                        "additionalProperties": False,
                        "properties": {
                            "reason": {"enum": _SKIP_REASONS},
                            "path": {"type": "string"},
                        },
                    },
                },
                "installed_environments_skipped": _path_list(),
                "size_limit_bytes": {"type": "integer", "minimum": 0},
                "complete": {"type": "boolean"},
                "note": {"type": "string"},
            },
        },
        "findings": {"type": "array", "items": {"$ref": "#/$defs/finding"}},
        "owasp_agentic": {
            "type": "object",
            "required": ["title", "url", "categories", "note"],
            "properties": {
                "title": {"type": "string"},
                "url": {"type": "string"},
                "categories": {
                    "type": "array",
                    "minItems": 10,
                    "maxItems": 10,
                    "items": {"$ref": "#/$defs/category_coverage"},
                },
                "note": {"type": "string"},
            },
        },
        "disclaimer": {"type": "string"},
    },
    "$defs": {
        "finding": {
            "type": "object",
            "required": [
                "rule_id",
                "short_id",
                "gate",
                "title",
                "severity",
                "confidence",
                "verdict",
                "message",
                "path",
                "line",
                "column",
                "owasp",
                "owasp_categories",
                "evidence",
            ],
            "additionalProperties": False,
            "properties": {
                "rule_id": {"type": "string", "minLength": 1},
                "short_id": {"type": "string", "minLength": 1},
                "gate": {
                    "type": ["object", "null"],
                    "required": ["id", "name"],
                    "properties": {
                        "id": {"type": "string", "pattern": "^ALR[0-9]{2}$"},
                        "name": {"type": "string"},
                    },
                },
                "title": {"type": "string"},
                "severity": {"enum": _SEVERITIES},
                "confidence": {"enum": _CONFIDENCES},
                "verdict": {"enum": _VERDICTS},
                "message": {"type": "string"},
                "path": {"type": "string"},
                "line": {"type": "integer", "minimum": 0},
                "column": {"type": "integer", "minimum": 0},
                "owasp": {"type": "array", "items": {"type": "string", "pattern": "^ASI(0[1-9]|10)$"}},
                "owasp_categories": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["id", "name"],
                        "properties": {"id": {"type": "string"}, "name": {"type": "string"}},
                    },
                },
                "evidence": {"type": "string"},
            },
        },
        "category_coverage": {
            "type": "object",
            "required": ["id", "name", "finding_count", "has_checks", "rules"],
            "properties": {
                "id": {"type": "string", "pattern": "^ASI(0[1-9]|10)$"},
                "name": {"type": "string"},
                "finding_count": {"type": "integer", "minimum": 0},
                "has_checks": {"type": "boolean"},
                "rules": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
}


_GATE_REF = {
    "type": ["object", "null"],
    "required": ["id", "name"],
    "properties": {
        "id": {"type": "string", "pattern": "^ALR[0-9]{2}$"},
        "name": {"type": "string"},
    },
}
_OWASP_IDS = {"type": "array", "items": {"type": "string"}}
_OWASP_ENTRIES = {
    "type": "array",
    "items": {
        "type": "object",
        "required": ["id", "name"],
        "properties": {"id": {"type": "string"}, "name": {"type": "string"}},
    },
}
_NULLABLE_STRING = {"type": ["string", "null"]}
_NULLABLE_INT = {"type": ["integer", "null"]}

RUNTIME_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": RUNTIME_SCHEMA_ID,
    "title": "AgentLatch runtime report",
    "type": "object",
    "required": [
        "report_schema",
        "scanner",
        "results_file",
        "monitor_only",
        "finding_count",
        "min_severity",
        "hidden_below_min_severity",
        "findings",
        "gate_coverage",
        "gate_coverage_problem",
        "gate_coverage_summary",
        "other_results",
        "events",
        "audit_trail",
        "ledger_records",
        "event_store",
        "note",
        "disclaimer",
    ],
    "properties": {
        "report_schema": {"const": "agentlatch.runtime-report/1"},
        "scanner": {
            "type": "object",
            "required": ["name", "version"],
            "properties": {"name": {"const": "AgentLatch"}, "version": {"type": "string"}},
        },
        "results_file": {"type": "string"},
        "monitor_only": {"type": "boolean", "const": True},
        "finding_count": {"type": "integer", "minimum": 0},
        "min_severity": _NULLABLE_STRING,
        "hidden_below_min_severity": {"type": "integer", "minimum": 0},
        "findings": {"type": "array", "items": {"$ref": "#/$defs/finding"}},
        "gate_coverage": {
            "description": (
                "gate-coverage.json as the importer wrote it (agentlatch.runtime.gate-coverage/1);"
                " null when the run recorded none."
            ),
            "type": ["object", "null"],
            "required": ["schema", "gates"],
            "properties": {
                "schema": {"const": "agentlatch.runtime.gate-coverage/1"},
                "gates": {"type": "array", "items": {"type": "object"}},
            },
        },
        "gate_coverage_problem": _NULLABLE_STRING,
        "gate_coverage_summary": {
            "description": "The gate coverage lines the terminal prints, word for word.",
            "type": "array",
            "items": {"type": "string"},
        },
        "other_results": {
            "description": (
                "Gate results that are not findings (passes, per-scan summaries, findings the"
                " operator policy suppressed), each with its reason. rows holds at most 5000."
            ),
            "type": "object",
            "required": ["total", "rows"],
            "properties": {
                "total": {"type": "integer", "minimum": 0},
                "rows": {
                    "description": (
                        "Each row is a finding object plus reason: pass, summary, suppressed or"
                        " not_a_finding."
                    ),
                    "type": "array",
                    "items": {
                        "$ref": "#/$defs/finding",
                        "required": ["reason"],
                        "properties": {
                            "reason": {"enum": ["pass", "summary", "suppressed", "not_a_finding"]}
                        },
                    },
                },
            },
        },
        "events": {
            "description": (
                "The recorded MCP traffic from events.csv beside the results file, without its"
                " excerpts; rows holds at most 5000. run_id is set when every row belongs to one"
                " run, else empty: each row has its own. null when the file is absent or holds no"
                " row of the runs in the results file."
            ),
            "type": ["object", "null"],
            "required": ["file", "run_id", "total", "rows"],
            "properties": {
                "file": {"type": "string"},
                "run_id": {"type": "string"},
                "total": {"type": "integer", "minimum": 0},
                "rows": {"type": "array", "items": {"type": "object"}},
            },
        },
        "audit_trail": {"anyOf": [{"type": "null"}, {"$ref": "#/$defs/verification"}]},
        "ledger_records": {
            "description": (
                "The audit table the terminal prints: every problem record, then the newest intact"
                " ones up to limit (--ledger-rows; 0 means all). null without --ledger."
            ),
            "type": ["object", "null"],
            "required": ["limit", "not_shown", "rows"],
            "properties": {
                "limit": {"type": "integer", "minimum": 0},
                "not_shown": {"type": "integer", "minimum": 0},
                "rows": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["seq", "time", "method", "stage", "digest", "state"],
                        "properties": {
                            "seq": {"type": "integer"},
                            "time": {"type": "string"},
                            "method": {"type": "string"},
                            "stage": {"type": "string"},
                            "digest": {"type": "string"},
                            "state": {"type": "string"},
                        },
                    },
                },
            },
        },
        "event_store": {
            "type": ["object", "null"],
            "required": ["path", "sealed", "unsealed_reason", "verification"],
            "properties": {
                "path": {"type": "string"},
                "sealed": {"type": "boolean"},
                "unsealed_reason": _NULLABLE_STRING,
                "verification": {"anyOf": [{"type": "null"}, {"$ref": "#/$defs/verification"}]},
            },
        },
        "note": {"type": "string"},
        "disclaimer": {"type": "string"},
    },
    "$defs": {
        "finding": {
            "type": "object",
            "required": [
                "rule_id",
                "gate",
                "recorded_gate",
                "title",
                "severity",
                "outcome",
                "kind",
                "message",
                "location",
                "source",
                "details",
                "entity",
                "event_order",
                "owasp",
                "owasp_categories",
                "evidence",
                "fingerprint",
            ],
            "properties": {
                "rule_id": {"type": "string", "minLength": 1},
                "gate": _GATE_REF,
                "recorded_gate": _NULLABLE_STRING,
                "title": {"type": "string"},
                "severity": {"enum": _SEVERITIES},
                "outcome": {"type": "string"},
                "kind": {"enum": ["finding", "coverage", "gate_error"]},
                "details": {
                    "description": "The gate's other fields (stage, family, record, counters).",
                    "type": "object",
                    "additionalProperties": {"type": "string"},
                },
                "message": {"type": "string"},
                "location": {"type": "string"},
                "source": {
                    "type": ["object", "null"],
                    "required": ["path", "line", "column"],
                    "properties": {
                        "path": {"type": "string"},
                        "line": {"type": "integer", "minimum": 0},
                        "column": _NULLABLE_INT,
                    },
                },
                "entity": {"type": "string"},
                "event_order": {"type": "string"},
                "owasp": _OWASP_IDS,
                "owasp_categories": _OWASP_ENTRIES,
                "evidence": {"type": "string"},
                "fingerprint": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
            },
        },
        "verification": {
            "type": "object",
            "required": [
                "status",
                "failed",
                "headline",
                "ledger",
                "records",
                "head_seq",
                "head_digest",
                "anchored",
                "anchor_seq",
                "anchor_digest",
                "anchor_time",
                "trace_checked",
                "issues",
            ],
            "properties": {
                "status": {
                    "enum": ["intact", "unanchored", "tampered", "deleted", "rewritten", "missing"]
                },
                "failed": {"type": "boolean"},
                "headline": {"type": "string"},
                "ledger": {"type": "string"},
                "records": {"type": "integer", "minimum": 0},
                "head_seq": {"type": "integer", "minimum": 0},
                "head_digest": {"type": "string"},
                "anchored": {"type": "boolean"},
                "anchor_seq": _NULLABLE_INT,
                "anchor_digest": _NULLABLE_STRING,
                "anchor_time": _NULLABLE_STRING,
                "trace_checked": {"type": "boolean"},
                "issues": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "required": ["kind", "seq", "detail"],
                        "properties": {
                            "kind": {"type": "string"},
                            "seq": {"type": "integer"},
                            "detail": {"type": "string"},
                        },
                    },
                },
            },
        },
    },
}

def _embedded(schema: dict[str, Any], prefix: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """A schema as a definition inside another: its ``$defs`` renamed ``PREFIX_name`` and every
    local ``$ref`` rewritten, so one document can hold both reports without a remote lookup."""
    body = copy.deepcopy(schema)
    defs = body.pop("$defs", {})
    for key in ("$schema", "$id"):
        body.pop(key, None)

    def rewrite(node: Any) -> Any:
        if isinstance(node, dict):
            return {
                key: (
                    value.replace("#/$defs/", f"#/$defs/{prefix}_")
                    if key == "$ref" and isinstance(value, str) else rewrite(value)
                )
                for key, value in node.items()
            }
        if isinstance(node, list):
            return [rewrite(item) for item in node]
        return node

    return rewrite(body), {f"{prefix}_{name}": rewrite(value) for name, value in defs.items()}


_STATES = [
    "findings", "no_findings", "inconclusive", "no_checks", "not_run", "not_installed", "disabled"
]
_STATIC_BODY, _STATIC_DEFS = _embedded(REPORT_SCHEMA, "report")
_RUNTIME_BODY, _RUNTIME_DEFS = _embedded(RUNTIME_SCHEMA, "runtime")
_GATE_SIDE = {
    "type": "object",
    "required": ["state", "finding_count", "max_severity", "detail"],
    "properties": {
        "state": {"enum": _STATES},
        "finding_count": {"type": "integer", "minimum": 0},
        "max_severity": {"anyOf": [{"type": "null"}, {"enum": _SEVERITIES}]},
        "detail": {"type": "string"},
    },
}

ASSESSMENT_SCHEMA: dict[str, Any] = {
    "$schema": "https://json-schema.org/draft/2020-12/schema",
    "$id": ASSESSMENT_SCHEMA_ID,
    "title": "AgentLatch assessment (static scan and runtime report)",
    "type": "object",
    "required": [
        "report_schema", "scanner", "generated_at", "static", "runtime", "gates", "ungated",
        "result", "notes", "disclaimer",
    ],
    # build_assessment never writes a document without either report.
    "anyOf": [
        {"properties": {"static": {"type": "object"}}},
        {"properties": {"runtime": {"type": "object"}}},
    ],
    "properties": {
        "report_schema": {"const": "agentlatch.assessment/1"},
        "scanner": {
            "type": "object",
            "required": ["name", "version"],
            "properties": {"name": {"const": "AgentLatch"}, "version": {"type": "string"}},
        },
        "generated_at": {
            "type": "string", "pattern": "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9:]{8}Z$"
        },
        "static": {"anyOf": [{"type": "null"}, {"$ref": "#/$defs/report"}]},
        "runtime": {"anyOf": [{"type": "null"}, {"$ref": "#/$defs/runtime"}]},
        "gates": {
            "type": "array",
            "items": {
                "type": "object",
                "required": [
                    "id", "name", "outcome", "owasp", "eu_ai_act", "detectors", "plugin", "static",
                    "runtime",
                ],
                "properties": {
                    "id": {"type": "string", "minLength": 1},
                    "name": {"type": "string"},
                    "outcome": {"type": "string"},
                    "owasp": {"type": "array", "items": {"type": "string"}},
                    "eu_ai_act": {
                        "description": "EU AI Act articles the gate is relevant to (informational).",
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["id", "name"],
                            "properties": {"id": {"type": "string"}, "name": {"type": "string"}},
                        },
                    },
                    "detectors": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "required": ["id", "mode"],
                            "properties": {"id": {"type": "string"}, "mode": {"type": "string"}},
                        },
                    },
                    "plugin": {"type": "boolean"},
                    "static": {"$ref": "#/$defs/gate_side"},
                    "runtime": {"$ref": "#/$defs/gate_side"},
                },
            },
        },
        "ungated": {
            "description": "Listed findings in either report that belong to no gate in the rollup.",
            "type": "object",
            "required": ["static", "runtime"],
            "properties": {
                "static": {"type": "integer", "minimum": 0},
                "runtime": {"type": "integer", "minimum": 0},
            },
        },
        "result": {
            "description": (
                "What the command decided: --fail-on, its exit code and the reasons, as the"
                " terminal words them. null when no exit code was decided."
            ),
            "type": ["object", "null"],
            "required": ["fail_on", "exit_code", "reasons"],
            "properties": {
                "fail_on": {"enum": ["none", "low", "medium", "high", "critical"]},
                "exit_code": {"type": "integer", "enum": [0, 1, 2]},
                "reasons": {"type": "array", "items": {"type": "string"}},
            },
        },
        "notes": {
            "description": "Plain-language meanings of codes the embedded reports use.",
            "type": "object",
            "required": ["skip_reasons"],
            "properties": {
                "skip_reasons": {"type": "object", "additionalProperties": {"type": "string"}},
            },
        },
        "disclaimer": {"type": "string"},
    },
    "$defs": {
        "report": _STATIC_BODY,
        "runtime": _RUNTIME_BODY,
        "gate_side": _GATE_SIDE,
        **_STATIC_DEFS,
        **_RUNTIME_DEFS,
    },
}

SCHEMAS = {"report": REPORT_SCHEMA, "runtime": RUNTIME_SCHEMA, "assessment": ASSESSMENT_SCHEMA}


def render_json(name: str = "report") -> str:
    return json.dumps(SCHEMAS[name], indent=2, ensure_ascii=False) + "\n"


if __name__ == "__main__":
    import sys

    which = sys.argv[1] if len(sys.argv) > 1 else "report"
    if which not in SCHEMAS:
        print(f"usage: python -I -m agent_latch.schema [{'|'.join(SCHEMAS)}]", file=sys.stderr)
        raise SystemExit(2)
    print(render_json(which), end="")
