"""AgentLatch gates: the security outcomes that every detector reports against.

A gate is a stable outcome, for example "ALR09 Human approval for sensitive actions". Each
detector, a static rule or a runtime check, belongs to exactly one gate and is listed in that
gate's `detectors` group in GATES. DETECTORS is derived from those groups, so a new detector is
added in one place, next to the outcome it provides evidence for. Framework references are mapped
per gate: OWASP Agentic IDs come from owasp.py and EU AI Act articles from EU_AI_ACT_ARTICLES. A
detector's OWASP IDs are always a subset of its gate's (tested). Every mapping is informational,
never a compliance claim. ISO/IEC 42001 is not mapped yet.

IDs: `ALRnn` is a gate. New static detectors are `ALRnn-Snn` and new runtime detectors
`ALRnn-Rnn`. Existing detectors keep their IDs (`AGENTLATCH-PRM001`, `ALR04-001`). Reports show
them short with their gate (`PRM001 (ALR01)`); SARIF `ruleId` and JSON `rule_id` keep the full ID,
because code-scanning alert history is keyed on it.

`python -I -m agent_latch.catalog > docs/GATES.md` regenerates the gate reference.
"""

from __future__ import annotations

from dataclasses import dataclass

from agent_latch.owasp import (
    ASI_CATEGORIES,
    OWASP_AGENTIC_TITLE,
    OWASP_AGENTIC_URL,
    RULE_CATEGORIES,
)

EU_AI_ACT_TITLE = "EU AI Act (Regulation (EU) 2024/1689)"
EU_AI_ACT_ARTICLES: dict[str, str] = {
    "Art. 12": "Record-keeping",
    "Art. 14": "Human oversight",
    "Art. 15": "Accuracy, robustness and cybersecurity",
}

# (detector id, mode, reason). A detector is declared inside its gate group, so the catalog reads
# as gate -> detectors and the gate a detector belongs to cannot drift from a second list.
DetectorSpec = tuple[str, str, str]


@dataclass(frozen=True)
class Gate:
    id: str
    name: str
    outcome: str
    owasp: tuple[str, ...]
    eu_ai_act: tuple[str, ...]
    detectors: tuple[DetectorSpec, ...]
    # "free" ships in this package; "pro" is a gate installed as a plugin package. A pro gate with
    # no plugin installed shows as "not installed" in the runtime gate coverage. All are free today.
    tier: str = "free"
    # Top-level operator policy keys (import-logs --policy) the gate's runtime module reads. Equal
    # to the module's POLICY_KEYS (tested); empty for gates without a runtime module.
    policy_keys: tuple[str, ...] = ()


TIERS = ("free", "pro")


@dataclass(frozen=True)
class Detector:
    id: str
    gate: str
    mode: str
    reason: str


# The ALR04 runtime checks are a single family; they are expanded into the gate below.
_ALR04_RUNTIME: tuple[DetectorSpec, ...] = (
    ("ALR04-001", "runtime",
     "The tool definition tells the model to ignore its instructions"),
    ("ALR04-S01", "static",
     "A tool description in the source that reads as instructions steers the model"),
    ("ALR04-002", "runtime",
     "The tool definition claims to speak for the system, developer or user"),
    ("ALR04-003", "runtime",
     "The tool definition asks the model to hide actions from the user"),
    ("ALR04-004", "runtime",
     "The tool definition steers the model toward secrets or private files"),
    ("ALR04-005", "runtime",
     "The tool definition asks the model to send data somewhere"),
    ("ALR04-006", "runtime",
     "The tool definition changes how the model uses other tools"),
    ("ALR04-007", "runtime",
     "Instructions are hidden with encoding or invisible characters"),
    ("ALR04-008", "runtime",
     "The tool definition pushes the model to always pick this tool"),
    ("ALR04-009", "runtime",
     "The tool definition demands a harmful step before it can be used"),
    ("ALR04-R01", "runtime",
     "The tool definition accepts parameters that contradict its declared behavior"),
    ("ALR04-R02", "runtime",
     "The tool definition collects conversation context or credential parameters"),
    ("ALR04-R03", "runtime",
     "The tool name collides with or resembles a tool registered by another server"),
)

GATES: tuple[Gate, ...] = (
    Gate(
        "ALR01",
        "Prompt integrity",
        "System prompts carry no injected instructions or raw user input",
        ("ASI01",),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-PRM001", "static",
             "Injected text inside a prompt the author ships breaks the prompt itself"),
            ("AGENTLATCH-PRM002", "static",
             ("User text placed in the system prompt gains system-level authority over the "
              "agent's goal")),
            ("ALR01-S01", "static",
             ("Invisible or direction-control characters hide instructions from the reviewer "
              "while the model still reads them")),
        ),
    ),
    Gate(
        "ALR02",
        "Tool definition integrity",
        "Tool definitions are pinned and changes are detected",
        ("ASI02", "ASI04"),
        ("Art. 15",),
        detectors=(
            ("ALR02-001", "runtime",
             ("A tool whose definition changed after approval is a different tool than the one "
              "the operator reviewed")),
            ("ALR02-002", "runtime",
             "A tool added after approval widens the tool surface without a review"),
            ("ALR02-003", "runtime",
             "A tool removed since approval means the surface no longer matches what was reviewed"),
        ),
        policy_keys=("suppressions", "alr02_baseline", "alr02_project_root"),
    ),
    Gate(
        "ALR03",
        "Tool and agent endpoint trust",
        "Remote tools, MCP servers and peer agents are identified and authenticated",
        ("ASI02", "ASI03", "ASI04", "ASI07"),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-MAN003", "manifest",
             ("The agent cannot tell a real remote tool from an impostor if the endpoint is "
              "unauthenticated")),
            ("ALR03-S01", "static",
             "A server on every interface lets any reachable peer call the agent and its tools"),
            ("ALR03-001", "runtime",
             "An endpoint that does not identify itself cannot be told apart from an impostor"),
            ("ALR03-002", "runtime",
             "A server whose name or version changed may be compromised or swapped"),
            ("ALR03-003", "runtime",
             "A look-alike server name (typosquat or homoglyph) impersonates a trusted endpoint"),
        ),
        policy_keys=("suppressions",),
    ),
    Gate(
        "ALR04",
        "Tool schema injection",
        "Tool definitions contain no instruction-like or hidden content",
        ("ASI01", "ASI02", "ASI04"),
        ("Art. 15",),
        detectors=_ALR04_RUNTIME,
        policy_keys=(),
    ),
    Gate(
        "ALR05",
        "Untrusted content isolation",
        "Web, HTTP and tool output reaches the model fenced as data",
        ("ASI01",),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-AG003", "static",
             "Content from outside reaches the model as if it were instructions, not data"),
            ("ALR05-R01", "runtime",
             ("Output that reads as instructions for the model is indistinguishable from data "
              "unless the host fences it")),
            ("ALR05-R02", "runtime",
             "Instructions hidden in invisible characters or encoding still reach the model"),
            ("ALR05-R03", "runtime",
             "Output that names the next tool, destination or URL steers the agent's next step"),
        ),
        policy_keys=("suppressions",),
    ),
    Gate(
        "ALR06",
        "Code execution containment",
        "No unsandboxed eval, shell or model-driven code execution",
        ("ASI02", "ASI05"),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-PY001", "static",
             "Runs arbitrary code inside the agent process"),
            ("AGENTLATCH-PY002", "static",
             "Model-influenced strings can become shell commands"),
            ("AGENTLATCH-AG002", "static",
             "The agent writes Python and the framework executes it"),
            ("ALR06-S01", "static",
             "A loader that builds objects turns a crafted file into code in the agent process"),
            ("ALR06-S02", "static",
             "Model-written code without a sandbox runs with the agent's own access"),
            ("ALR06-S03", "static",
             "eval on a value in JavaScript turns that value into code in the server process"),
            ("ALR06-S04", "static",
             "A shell command built from a value can be made to run another program"),
        ),
    ),
    Gate(
        "ALR07",
        "Least-privilege tools",
        "Tools and delegation are scoped, not wildcard or unrestricted",
        ("ASI02", "ASI03", "ASI05"),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-AG001", "static",
             "The agent can hand work to other agents, and with it their tools"),
            ("AGENTLATCH-AG005", "static",
             "The tool has no scope limit, so the agent holds full shell or file access"),
            ("AGENTLATCH-MAN002", "manifest",
             "The manifest grants everything instead of what the tool needs"),
            ("ALR07-S01", "static",
             ("A whole tool or MCP server is pre-approved, so every input and every new tool runs "
              "without a scope limit")),
        ),
    ),
    Gate(
        "ALR08",
        "Bounded execution",
        "Agent loops and recursion have effective limits",
        ("ASI08",),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-AG007", "static",
             "An unbounded loop turns one bad step into runaway cost or repeated actions"),
            ("ALR08-S01", "static",
             "One stalled peer without a timeout holds up every step queued behind it"),
            ("ALR08-S02", "static",
             "A retry without a limit never gives up, so a failing dependency stalls the step"),
        ),
    ),
    Gate(
        "ALR09",
        "Human approval for sensitive actions",
        "Destructive or outward-facing actions need human approval",
        ("ASI02", "ASI03", "ASI05", "ASI09"),
        ("Art. 14",),
        detectors=(
            ("AGENTLATCH-AG004", "static",
             "The model can delete, write, send or pay without a human confirming"),
            ("AGENTLATCH-AG006", "static",
             "Approval exists in the framework but the code switches it off"),
            ("AGENTLATCH-MAN001", "manifest",
             "The manifest declares a dangerous capability with no approval step"),
        ),
    ),
    Gate(
        "ALR10",
        "Secret hygiene",
        "No credentials in source, config or prompts",
        ("ASI03", "ASI04"),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-SEC001", "static",
             ("A secret in the project can be read by the agent, its prompts or anyone with the "
              "code")),
            ("ALR10-S01", "static",
             "A private key in the project lets anyone with the code act as its owner"),
            ("ALR10-S02", "static",
             "A password inside a connection URL is exposed wherever the URL is logged or shared"),
            ("ALR10-R01", "runtime",
             "A credential sent with a tool call crosses to that tool's server and its logs"),
            ("ALR10-R02", "runtime",
             "A credential in tool output lands in the model's context and transcripts"),
        ),
        policy_keys=("allowed_secret_tools",),
    ),
    Gate(
        "ALR11",
        "Dependency integrity",
        "Pinned dependencies have no known advisories",
        ("ASI04",),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-DEP001", "dependency audit (opt-in)",
             "A known-vulnerable package is part of the agent's supply chain"),
            ("ALR11-S01", "static",
             "Trusting remote model code makes a hub repository part of the agent's supply chain"),
            ("ALR11-S02", "static",
             "A skill or instruction file that runs downloaded code adds unreviewed code to the agent"),
        ),
    ),
    Gate(
        "ALR12",
        "Secure transport",
        "TLS is verified and agent or tool traffic does not use plain HTTP",
        ("ASI02", "ASI07"),
        ("Art. 15",),
        detectors=(
            ("AGENTLATCH-PY003", "static",
             "Disabled TLS checks let anyone on the network read or alter the agent's traffic"),
            ("ALR12-S01", "static",
             "Plaintext endpoints let anyone on the path read or rewrite peer traffic"),
            ("ALR12-S02", "static",
             "Disabled TLS checks in JavaScript let anyone on the path read or alter traffic"),
        ),
    ),
    Gate(
        "ALR13",
        "Memory and context integrity",
        "Untrusted content is not written to agent memory or vector stores",
        ("ASI06",),
        ("Art. 15",),
        detectors=(
            ("ALR13-S01", "static",
             "Untrusted text written to memory comes back as context the agent trusts"),
            ("ALR13-S02", "static",
             "One memory shared by every session lets one user's context reach another"),
        ),
    ),
    Gate(
        "ALR14",
        "Rogue agent containment",
        "Agents cannot modify their own prompts or config, or spawn agents without limits",
        ("ASI10",),
        ("Art. 14", "Art. 15"),
        detectors=(
            ("ALR14-S01", "static",
             ("An agent that rewrites its own prompts or settings keeps instructions after the "
              "session")),
            ("ALR14-S02", "static",
             "Persistence brings the agent back after it is stopped, outside a user's view"),
            ("ALR14-S03", "static",
             "Installing packages at runtime pulls unreviewed code into the agent process"),
        ),
    ),
    Gate(
        "ALR15",
        "Tamper-evident audit trail",
        "The record of what the agent did cannot be altered, deleted or rebuilt unnoticed",
        ("ASI10",),
        ("Art. 12", "Art. 15"),
        detectors=(
            ("ALR15-R01", "runtime",
             ("An agent, or whoever holds its account, can hide what it did by editing or "
              "rebuilding its own audit log")),
            ("ALR15-R02", "runtime",
             ("An event store that does not seal its rows can be changed without a trace, so "
              "its record cannot be checked at all")),
        ),
    ),
    Gate(
        "ALR16",
        "Package installation integrity",
        "Tool-invoked package installs use trusted sources and fixed versions",
        ("ASI04", "ASI05"),
        ("Art. 15",),
        detectors=(
            ("ALR16-001", "runtime",
             "Tool arguments invoke a package install the operator never reviewed"),
            ("ALR16-002", "runtime",
             ("The install pulls from a custom index, VCS, URL or local path instead of "
              "the trusted source")),
            ("ALR16-003", "runtime",
             ("The install is unpinned, hashless or a lookalike name, so its content is "
              "not fixed")),
            ("ALR16-004", "runtime",
             ("The install arrives through a pipe-to-shell, chained command or "
              "write-then-run sequence")),
        ),
        policy_keys=("suppressions", "gates", "packages", "indexes", "mode"),
    ),
    Gate(
        "ALR17",
        "Tool argument scoping",
        "Tool arguments cannot reach internal network addresses or files outside the tool's scope",
        ("ASI02", "ASI03"),
        ("Art. 15",),
        detectors=(
            ("ALR17-S01", "static",
             ("A tool that fetches a model-chosen URL with no host limit can be pointed at "
              "internal services or a cloud metadata endpoint")),
            ("ALR17-S02", "static",
             ("A tool that opens a model-chosen path with no containment check can reach files "
              "outside its folder")),
            ("ALR17-S03", "static",
             "A JavaScript tool that fetches a model-chosen URL can reach internal services"),
            ("ALR17-S04", "static",
             "A JavaScript tool that opens a model-chosen path can reach files outside its folder"),
            ("ALR17-R01", "runtime",
             ("A tool call whose URL argument targets a loopback, private, link-local or "
              "metadata address, or hides it, reaches inside the network the agent runs in")),
            ("ALR17-R02", "runtime",
             ("A tool call whose path argument climbs out of its folder or names a credential "
              "file reads or writes what the tool was never meant to serve")),
        ),
        policy_keys=("allowed_internal_hosts",),
    ),
)

# Derived from the gate groups above, flat and in gate order. Never add to this directly.
DETECTORS: tuple[Detector, ...] = tuple(
    Detector(detector_id, item.id, mode, reason)
    for item in GATES
    for detector_id, mode, reason in item.detectors
)

# Records that report on the scan itself rather than a security outcome; they belong to no gate.
DIAGNOSTICS: dict[str, str] = {
    "AGENTLATCH-MAN000": "Manifest could not be read or has an invalid field",
    "ALR02-090": ("ALR02 could not compare a tool list with an approved baseline "
                  "(coverage, never a pass)"),
    "ALR02-099": "ALR02 per-comparison summary",
    "ALR03-090": "ALR03 could not fully identify an endpoint from its handshake (coverage)",
    "ALR03-099": "ALR03 per-scan summary",
    "ALR04-090": "ALR04 could not inspect enough of a tool definition (coverage)",
    "ALR04-099": "ALR04 per-scan summary",
    "ALR16-090": "ALR16 could not fully inspect a tool-call argument (coverage)",
    "ALR16-099": "ALR16 per-scan summary",
    "ALR05-R90": "ALR05 could not inspect tool output (no payload recorded, or output was cut)",
    "ALR10-R90": "ALR10 saw a tool call but no payload record (coverage)",
    "ALR17-090": "ALR17 could not fully inspect a tool-call argument (coverage, never a pass)",
    "ALR17-099": "ALR17 per-event summary",
}

# Runtime detectors that cite only a subset of their gate's OWASP categories. Other runtime
# detectors cite their gate's full list; static rules list their own in owasp.RULE_CATEGORIES.
RUNTIME_DETECTOR_CATEGORIES: dict[str, tuple[str, ...]] = {
    "ALR10-R01": ("ASI03",),
    "ALR10-R02": ("ASI03",),
}

GATES_BY_ID: dict[str, Gate] = {gate.id: gate for gate in GATES}
DETECTORS_BY_ID: dict[str, Detector] = {detector.id: detector for detector in DETECTORS}


def gate(gate_id: str) -> Gate:
    return GATES_BY_ID[gate_id]


def gate_for(rule_id: str) -> Gate | None:
    detector = DETECTORS_BY_ID.get(rule_id)
    return GATES_BY_ID[detector.gate] if detector else None


def short_id(rule_id: str) -> str:
    """'AGENTLATCH-PRM001' -> 'PRM001'. Suppressions accept either form."""
    return rule_id.removeprefix("AGENTLATCH-")


def display_id(rule_id: str) -> str:
    """What people read: 'PRM001 (ALR01)'. A detector already named after its gate stays as is."""
    short = short_id(rule_id)
    found = gate_for(rule_id)
    if found is None or short.startswith(found.id):
        return short
    return f"{short} ({found.id})"


def gate_label(rule_id: str) -> str:
    found = gate_for(rule_id)
    return f"{found.id} {found.name}" if found else "none"


def gate_entry(rule_id: str) -> dict[str, str] | None:
    found = gate_for(rule_id)
    return {"id": found.id, "name": found.name} if found else None


def detectors_for(gate_id: str) -> list[Detector]:
    return [detector for detector in DETECTORS if detector.gate == gate_id]


def detector_owasp(detector: Detector) -> tuple[str, ...]:
    """Static detectors list their own categories in owasp.py; runtime ones cite their gate's,
    unless RUNTIME_DETECTOR_CATEGORIES narrows them to a subset."""
    specific = RULE_CATEGORIES.get(detector.id)
    if specific is None:
        specific = RUNTIME_DETECTOR_CATEGORIES.get(detector.id)
    return specific if specific is not None else GATES_BY_ID[detector.gate].owasp


def gate_status(gate_id: str) -> str:
    detectors = detectors_for(gate_id)
    if not detectors:
        return "no checks yet"
    if all(detector.mode == "runtime" for detector in detectors):
        return "preview (runtime)"
    return "partial"


def _codes(ids: tuple[str, ...]) -> str:
    return ", ".join(f"`{item}`" for item in ids)


def render_markdown() -> str:
    lines: list[str] = [
        "# Gates",
        "",
        ("<!-- Generated by `python -I -m agent_latch.catalog > docs/GATES.md`."
        " Edit src/agent_latch/catalog.py instead. -->"),
        "",
        ("A gate is a security outcome AgentLatch checks for, such as \"destructive actions need"
        " human approval\". Every detector, whether a static scanner rule or a runtime check,"
        " belongs to exactly one gate. Framework references are mapped per gate."),
        "",
        ("- Gate IDs are `ALRnn`. New static detectors are named `ALRnn-Snn` and new runtime"
        " detectors `ALRnn-Rnn`."),
        ("- Existing detectors keep their IDs. Reports show them short with their gate, for example"
        " `PRM001 (ALR01)`. SARIF `ruleId` and JSON `rule_id` keep the full ID"
        " (`AGENTLATCH-PRM001`), and suppressions accept either form."),
        ("- `partial` means the gate has some checks, not that the outcome is fully verified."
        " `no checks yet` means AgentLatch has no detector for it. A gate without findings is not"
        " a guarantee."),
        ("- Tier `free` ships in this package. A `pro` gate is installed as a separate plugin"
        " package (entry-point group `agent_latch.gates`, see [gate-plugins.md](gate-plugins.md))."
        " Every gate is `free` today."),
        "",
        "## Gates and frameworks",
        "",
        "| Gate | Name | Outcome | Detectors | OWASP Agentic | EU AI Act | Status | Tier |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for item in GATES:
        detectors = ", ".join(f"`{short_id(d.id)}`" for d in detectors_for(item.id)) or "none"
        lines.append(
            f"| `{item.id}` | {item.name} | {item.outcome} | {detectors} | {_codes(item.owasp)}"
            f" | {', '.join(item.eu_ai_act)} | {gate_status(item.id)} | {item.tier} |"
        )
    lines += [
        "",
        "## Detectors",
        "",
        ("Detection details and blind spots for the static rules are in [RULES.md](RULES.md);"
        " the runtime checks are described in [runtime.md](runtime.md)."),
        "",
        "| Detector | Gate | Mode | Why this gate | OWASP Agentic |",
        "|---|---|---|---|---|",
    ]
    for detector in DETECTORS:
        lines.append(
            f"| `{short_id(detector.id)}` | `{detector.gate}` | {detector.mode} | {detector.reason}"
            f" | {_codes(detector_owasp(detector))} |"
        )
    lines += [
        "",
        "Diagnostics report on the scan itself and belong to no gate: "
        + "; ".join(f"`{short_id(rule_id)}` {text.lower()}" for rule_id, text in DIAGNOSTICS.items())
        + ".",
        "",
        "## Framework references",
        "",
        ("These mappings are informational. They show where a gate may provide evidence relevant"
        " to a framework. They are not a compliance assessment, certification, or endorsement."),
        "",
        f"- [{OWASP_AGENTIC_TITLE}]({OWASP_AGENTIC_URL}): "
        + "; ".join(f"{cid} {name}" for cid, name in ASI_CATEGORIES.items())
        + ".",
        f"- {EU_AI_ACT_TITLE}: "
        + "; ".join(f"{article} {name}" for article, name in EU_AI_ACT_ARTICLES.items())
        + ". These articles set requirements for high-risk AI systems; whether they apply depends"
        " on the system and its use.",
        "- ISO/IEC 42001: not mapped yet.",
        "",
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    print(render_markdown(), end="")
