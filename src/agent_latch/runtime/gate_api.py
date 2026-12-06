"""The contract between the importer and a runtime gate, built in or installed as a plugin.

Standard library only, so a gate package can depend on it without pulling in anything else.

A gate is a module (or any object) with:

- ``GATE_ID``: a short, unique ID such as ``"ALR10"`` or ``"DEMO01"``.
- ``evaluate(event, policy=None)``: takes one normalized event and returns
  ``{"findings": [...]}``. It reports findings only and never blocks. ``policy`` is the
  operator's policy file and is passed only when ``evaluate`` accepts it.
- ``POLICY_KEYS``: the top-level policy keys the gate reads (a tuple of strings).
- ``GATE_API``: the contract version, ``1`` today. Required for a plugin.
- Optionally ``availability()``, returning ``("ready", "")`` or ``("unavailable", "<reason>")``.
  The loader calls it once. An unavailable gate stays out of the run and shows in the gate
  coverage with its reason (for example "not licensed"); it is not a load failure.

A plugin registers its module under the ``agent_latch.gates`` entry-point group in its own
package metadata. Plugins come only from the operator's Python environment, never from the
monitored project or a policy file. ``agent-latch-runtime gates`` lists what is installed, and
``import-logs --no-plugin-gates`` runs the built-in gates only.
"""

from __future__ import annotations

from dataclasses import dataclass

GATE_API = 1
ENTRY_POINT_GROUP = "agent_latch.gates"

# What the loader records for each gate before the run starts.
STATE_LOADED = "loaded"
STATE_SKIPPED = "skipped"  # a plugin that failed to load: import error, bad contract, wrong API
STATE_UNAVAILABLE = "unavailable"  # availability() said so, for example "not licensed"
STATE_DISABLED = "disabled"  # turned off by the operator (--no-plugin-gates)
STATES = (STATE_LOADED, STATE_SKIPPED, STATE_UNAVAILABLE, STATE_DISABLED)

SOURCE_BUILT_IN = "built-in"
SOURCE_PLUGIN = "plugin"


class GateDisabled(Exception):
    """Raised from evaluate() to stop this gate for the rest of the run (for example an
    expired license). The importer records it in coverage and never calls the gate again.

    The message is shown in the coverage report, so it must not hold event content.
    """


@dataclass(frozen=True)
class GateStatus:
    """One gate as the loader found it. ``source`` is ``built-in`` or ``plugin``."""

    gate_id: str
    name: str
    source: str
    state: str
    version: str = ""
    detail: str = ""
    package: str = ""
    api: int | None = None
    entry_point: str = ""
    policy_keys: tuple[str, ...] = ()


__all__ = [
    "ENTRY_POINT_GROUP",
    "GATE_API",
    "SOURCE_BUILT_IN",
    "SOURCE_PLUGIN",
    "STATES",
    "STATE_DISABLED",
    "STATE_LOADED",
    "STATE_SKIPPED",
    "STATE_UNAVAILABLE",
    "GateDisabled",
    "GateStatus",
]
