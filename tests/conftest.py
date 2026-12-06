"""Shared test setup."""

from __future__ import annotations

import pytest

from agent_latch.runtime import importer


@pytest.fixture(autouse=True)
def _no_installed_gate_plugins(monkeypatch: pytest.MonkeyPatch) -> None:
    """Hide gate plugins installed in the developer's environment (for example
    ``pip install -e examples/gate-plugin``), so every test sees the built-in gates only unless it
    adds plugins itself. ``importer._real_plugin_entry_points`` keeps the real lookup."""
    monkeypatch.setattr(importer, "_real_plugin_entry_points", importer._plugin_entry_points,
                        raising=False)
    monkeypatch.setattr(importer, "_plugin_entry_points", list)
