"""ALR17 Tool argument scoping: the static rules (S01, S02) and the runtime gate (R01, R02)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from agent_latch import catalog
from agent_latch.gates import alr17
from agent_latch.owasp import RULE_CATEGORIES
from agent_latch.rules import scan_project
from agent_latch.runtime.payloads import masked_record

# --------------------------------------------------------------------------- static rules


def _scan(tmp_path: Path, source: str, name: str = "agent.py") -> list[Any]:
    (tmp_path / name).write_text(source, encoding="utf-8")
    return [f for f in scan_project(tmp_path) if f.rule_id.startswith("ALR17-")]


def _ids(findings: list[Any]) -> list[str]:
    return sorted(f.rule_id for f in findings)


def test_static_rules_belong_to_the_scoping_gate_with_known_categories() -> None:
    gate = catalog.gate("ALR17")
    for rule_id in ("ALR17-S01", "ALR17-S02"):
        assert catalog.DETECTORS_BY_ID[rule_id].gate == "ALR17"
        assert set(RULE_CATEGORIES[rule_id]) <= set(gate.owasp)


@pytest.mark.parametrize(
    "body",
    [
        "    return requests.get(url).text",
        "    target = f'{url}/index'\n    return httpx.get(target).text",
        "    return urllib.request.urlopen(url).read()",
        "    session = requests.Session()\n    return session.get(url).text",
        "    return requests.get(url=url).text",
        "    return requests.get('https://' + url).text",  # the host itself is still the argument
    ],
)
def test_s01_flags_a_tool_that_fetches_a_url_taken_from_its_arguments(
    tmp_path: Path, body: str
) -> None:
    source = (
        "import requests, httpx, urllib.request\n"
        "from langchain_core.tools import tool\n\n"
        f"@tool\ndef fetch(url: str) -> str:\n{body}\n"
    )
    findings = _scan(tmp_path, source)

    assert _ids(findings) == ["ALR17-S01"]
    finding = findings[0]
    assert finding.severity == "medium" and finding.confidence == "medium"
    assert set(finding.owasp) <= set(catalog.gate("ALR17").owasp)
    assert "url" in finding.evidence and "no host check" in finding.evidence


@pytest.mark.parametrize(
    "expression",
    [
        "'https://%s/data' % url",
        "'https://%(h)s/data' % {'h': url}",
        "'https://{}/data'.format(url)",
        "'https://{h}/data'.format(h=url)",
        "f'https://{url}/data'",
        "'https://' + url + '/data'",
    ],
)
def test_s01_flags_a_url_whose_host_is_filled_in_by_a_placeholder(
    tmp_path: Path, expression: str
) -> None:
    source = (
        "import requests\nfrom langchain_core.tools import tool\n\n"
        f"@tool\ndef fetch(url: str) -> str:\n    return requests.get({expression}).text\n"
    )

    assert _ids(_scan(tmp_path, source)) == ["ALR17-S01"], expression


@pytest.mark.parametrize(
    "expression",
    [
        "'https://example.com/data/%s' % item",
        "'https://example.com/data/{}'.format(item)",
        "'https://example.com/data/' + item",
        "f'https://example.com/data/{item}'",
        "'https://example.com?q=%s' % item",
    ],
)
def test_s01_keeps_the_exemption_when_the_host_is_a_literal(
    tmp_path: Path, expression: str
) -> None:
    source = (
        "import requests\nfrom langchain_core.tools import tool\n\n"
        f"@tool\ndef fetch(item: str) -> str:\n    return requests.get({expression}).text\n"
    )

    assert _ids(_scan(tmp_path, source)) == [], expression


def test_s01_decides_whether_a_host_is_fixed_where_the_request_happens(
    tmp_path: Path,
) -> None:
    source = (
        "import requests\nfrom langchain_core.tools import tool\n\n"
        "@tool\ndef later_safe(url: str) -> str:\n"
        "    target = url\n"
        "    response = requests.get(target)\n"  # line 7: unrestricted, a safe assignment follows
        "    target = f'https://example.com/{url}'\n"
        "    return response.text\n\n"
        "@tool\ndef safe_then_use(url: str) -> str:\n"
        "    target = f'https://example.com/{url}'\n"
        "    return requests.get(target).text\n\n"  # fixed host: exempt
        "@tool\ndef safe_then_unsafe(url: str) -> str:\n"
        "    target = f'https://example.com/{url}'\n"
        "    requests.get(target)\n"  # fixed host here: not reported
        "    target = url\n"
        "    return requests.get(target).text\n\n"  # line 21: re-bound to the model's value
        "@tool\ndef rebound_to_constant(url: str) -> str:\n"
        "    target = url\n"
        "    target = 'https://example.com/fixed'\n"
        "    return requests.get(target).text\n\n"  # nothing of the model's reaches this call
        "@tool\ndef appended(url: str) -> str:\n"
        "    target = f'https://example.com/{url}'\n"
        "    target += url\n"
        "    return requests.get(target).text\n"  # += is not a fixed host
    )
    findings = _scan(tmp_path, source)

    assert [(f.rule_id, f.line) for f in findings] == [
        ("ALR17-S01", 7), ("ALR17-S01", 21), ("ALR17-S01", 33)
    ]


def test_s01_treats_a_fixed_host_set_in_a_branch_as_only_a_possibility(tmp_path: Path) -> None:
    source = (
        "import requests\nfrom langchain_core.tools import tool\n\n"
        "@tool\ndef branch(url: str, flag: bool) -> str:\n"
        "    target = 'https://example.com/a'\n"
        "    if flag:\n"
        "        target = url\n"
        "    return requests.get(target).text\n\n"  # line 9: may be the model's value
        "@tool\ndef only_in_branch(url: str, flag: bool) -> str:\n"
        "    if flag:\n"
        "        url = 'https://example.com/a'\n"
        "    return requests.get(url).text\n\n"  # line 15: url may still be the parameter
        "@tool\ndef in_with(url: str) -> str:\n"
        "    with open('x') as handle:\n"
        "        target = 'https://example.com/a'\n"
        "    return requests.get(target).text\n"  # a with block always runs: fixed
    )

    assert [f.line for f in _scan(tmp_path, source)] == [9, 15]


def test_s01_flags_a_base_tool_class_and_a_langchain_url_loader(tmp_path: Path) -> None:
    source = (
        "from langchain.tools import BaseTool\n"
        "from langchain_community.document_loaders import WebBaseLoader\n\n"
        "class Browse(BaseTool):\n"
        "    name = 'browse'\n"
        "    def _run(self, page: str, run_manager=None):\n"
        "        return WebBaseLoader(page).load()\n"
    )

    assert _ids(_scan(tmp_path, source)) == ["ALR17-S01"]


@pytest.mark.parametrize(
    "body",
    [
        # the host is fixed by the code, so the model only picks a path on it
        "    return requests.get(f'https://api.example.com/items/{url}').text",
        "    return requests.get('https://api.example.com/items/' + url).text",
        # an allowlist, a host comparison or a private-address check is a guard
        (
            "    if urlparse(url).hostname not in ALLOWED_HOSTS:\n        raise ValueError(url)\n"
            "    return requests.get(url).text"
        ),
        (
            "    if urlparse(url).hostname != 'docs.example.com':\n"
            "        raise ValueError(url)\n"
            "    return requests.get(url).text"
        ),
        (
            "    ip = ipaddress.ip_address(socket.gethostbyname(urlparse(url).hostname))\n"
            "    assert ip.is_global\n    return requests.get(url).text"
        ),
        "    assert is_allowed_url(url)\n    return requests.get(url).text",
        # the URL does not come from the tool's parameters
        "    return requests.get(CONFIG_URL).text",
    ],
)
def test_s01_stays_quiet_for_fixed_hosts_guards_and_constant_urls(
    tmp_path: Path, body: str
) -> None:
    source = (
        "import ipaddress, socket, requests\nfrom urllib.parse import urlparse\n"
        "from langchain_core.tools import tool\n"
        "ALLOWED_HOSTS = {'docs.example.com'}\nCONFIG_URL = 'https://example.com'\n\n"
        f"@tool\ndef fetch(url: str) -> str:\n{body}\n"
    )

    assert _ids(_scan(tmp_path, source)) == []


def test_s01_ignores_a_function_that_is_not_exposed_to_the_model(tmp_path: Path) -> None:
    source = "import requests\n\ndef helper(url):\n    return requests.get(url).text\n"

    assert _ids(_scan(tmp_path, source)) == []


def test_a_tool_that_declares_approval_is_still_reported_because_approval_is_not_scoping(
    tmp_path: Path,
) -> None:
    source = (
        "import requests\nfrom langchain_core.tools import tool\n\n"
        "@tool(needs_approval=True)\ndef fetch(url: str) -> str:\n"
        "    return requests.get(url).text\n"
    )

    assert _ids(_scan(tmp_path, source)) == ["ALR17-S01"]


@pytest.mark.parametrize(
    ("body", "severity"),
    [
        ("    return open(path).read()", "medium"),
        ("    return Path(path).read_text()", "medium"),
        ("    return (BASE / path).read_text()", "medium"),
        ("    return os.path.join(BASE_DIR, path) and open(os.path.join(BASE_DIR, path)).read()",
         "medium"),
        ("    full = os.path.join(BASE_DIR, path)\n    return open(full).read()", "medium"),
        ("    return os.listdir(path)", "medium"),
        # A bare string prefix is not containment: /srv/data-other starts with /srv/data.
        (
            (
                "    full = os.path.realpath(os.path.join(BASE_DIR, path))\n"
                "    if not full.startswith(BASE_DIR):\n        raise ValueError(path)\n"
                "    return open(full).read()"
            ),
            "medium",
        ),
        ("    return TextLoader(path).load()", "medium"),
        # resolve() alone does not contain anything
        ("    return Path(path).resolve().read_text()", "medium"),
        ("    with open(path, 'w') as handle:\n        handle.write('x')", "high"),
        ("    Path(path).write_text('x')", "high"),
        ("    shutil.copy(path, '/tmp/out')", "high"),
    ],
)
def test_s02_flags_a_tool_that_opens_a_path_taken_from_its_arguments(
    tmp_path: Path, body: str, severity: str
) -> None:
    source = (
        "import os, shutil\nfrom pathlib import Path\n"
        "from langchain_community.document_loaders import TextLoader\n"
        "from langchain_core.tools import tool\n"
        "BASE = Path('/srv/data')\nBASE_DIR = '/srv/data'\n\n"
        f"@tool\ndef read_file(path: str) -> str:\n{body}\n"
    )
    findings = _scan(tmp_path, source)

    assert _ids(findings) == ["ALR17-S02"]
    assert findings[0].severity == severity
    assert "path" in findings[0].evidence and "no path check" in findings[0].evidence


def test_s02_reports_the_write_when_a_tool_reads_and_writes_the_same_path(
    tmp_path: Path,
) -> None:
    source = (
        "from pathlib import Path\nfrom langchain_core.tools import tool\n\n"
        "@tool\ndef copy_note(path: str) -> str:\n"
        "    text = Path(path).read_text()\n"
        "    Path(path).write_text(text.upper())\n"  # line 7: the write sets the severity
        "    return text\n\n"
        "@tool\ndef read_only(path: str) -> str:\n"
        "    return Path(path).read_text()\n"
    )
    findings = _scan(tmp_path, source)

    assert [(f.line, f.severity) for f in findings] == [(7, "high"), (12, "medium")]
    assert "writes to" in findings[0].message and "reads" in findings[1].message


@pytest.mark.parametrize(
    "body",
    [
        (
            "    full = (BASE / path).resolve()\n"
            "    if not full.is_relative_to(BASE):\n        raise ValueError(path)\n"
            "    return full.read_text()"
        ),
        "    return open(secure_filename(path)).read()",
        "    return open(BASE / os.path.basename(path)).read()",
        (
            "    full = os.path.realpath(os.path.join(BASE_DIR, path))\n"
            "    if not full.startswith(BASE_DIR + os.sep):\n        raise ValueError(path)\n"
            "    return open(full).read()"
        ),
        "    if '..' in path:\n        raise ValueError(path)\n    return open(path).read()",
        (
            "    full = os.path.realpath(os.path.join(BASE_DIR, path))\n"
            "    if full != BASE_DIR and not full.startswith(BASE_DIR + '/'):\n"
            "        raise ValueError(path)\n    return open(full).read()"
        ),
        (
            "    full = os.path.realpath(os.path.join(BASE_DIR, path))\n"
            "    if not full.startswith(os.path.join(BASE_DIR, '')):\n"
            "        raise ValueError(path)\n    return open(full).read()"
        ),
        (
            "    full = os.path.realpath(os.path.join(BASE_DIR, path))\n"
            "    if not full.startswith(f'{BASE_DIR}/'):\n        raise ValueError(path)\n"
            "    return open(full).read()"
        ),
        "    return open(safe_join(BASE_DIR, path)).read()",
        "    return open('/srv/data/fixed.txt').read()",  # not the parameter
    ],
)
def test_s02_stays_quiet_when_a_containment_check_is_present(tmp_path: Path, body: str) -> None:
    source = (
        "import os\nfrom pathlib import Path\nfrom langchain_core.tools import tool\n"
        "BASE = Path('/srv/data')\nBASE_DIR = '/srv/data'\n\n"
        f"@tool\ndef read_file(path: str) -> str:\n{body}\n"
    )

    assert _ids(_scan(tmp_path, source)) == []


def test_static_rules_report_in_test_files_at_low_severity_instead_of_dropping_them(
    tmp_path: Path,
) -> None:
    source = (
        "import requests\nfrom langchain_core.tools import tool\n\n"
        "@tool\ndef fetch(url: str) -> str:\n    return requests.get(url).text\n"
    )
    (tmp_path / "tests").mkdir()
    findings = _scan(tmp_path, source, name="tests/test_tools.py")

    assert _ids(findings) == ["ALR17-S01"]
    assert findings[0].severity == "low" and "test file" in findings[0].message


# --------------------------------------------------------------------------- runtime gate


def _event(arguments: Any, *, tool: str = "fetch", server: str = "demo", stage: str = "request",
           payload: Any = ..., method: str = "tools/call", order: int = 1) -> dict[str, Any]:
    if payload is ...:
        payload = {"tool": tool, "arguments": arguments}
    return {
        "run_id": "run1", "order": order, "timestamp": "t", "session_id": "s",
        "request_id": str(order), "client_id": None, "server": server, "method": method,
        "stage": stage, "name": tool, "metadata": {}, "payload": payload,
    }


def _records(arguments: Any, **kwargs: Any) -> list[dict[str, Any]]:
    policy = kwargs.pop("policy", None)
    return alr17.evaluate(_event(arguments, **kwargs), policy=policy)["findings"]


def _by_rule(records: list[dict[str, Any]], rule_id: str) -> list[dict[str, Any]]:
    return [r for r in records if r["rule_id"] == rule_id]


def _signals(records: list[dict[str, Any]], rule_id: str) -> set[str]:
    return {e["signal"] for r in _by_rule(records, rule_id) for e in r["evidence"]}


def _summary(records: list[dict[str, Any]]) -> dict[str, Any]:
    (summary,) = _by_rule(records, alr17.RULE_SUMMARY)
    return summary


def test_the_runtime_gate_is_registered_and_its_ids_match_the_catalog() -> None:
    assert alr17.GATE_ID == "ALR17"
    assert list(alr17.OWASP) == list(catalog.gate("ALR17").owasp)
    assert {d.id for d in catalog.detectors_for("ALR17") if d.mode == "runtime"} == {
        alr17.RULE_URL, alr17.RULE_PATH
    }
    assert {alr17.RULE_COVERAGE, alr17.RULE_SUMMARY} <= set(catalog.DIAGNOSTICS)
    assert alr17.POLICY_KEYS == ("allowed_internal_hosts",)
    assert {s[0] for s in alr17.SIGNALS.values()} == set(alr17.RULE_IDS)


@pytest.mark.parametrize(
    ("url", "signal", "rank"),
    [
        ("http://169.254.169.254/latest/meta-data/iam/security-credentials/", "metadata_endpoint",
         "high"),
        ("http://metadata.google.internal/computeMetadata/v1/", "metadata_endpoint", "high"),
        ("http://[fd00:ec2::254]/latest", "metadata_endpoint", "high"),
        ("http://169.254.10.10/", "link_local_address", "high"),
        ("http://127.0.0.1:8080/admin", "loopback_address", "medium"),
        ("http://localhost./admin", "loopback_address", "medium"),
        ("http://[::1]/", "loopback_address", "medium"),
        ("http://0.0.0.0:9000/", "loopback_address", "medium"),
        ("http://10.1.2.3/", "private_network_address", "medium"),
        ("http://192.168.0.10/", "private_network_address", "medium"),
        ("http://172.16.5.5/", "private_network_address", "medium"),
        ("http://100.64.0.1/", "private_network_address", "medium"),
        ("http://wiki.corp/", "internal_hostname", "low"),
        ("http://redis:6379/", "internal_hostname", "low"),
        ("file:///etc/passwd", "risky_scheme", "high"),
        ("gopher://127.0.0.1:6379/_INFO", "risky_scheme", "high"),
    ],
)
def test_r01_flags_urls_that_point_inside_the_network(url: str, signal: str, rank: str) -> None:
    records = _records({"url": url})

    assert signal in _signals(records, alr17.RULE_URL)
    finding = _by_rule(records, alr17.RULE_URL)[0]
    assert finding["outcome"] == "FINDING" and finding["is_finding"] is True
    assert finding["severity"] == max(
        (alr17.SIGNALS[e["signal"]][1] for e in finding["evidence"]),
        key=lambda value: -alr17._RANK_ORDER[value],
    )
    assert any(e["signal"] == signal and e["rank"] == rank for e in finding["evidence"])


@pytest.mark.parametrize(
    "url",
    [
        "http://2130706433/",  # 127.0.0.1 as one decimal number
        "http://0x7f000001/",
        "http://0x7f.1/",
        "http://127.1/",
        "http://0177.0.0.1:8080/",  # octal
        "http://[::ffff:127.0.0.1]/",  # IPv4-mapped IPv6
        "http://[::ffff:a9fe:a9fe]/",  # 169.254.169.254 as mapped IPv6
        "http://2852039166/",  # 169.254.169.254 as a number
        "http://%31%32%37.0.0.1/",  # percent-encoded octet in the host
    ],
)
def test_r01_sees_through_ways_of_writing_an_internal_address(url: str) -> None:
    records = _records({"url": url})

    assert "ip_obfuscated_internal" in _signals(records, alr17.RULE_URL), url
    assert _by_rule(records, alr17.RULE_URL)[0]["severity"] == "high"


def test_r01_checks_both_readings_of_a_url_parsers_disagree_about() -> None:
    records = _records({"url": "http://good.example\\@127.0.0.1/"})
    signals = _signals(records, alr17.RULE_URL)

    assert {"url_parser_differential", "loopback_address"} <= signals

    records = _records({"url": "https://trusted.example@10.0.0.5/"})
    assert {"userinfo_in_url", "private_network_address"} <= _signals(records, alr17.RULE_URL)


def test_r01_sees_a_wildcard_dns_name_that_embeds_an_internal_address() -> None:
    for host in ("127.0.0.1.nip.io", "10-0-0-5.sslip.io", "localtest.me"):
        assert _signals(_records({"url": f"http://{host}/"}), alr17.RULE_URL) & {
            "wildcard_dns_internal", "loopback_address"
        }, host
    assert _signals(_records({"url": "http://8.8.8.8.nip.io/"}), alr17.RULE_URL) == set()


def test_a_wildcard_dns_name_keeps_the_class_of_the_address_it_embeds() -> None:
    metadata = _signals(_records({"url": "http://169.254.169.254.nip.io/"}), alr17.RULE_URL)
    link_local = _signals(_records({"url": "http://169-254-1-1.sslip.io/"}), alr17.RULE_URL)
    private = _signals(_records({"url": "http://10.0.0.5.nip.io/"}), alr17.RULE_URL)

    assert metadata == {"metadata_endpoint", "wildcard_dns_internal"}
    assert link_local == {"link_local_address", "wildcard_dns_internal"}
    assert private == {"private_network_address", "wildcard_dns_internal"}

    # Allowlisting the name clears an ordinary private host but never a protected address.
    policy = {"allowed_internal_hosts": [
        {"server": "demo", "tool": "fetch", "host": host}
        for host in ("169.254.169.254.nip.io", "169-254-1-1.sslip.io", "10.0.0.5.nip.io")
    ]}
    for host, expected in (
        ("169.254.169.254.nip.io", "FINDING"),
        ("169-254-1-1.sslip.io", "FINDING"),
        ("10.0.0.5.nip.io", "PASS"),
    ):
        record = _by_rule(_records({"url": f"http://{host}/"}, policy=policy), alr17.RULE_URL)
        assert [r["outcome"] for r in record] == [expected], host
        if expected == "FINDING":
            assert {e["signal"] for e in record[0]["evidence"]} >= {
                "metadata_endpoint" if host.startswith("169.254.169") else "link_local_address"
            }


def test_r01_finds_a_url_nested_in_another_urls_query_or_in_free_text() -> None:
    nested = _records({"url": "https://proxy.example/fetch?target=http%3A%2F%2F169.254.169.254%2F"})
    assert "metadata_endpoint" in _signals(nested, alr17.RULE_URL)

    text = _records({"command": "curl -s http://169.254.169.254/latest/user-data"})
    assert "metadata_endpoint" in _signals(text, alr17.RULE_URL)


def test_r01_treats_a_bare_host_under_a_url_like_key_as_a_url() -> None:
    assert "private_network_address" in _signals(
        _records({"endpoint": "10.0.0.5:8080/admin"}), alr17.RULE_URL
    )
    # A bare single word or a file path under such a key is a name, not a host.
    assert _signals(_records({"target": "src/main.py", "server": "prod"}), alr17.RULE_URL) == set()


@pytest.mark.parametrize(
    "url",
    ["https://example.com/a?b=c", "https://8.8.8.8/dns", "http://93.184.216.34/", "https://a.b.c.example.org:8443/x"],
)
def test_r01_stays_quiet_for_public_addresses(url: str) -> None:
    records = _records({"url": url})

    assert not _by_rule(records, alr17.RULE_URL)
    summary = _summary(records)
    assert summary["outcome"] == "NO_SIGNAL" and summary["is_finding"] is False


@pytest.mark.parametrize(
    "value",
    [
        "../../etc/passwd",
        "..\\..\\Windows\\win.ini",
        "..%2f..%2fetc%2fpasswd",
        "%2e%2e/%2e%2e/secret",
        "%252e%252e/%252e%252e/secret",  # double encoded
        "docs/../../../x",
    ],
)
def test_r02_flags_a_path_that_climbs_out_of_its_folder(value: str) -> None:
    records = _records({"path": value})

    assert "path_traversal_escape" in _signals(records, alr17.RULE_PATH), value
    assert _by_rule(records, alr17.RULE_PATH)[0]["severity"] == "high"


@pytest.mark.parametrize(
    "value",
    [
        "/etc/shadow",
        "/etc/passwd",
        "/proc/self/environ",
        "/var/run/docker.sock",
        "~/.ssh/id_rsa",
        "/home/dev/.aws/credentials",
        "/srv/app/.env",
        "/srv/app/.env.production",
        "C:\\Windows\\System32\\config\\SAM",
        "/var/www/uploads/../../../../etc/passwd",  # absolute, lands on a system file
    ],
)
def test_r02_flags_credential_and_system_files(value: str) -> None:
    assert "sensitive_file" in _signals(_records({"file": value}), alr17.RULE_PATH), value


def test_r02_flags_a_nul_byte_and_a_unc_path() -> None:
    assert "null_byte_in_path" in _signals(_records({"path": "report\x00.png"}), alr17.RULE_PATH)
    assert "null_byte_in_path" in _signals(_records({"path": "report%00.png"}), alr17.RULE_PATH)
    unc = _by_rule(_records({"path": "\\\\attacker\\share\\x"}), alr17.RULE_PATH)[0]
    assert {e["signal"]: e["rank"] for e in unc["evidence"]} == {"unc_path": "medium"}


def test_r02_ranks_dot_segments_that_stay_inside_low() -> None:
    records = _records({"path": "notes/2024/../today.txt"})

    assert _signals(records, alr17.RULE_PATH) == {"dot_segments"}
    assert _by_rule(records, alr17.RULE_PATH)[0]["severity"] == "low"


@pytest.mark.parametrize(
    "arguments",
    [
        {"path": "notes/today.txt"},
        {"path": "/srv/data/report.csv"},
        {"path": "/srv/app/.env.example"},
        {"path": "~/notes.txt"},
        {"query": "what does ../ mean in a shell path?"},  # free text, not a path
        {"message": "see /etc/passwd for details and ../../ too"},  # spaces: not a bare path
        {"url": "https://example.com/a/../b"},  # a URL's dot segments are R01's concern
        {"count": 3, "flag": True, "items": [1, 2, None]},
    ],
)
def test_r02_stays_quiet_for_ordinary_arguments(arguments: Any) -> None:
    assert not _by_rule(_records(arguments), alr17.RULE_PATH)


def test_a_call_can_carry_both_kinds_and_each_has_its_own_record_and_severity() -> None:
    records = _records({"url": "http://10.0.0.1/", "path": "../../x"})

    url, path = _by_rule(records, alr17.RULE_URL)[0], _by_rule(records, alr17.RULE_PATH)[0]
    assert (url["severity"], path["severity"]) == ("medium", "high")
    assert _summary(records)["outcome"] == "FINDING"
    assert _summary(records)["highest_severity"] == "high"


def test_evidence_holds_signals_pointers_and_hashes_but_never_the_value() -> None:
    secret_url = "http://169.254.169.254/latest/meta-data/iam/UNIQUE-ROLE-NAME"
    secret_path = "../../home/UNIQUE-USER/.ssh/id_rsa"
    records = _records({"outer": {"items": [{"url": secret_url}]}, "path": secret_path})
    text = json.dumps(records)

    for leaked in ("169.254", "UNIQUE-ROLE-NAME", "UNIQUE-USER", "id_rsa", "meta-data"):
        assert leaked not in text, leaked
    url = _by_rule(records, alr17.RULE_URL)[0]
    assert url["evidence"][0]["field"] == "$/arguments/outer/items/0/url"
    assert len(url["evidence"][0]["sha256"]) == 64
    assert url["entity"] == {"server": "demo", "tool": "fetch"}


def test_a_mapping_key_that_is_data_never_appears_in_an_evidence_pointer() -> None:
    arguments = {
        "http://corp-wiki.internal/UNIQUE-KEY-URL": {"url": "http://10.0.0.5/"},
        "/home/UNIQUE-KEY-USER/.ssh": {"path": "../../x"},
        "ghp_" + "UniqueKeyToken0042" * 2: {"url": "http://127.0.0.1/"},
        "a plain sentence key": {"file": "/etc/shadow"},
        "MixedCase_ok": {"endpoint": "http://localhost/"},
    }
    records = _records(arguments, policy={"allowed_internal_hosts": [
        {"server": "demo", "tool": "fetch", "host": "localhost"}]})
    text = json.dumps(records)

    for leaked in ("corp-wiki", "UNIQUE-KEY-URL", "UNIQUE-KEY-USER", ".ssh", "UniqueKeyToken",
                   "plain sentence"):
        assert leaked not in text, leaked
    fields = {e["field"] for r in records for e in r["evidence"]}
    # Plain identifiers stay readable, everything else is an opaque, stable hash.
    assert "$/arguments/MixedCase_ok/endpoint" in fields
    hashed = {f for f in fields if "/~k" in f}
    assert len(hashed) == 4 and all(len(f.split("/")[2]) == 10 for f in hashed)
    assert fields == {e["field"] for r in _records(arguments, policy={
        "allowed_internal_hosts": [{"server": "demo", "tool": "fetch", "host": "localhost"}]})
        for e in r["evidence"]}  # the same call gives the same pointers


def test_a_url_key_still_drives_the_url_hint_while_staying_out_of_the_output() -> None:
    # The original key stays internal: "callback_url" marks its bare-host value as a URL.
    records = _records({"callback_url": "10.0.0.5:8080/admin"})

    assert "private_network_address" in _signals(records, alr17.RULE_URL)
    assert _by_rule(records, alr17.RULE_URL)[0]["evidence"][0]["field"] == (
        "$/arguments/callback_url"
    )


def test_every_record_has_the_fields_the_importer_and_report_read() -> None:
    required = {
        "gate_id", "rule_id", "family", "entity", "record_id", "stage", "outcome", "is_finding",
        "suppressed", "severity", "owasp", "evidence", "evidence_count", "message",
    }
    records = _records({"url": "http://127.0.0.1/", "path": "/etc/shadow"})

    assert len(records) == 3  # R01, R02 and the summary
    for record in records:
        assert required <= set(record), record["rule_id"]
        assert record["gate_id"] == "ALR17" and record["owasp"] == list(alr17.OWASP)
        assert record["rule_id"] in {
            alr17.RULE_URL, alr17.RULE_PATH, alr17.RULE_COVERAGE, alr17.RULE_SUMMARY
        }
    assert json.dumps(records)  # serialisable for the CSV and SARIF writers


def test_only_tool_call_requests_are_inspected_and_everything_else_is_not_a_pass() -> None:
    bad = {"url": "http://127.0.0.1/"}

    assert alr17.evaluate(_event(bad, stage="response"))["findings"] == []
    assert alr17.evaluate(_event(bad, method="tools/list"))["findings"] == []
    assert alr17.evaluate(_event(bad, method="initialize"))["findings"] == []


@pytest.mark.parametrize(
    ("event", "note"),
    [
        (_event(None, payload=None), "payload_unavailable"),
        (_event(None, payload={"tool": "fetch"}), "call_arguments_unavailable"),
        (_event(None, payload={"arguments": {"url": "x"}}), "call_arguments_unavailable"),
        (_event(None, payload={"tool": "fetch", "arguments": "http://127.0.0.1"}),
         "call_arguments_unavailable"),
    ],
)
def test_missing_input_is_coverage_never_a_pass(event: dict[str, Any], note: str) -> None:
    records = alr17.evaluate(event)["findings"]

    assert [r["rule_id"] for r in records] == [alr17.RULE_COVERAGE]
    assert records[0]["outcome"] == "NOT_INSPECTED" and records[0]["is_finding"] is True
    assert records[0]["coverage_notes"] == [note]


def test_a_malformed_event_is_reported_not_raised() -> None:
    records = alr17.evaluate("not an event")["findings"]  # type: ignore[arg-type]

    assert records[0]["coverage_notes"] == ["malformed_event"]


def test_hitting_a_limit_is_reported_and_the_part_that_was_read_still_counts() -> None:
    many = {f"k{i}": "x" for i in range(alr17.MAX_STRINGS + 50)}
    many["url"] = "http://127.0.0.1/"
    long_text = {"note": "a" * (alr17.MAX_STRING_CHARS + 10)}

    cut = _records(many)
    assert _by_rule(cut, alr17.RULE_COVERAGE)[0]["coverage_notes"] == ["argument_limit_reached"]
    assert _summary(cut)["outcome"] in {"FINDING", "NOT_INSPECTED"}
    trimmed = _records(long_text)
    assert _by_rule(trimmed, alr17.RULE_COVERAGE)[0]["coverage_notes"] == ["string_truncated"]
    assert _summary(trimmed)["outcome"] == "NOT_INSPECTED"  # incomplete is never NO_SIGNAL


def test_the_walk_is_bounded_for_deeply_nested_arguments() -> None:
    nested: Any = "http://127.0.0.1/"
    for _ in range(5000):
        nested = {"a": nested}

    records = _records(nested)

    assert records  # no RecursionError


def test_the_operator_allowlist_records_an_expected_internal_host_as_a_pass() -> None:
    policy = {"allowed_internal_hosts": [
        {"server": "demo", "tool": "fetch", "host": "wiki.corp"},
        {"server": "demo", "tool": "fetch", "host": "169.254.169.254"},
    ]}

    allowed = _records({"url": "http://wiki.corp/page"}, policy=policy)
    record = _by_rule(allowed, alr17.RULE_URL)[0]
    assert record["outcome"] == "PASS" and record["is_finding"] is False
    assert record["note"] == "allowed by policy.allowed_internal_hosts"
    assert _summary(allowed)["outcome"] == "NO_SIGNAL"

    # Metadata, scheme and obfuscation signals are never allowed away, even when listed.
    metadata = _records({"url": "http://169.254.169.254/"}, policy=policy)
    assert _by_rule(metadata, alr17.RULE_URL)[0]["outcome"] == "FINDING"
    # The allowance is for one server and tool only.
    other = _records({"url": "http://wiki.corp/page"}, policy=policy, tool="other")
    assert _by_rule(other, alr17.RULE_URL)[0]["outcome"] == "FINDING"
    other_server = _records({"url": "http://wiki.corp/page"}, policy=policy, server="x")
    assert _by_rule(other_server, alr17.RULE_URL)[0]["outcome"] == "FINDING"
    # A bad policy value is ignored, not trusted.
    broken = _records({"url": "http://wiki.corp/"}, policy={"allowed_internal_hosts": "wiki.corp"})
    assert _by_rule(broken, alr17.RULE_URL)[0]["outcome"] == "FINDING"


def test_results_are_deterministic_for_the_same_call() -> None:
    arguments = {"b": "http://10.0.0.1/", "a": "http://127.0.0.1/", "path": "../x"}

    assert _records(arguments) == _records(dict(reversed(list(arguments.items()))))


def test_it_works_on_a_masked_payload_exactly_as_the_proxy_stores_it() -> None:
    body = masked_record({"payload": {
        "tool": "fetch",
        "arguments": {"url": "http://169.254.169.254/latest", "api_key": "sk-" + "x" * 30},
        "tool_definition": None,
    }}, 4000)["payload"]

    records = alr17.evaluate(_event(None, payload=body))["findings"]

    assert "metadata_endpoint" in _signals(records, alr17.RULE_URL)
    assert "x" * 30 not in json.dumps(records)


def test_startup_capabilities_name_what_the_gate_cannot_see() -> None:
    capabilities = {c["check"]: c for c in alr17.startup_capabilities()}

    assert capabilities["url_arguments"]["outcome"] == "SUPPORTED"
    assert capabilities["path_arguments"]["outcome"] == "SUPPORTED"
    for check in ("dns_resolution", "redirects", "shell_commands", "symlinks"):
        assert capabilities[check]["outcome"] == "UNSUPPORTED" and capabilities[check]["reason"]


# --------------------------------------------------------------------------- end to end


def _record_ssrf_run(tmp_path: Path) -> tuple[Path, Path]:
    from agent_latch.runtime.events import ToolCall, ToolInfo, ToolOutput
    from agent_latch.runtime.payloads import PayloadFile, PayloadTap
    from agent_latch.runtime.trace import TraceLog

    trace_path, payloads_path = tmp_path / "trace.jsonl", tmp_path / "payloads.jsonl"
    trace = TraceLog(trace_path, summary=None, transport="http")
    payload_file = PayloadFile(payloads_path)
    tap = PayloadTap([payload_file])
    tools = [ToolInfo("fetch_page", "demo", "Fetch a page.", {"type": "object"})]
    trace.tools_listed(session_id="s", request_id="1", server="demo", tools=tools)
    tap.tools_listed(session_id="s", request_id="1", client_id=None, server="demo", tools=tools)
    for request_id, arguments in (
        ("2", {"url": "http://169.254.169.254/latest/meta-data/iam/UNIQUE-ROLE"}),
        ("3", {"url": "https://example.com/docs"}),
        ("4", {"path": "../../home/UNIQUE-USER/.ssh/id_rsa"}),
    ):
        call = ToolCall("s", request_id, None, "fetch_page", "demo", arguments, "t")
        trace.call_request(call)
        tap.call_request(call)
        output = ToolOutput(("ok",), None, False)
        trace.call_response(call, output, 1.0)
        tap.call_response(call, output, 1.0)
    trace.close()
    payload_file.close()
    return trace_path, payloads_path


def test_the_importer_runs_the_gate_and_writes_rows_csv_and_sarif_without_the_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    import csv

    from agent_latch.cli import main as scan_main
    from agent_latch.runtime.importer import RuntimeLogImporter, discover_gates

    trace_path, payloads_path = _record_ssrf_run(tmp_path)
    results_csv = tmp_path / "gate-results.csv"
    RuntimeLogImporter(
        trace_path, results_csv, discover_gates(), payloads_path=payloads_path, follow=False
    ).run()

    with results_csv.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    found = [
        item
        for row in rows
        if row["gate_id"] == "ALR17"
        for item in json.loads(row["result_json"])["findings"]
    ]
    findings = {(f["rule_id"], f["severity"]) for f in found if f["is_finding"]}
    assert findings == {("ALR17-R01", "high"), ("ALR17-R02", "high")}
    # one summary per inspected call: two findings, one clean
    summaries = [f["outcome"] for f in found if f["rule_id"] == alr17.RULE_SUMMARY]
    assert sorted(summaries) == ["FINDING", "FINDING", "NO_SIGNAL"]

    sarif = (tmp_path / "gate-results.sarif").read_text(encoding="utf-8")
    for leaked in ("169.254", "UNIQUE-ROLE", "UNIQUE-USER", "id_rsa"):
        assert leaked not in results_csv.read_text(encoding="utf-8"), leaked
        assert leaked not in sarif, leaked
    assert "ALR17-R01" in sarif and "ALR17-R02" in sarif

    assert scan_main([str(tmp_path), "--runtime-result", str(results_csv), "--plain",
                      "--fail-on", "none"]) == 0
    report = capsys.readouterr().out
    assert "ALR17" in report and "ALR17-R01" in report
    assert "UNIQUE" not in report


def test_a_run_without_a_payload_file_gets_a_coverage_row_not_a_clean_result(
    tmp_path: Path,
) -> None:
    import csv

    from agent_latch.runtime.importer import RuntimeLogImporter, discover_gates

    trace_path, payloads_path = _record_ssrf_run(tmp_path)
    payloads_path.unlink()
    results_csv = tmp_path / "gate-results.csv"
    RuntimeLogImporter(trace_path, results_csv, discover_gates(), follow=False).run()

    with results_csv.open(encoding="utf-8", newline="") as stream:
        rows = [r for r in csv.DictReader(stream) if r["gate_id"] == "ALR17"]
    records = [f for r in rows for f in json.loads(r["result_json"])["findings"]]
    assert records and {f["rule_id"] for f in records} == {alr17.RULE_COVERAGE}
    assert all(f["outcome"] == "NOT_INSPECTED" for f in records)


def test_the_operator_policy_file_reaches_the_gate_through_import_logs(tmp_path: Path) -> None:
    import csv

    from agent_latch.runtime.importer import RuntimeLogImporter, discover_gates, load_policy

    trace_path, payloads_path = _record_ssrf_run(tmp_path)
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "allowed_internal_hosts:\n  - {server: demo, tool: fetch_page, host: 169.254.169.254}\n"
        "  - {server: demo, tool: fetch_page, host: wiki.corp}\n",
        encoding="utf-8",
    )
    results_csv = tmp_path / "gate-results.csv"
    RuntimeLogImporter(
        trace_path, results_csv, discover_gates(load_policy(policy_file)),
        payloads_path=payloads_path, follow=False,
    ).run()

    with results_csv.open(encoding="utf-8", newline="") as stream:
        records = [
            f
            for r in csv.DictReader(stream) if r["gate_id"] == "ALR17"
            for f in json.loads(r["result_json"])["findings"]
        ]
    # The metadata endpoint is never allowed away, even when the operator lists it.
    assert any(f["rule_id"] == "ALR17-R01" and f["outcome"] == "FINDING" for f in records)
