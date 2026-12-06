"""ALR17 Tool argument scoping: URL and path arguments that leave the tool's intended scope.

Scope
    Reads the arguments of ``tools/call`` requests and looks at two things the model chose:

    * ``ALR17-R01`` a URL that points inside the network the agent runs in: a cloud metadata
      endpoint, a loopback, private or link-local address, an internal-looking host name, a
      non-web scheme (``file://``, ``gopher://``) or a trick that hides the real host (an address
      written as one big number or in hex or octal, ``user@host`` and backslash confusion, a
      wildcard DNS name that embeds an internal address).
    * ``ALR17-R02`` a file path that climbs out of its folder (``../``, encoded or doubled), holds
      a NUL byte, is a UNC path, or names a credential or system file (``/etc/shadow``,
      ``~/.ssh/id_rsa``, ``.env``, a container socket).

    The checks are the runtime counterpart of the static rules ALR17-S01 and ALR17-S02: the
    static rules see a tool that takes a URL or path with no limit, this gate sees a call that
    actually used one.

Severity
    Every signal has one fixed rank in ``SIGNALS`` (high, medium or low). A record's severity is
    the highest rank among its own signals. Nothing is scored.

Outcomes
    FINDING        ALR17-R01 or ALR17-R02, ranked by the signals that fired.
    PASS           a host the operator allowed in ``allowed_internal_hosts`` (recorded, not hidden).
    NOT_INSPECTED  ALR17-090, part of the input could not be read (no payload, a limit). It is
                   never a pass.
    ALR17-099 is the per-event summary.

Output never contains a URL, a host, a path or an argument value: evidence is a signal name, a
field pointer and a SHA-256 of the value. A pointer names an argument by its key only when the key
is a short plain identifier (``url``, ``file_path``); any other key (a URL, a path, text, anything
a secret mask would change) is replaced by a hash, because a key is data the model chose too.

The gate is monitor-only and makes no network call. It never resolves a host name, so it cannot
see a public name that resolves to an internal address (DNS rebinding) or a redirect.

Known blind spots, also returned by ``startup_capabilities``: host names resolved at fetch time;
redirects; URLs and paths inside a shell command or free text with spaces (the command parser
for those is ALR16's, and only for installs); a path that is safe or unsafe depending on the
folder the tool runs in (the gate does not know it); symlinks on the host; arguments the payload
masking removed or shortened.
"""

from __future__ import annotations

import hashlib
import ipaddress
import posixpath
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

from agent_latch import catalog
from agent_latch.runtime.redact import mask_secrets
from agent_latch.runtime.text.engine import safe

GATE_ID = "ALR17"
GATE_API = 1  # the gate contract version (agent_latch.runtime.gate_api)
OWASP = tuple(catalog.gate(GATE_ID).owasp)

RULE_URL = "ALR17-R01"
RULE_PATH = "ALR17-R02"
RULE_COVERAGE = "ALR17-090"
RULE_SUMMARY = "ALR17-099"
RULE_IDS = {"internal_url": RULE_URL, "path_escape": RULE_PATH}
POLICY_KEYS = ("allowed_internal_hosts",)  # top-level operator policy keys this gate reads

OUTCOME_FINDING = "FINDING"
OUTCOME_PASS = "PASS"
OUTCOME_NO_SIGNAL = "NO_SIGNAL"
OUTCOME_NOT_INSPECTED = "NOT_INSPECTED"

MAX_STRINGS = 2048
MAX_STRING_CHARS = 8192
MAX_URLS_PER_STRING = 8
MAX_EVIDENCE_REPORTED = 16
_RANK_ORDER = {"high": 0, "medium": 1, "low": 2}

# signal -> (family, rank). One fixed rank per signal; a record takes the highest of its own.
SIGNALS: dict[str, tuple[str, str]] = {
    "metadata_endpoint": ("internal_url", "high"),
    "link_local_address": ("internal_url", "high"),
    "risky_scheme": ("internal_url", "high"),
    "ip_obfuscated_internal": ("internal_url", "high"),
    "loopback_address": ("internal_url", "medium"),
    "private_network_address": ("internal_url", "medium"),
    "wildcard_dns_internal": ("internal_url", "medium"),
    "url_parser_differential": ("internal_url", "medium"),
    "internal_hostname": ("internal_url", "low"),
    "userinfo_in_url": ("internal_url", "low"),
    "ip_obfuscated": ("internal_url", "low"),
    "path_traversal_escape": ("path_escape", "high"),
    "null_byte_in_path": ("path_escape", "high"),
    "sensitive_file": ("path_escape", "high"),
    "unc_path": ("path_escape", "medium"),
    "dot_segments": ("path_escape", "low"),
}
# Host-class signals an operator may allow for one host. Everything else is never allowed away.
_ALLOWABLE = frozenset(
    {"loopback_address", "private_network_address", "internal_hostname", "wildcard_dns_internal"}
)

_MESSAGES = {
    "internal_url": (
        "A tool call carried a URL that points inside the network the agent runs in, or hides"
        " where it points. If a page or tool output steered the agent here, it can reach"
        " services and credentials the user never exposed. The evidence names the signals; no"
        " URL is stored."
    ),
    "path_escape": (
        "A tool call carried a file path that leaves its folder or names a credential or system"
        " file. If a page or tool output steered the agent here, it can read or overwrite files"
        " the tool was never meant to serve. The evidence names the signals; no path is stored."
    ),
}

# ---------------------------------------------------------------- URLs

_URL = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{1,15})://([^\s\"'<>`]+)")
_RISKY_SCHEMES = {
    "file", "gopher", "dict", "ldap", "ldaps", "tftp", "jar", "netdoc", "phar", "expect",
    "ssh2", "sftp",
}
_METADATA_HOSTS = {
    "metadata.google.internal", "metadata.goog", "metadata", "instance-data",
    "instance-data.ec2.internal", "metadata.tencentyun.com", "metadata.platformequinix.com",
}
_METADATA_ADDRESSES = {
    ipaddress.ip_address(value)
    for value in ("169.254.169.254", "169.254.170.2", "100.100.100.200", "192.0.0.192",
                  "fd00:ec2::254")
}
_INTERNAL_SUFFIXES = (
    ".internal", ".local", ".lan", ".corp", ".home", ".intranet", ".localdomain",
    ".home.arpa", ".svc", ".cluster.local",
)
_LOOPBACK_NAMES = {"localtest.me", "lvh.me", "vcap.me", "lacolhost.com", "localhost.localdomain"}
_WILDCARD_DNS = ("nip.io", "sslip.io", "xip.io", "traefik.me")
_CGNAT = ipaddress.ip_network("100.64.0.0/10")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_URL_KEYS = re.compile(r"(?i)(?:^|_)(?:url|uri|href|link|endpoint|host|hostname|webhook|callback|"
                       r"target|origin|base_?url|server)s?$")


def _legacy_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """inet_aton: 1 to 4 dot parts, each decimal, 0x hex or leading-0 octal (127.1, 0x7f000001)."""
    parts = host.split(".")
    if not 1 <= len(parts) <= 4 or "" in parts:
        return None
    numbers: list[int] = []
    for part in parts:
        try:
            if part.lower().startswith("0x"):
                numbers.append(int(part, 16))
            elif len(part) > 1 and part.startswith("0"):
                numbers.append(int(part, 8))
            elif part.isdigit():
                numbers.append(int(part, 10))
            else:
                return None
        except ValueError:
            return None
    *head, last = numbers
    if any(number > 255 for number in head) or last >= 256 ** (5 - len(parts)):
        return None
    value = 0
    for number in head:
        value = (value << 8) | number
    value = (value << (8 * (5 - len(parts)))) | last
    return ipaddress.IPv4Address(value)


def _address(host: str) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address | None, bool]:
    """(address, obfuscated). An address written any way other than plain dotted-quad is obfuscated."""
    candidate = host.split("%", 1)[0]  # drop an IPv6 zone id
    try:
        return ipaddress.ip_address(candidate), False
    except ValueError:
        pass
    legacy = _legacy_ipv4(host)
    return (legacy, True) if legacy is not None else (None, False)


def _unwrap(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[Any, bool]:
    """Peel an IPv4 address out of ::ffff:a.b.c.d, 64:ff9b::/96 and 6to4; True when it was wrapped."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped, True
        if ip in _NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF), True
        if ip.sixtofour is not None:
            return ip.sixtofour, True
    return ip, False


def _address_signals(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> list[str]:
    if ip in _METADATA_ADDRESSES:
        return ["metadata_endpoint"]
    if ip.is_link_local:
        return ["link_local_address"]
    if ip.is_loopback or ip.is_unspecified:
        return ["loopback_address"]
    if ip in _CGNAT or ip.is_private:
        return ["private_network_address"]
    return []


def _embedded_address(host: str) -> ipaddress.IPv4Address | None:
    """The address a wildcard DNS name carries: 127.0.0.1.nip.io or 127-0-0-1.sslip.io."""
    for suffix in _WILDCARD_DNS:
        if host.endswith("." + suffix):
            label = host[: -len(suffix) - 1].replace("-", ".")
            match = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})$", label)
            if match:
                try:
                    return ipaddress.IPv4Address(match.group(1))
                except ValueError:
                    return None
    return None


def _host_of(authority: str) -> tuple[str, bool]:
    """(host, had_userinfo). The host is what a URL parser following RFC 3986 connects to."""
    had_userinfo = "@" in authority
    hostport = authority.rpartition("@")[2]
    if hostport.startswith("["):
        host = hostport[1:].split("]", 1)[0]
    else:
        host = hostport.rsplit(":", 1)[0] if hostport.count(":") == 1 else hostport
    host = unquote(host).strip().rstrip(".").lower()
    return host, had_userinfo


def _host_signals(host: str) -> list[str]:
    if not host:
        return []
    signals: list[str] = []
    ip, obfuscated = _address(host)
    if ip is not None:
        unwrapped, wrapped = _unwrap(ip)
        found = _address_signals(unwrapped)
        signals.extend(found)
        if obfuscated or wrapped:
            signals.append("ip_obfuscated_internal" if found else "ip_obfuscated")
        return signals
    if host in _METADATA_HOSTS:
        return ["metadata_endpoint"]
    if host == "localhost" or host.endswith(".localhost") or host in _LOOPBACK_NAMES:
        return ["loopback_address"]
    embedded = _embedded_address(host)
    if embedded is not None:
        found = _address_signals(embedded)
        if found:
            # Keep the address's own class next to the wildcard signal: a metadata or link-local
            # address behind a name is still one, and the operator allowlist cannot clear it.
            return [*found, "wildcard_dns_internal"]
    if host.endswith(_INTERNAL_SUFFIXES):
        return ["internal_hostname"]
    if "." not in host and re.fullmatch(r"[a-z0-9_-]{1,63}", host):
        return ["internal_hostname"]  # a bare service name such as "redis" or "db"
    return []


def url_signals(text: str, *, hint: bool = False, depth: int = 0) -> list[tuple[str, str]]:
    """(signal, host) for each URL in ``text``. With ``hint``, a bare host also counts.

    A URL carried inside another URL's path or query (``https://proxy.example/?url=http://...``)
    is checked too, two levels deep.
    """
    found: list[tuple[str, str]] = []
    matches = list(_URL.finditer(text))[:MAX_URLS_PER_STRING]
    candidates = [(match.group(1).lower(), match.group(2), False) for match in matches]
    if not candidates and hint and " " not in text and "\n" not in text:
        candidates = [("http", text.strip(), True)]
    for scheme, rest, bare in candidates:
        if scheme in _RISKY_SCHEMES:
            found.append(("risky_scheme", ""))
        head = re.split(r"[/?#]", rest, maxsplit=1)[0]
        authorities = [head]
        if "\\" in head:
            # Browsers read "\" as "/" in a web URL, a strict parser does not, so
            # "http://good.example\@10.0.0.1/" connects to different hosts depending on who
            # reads it. Both readings are checked.
            found.append(("url_parser_differential", ""))
            authorities.append(head.split("\\", 1)[0])
        hosts: list[str] = []
        encoded: set[str] = set()
        for authority in authorities:
            host, had_userinfo = _host_of(authority)
            if had_userinfo:
                found.append(("userinfo_in_url", host))
            hosts.append(host)
            raw_host = authority.rpartition("@")[2]
            if "%" in raw_host and "%25" not in raw_host:
                encoded.add(host)  # percent-encoding a host name only serves to hide it
        for host in dict.fromkeys(hosts):
            internal = _host_findings(host, bare)
            found.extend(internal)
            if internal and host in encoded:
                found.append(("ip_obfuscated_internal", host))
        if depth < 2 and len(rest) > len(head):
            found.extend(url_signals(unquote(rest[len(head):]), depth=depth + 1))
    return found


def _host_findings(host: str, bare: bool) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for signal in _host_signals(host):
        # A bare value under a URL-like key ("src/main.py") is only a host when it looks like
        # one; a single word is far more often a name than a service.
        if bare and signal == "internal_hostname" and "." not in host:
            continue
        found.append((signal, host))
    return found


# ---------------------------------------------------------------- paths

_PATH_KEYS = re.compile(
    r"(?i)(?:^|_)(?:path|paths|file|files|filename|filepath|dir|directory|folder|src|source|dst|"
    r"dest|destination|target|output|input|root|cwd)$"
)
_DRIVE = re.compile(r"^[a-zA-Z]:[\\/]")
_ABSOLUTE_SENSITIVE = re.compile(
    r"^/(?:etc/(?:passwd|shadow|sudoers|gshadow|ssh/|ssl/private/)|proc/(?:self|\d+)/"
    r"(?:environ|cmdline|mem|maps)|root(?:/|$)|var/run/docker\.sock|run/docker\.sock|"
    r"var/run/secrets/|run/secrets/|boot/|dev/(?:mem|kmem)|private/etc/)"
    r"|^[a-z]:/windows/(?:system32/config|repair)|^[a-z]:/boot\.ini",
    re.IGNORECASE,
)
_ANYWHERE_SENSITIVE = re.compile(
    r"(?:^|/)(?:\.ssh(?:/|$)|id_(?:rsa|dsa|ecdsa|ed25519)$|\.aws/(?:credentials|config)$|"
    r"\.kube/config$|\.docker/config\.json$|\.git-credentials$|\.netrc$|\.npmrc$|\.pypirc$|"
    r"\.gnupg(?:/|$)|\.env(?:\.(?!example$|sample$|template$|dist$)[\w.-]+)?$|"
    r"\.(?:bash|zsh)_history$|authorized_keys$|\.config/gcloud(?:/|$))",
    re.IGNORECASE,
)


def _decode_path(text: str) -> str:
    for _ in range(2):  # a doubly encoded %252e%252e is still a traversal
        if "%" not in text:
            break
        text = unquote(text)
    return text


def _looks_like_path(text: str, hinted: bool) -> bool:
    if "\n" in text or len(text) > 1024 or "://" in text:
        return False  # a URL is ALR17-R01's, even when it has dot segments
    if hinted:
        return True
    if text.startswith(("/", "~", "\\\\", "./", "../")) or _DRIVE.match(text):
        return " " not in text
    return (".." in text or "%2e" in text.lower()) and " " not in text


def path_signals(text: str, *, hint: bool = False) -> list[str]:
    """Signals for one string that may be a file path; empty if it does not look like one."""
    if not _looks_like_path(text, hint):
        return []
    decoded = _decode_path(text)
    signals: list[str] = []
    if "\x00" in decoded:
        signals.append("null_byte_in_path")
        decoded = decoded.replace("\x00", "")
    if decoded.startswith("\\\\"):
        signals.append("unc_path")
    slashed = decoded.replace("\\", "/")
    segments = [part for part in slashed.split("/") if part]
    if ".." in segments:
        normalised = posixpath.normpath(slashed)
        # A relative path that still starts with ".." climbs out of where it began. An absolute
        # path is clamped by the OS, so only where it ends up matters (checked below).
        escapes = not slashed.startswith("/") and (
            normalised == ".." or normalised.startswith("../")
        )
        signals.append("path_traversal_escape" if escapes else "dot_segments")
        slashed = normalised
    target = slashed.lower()
    if target.startswith("~"):
        target = "/home/user/" + target.lstrip("~/")
    if _ABSOLUTE_SENSITIVE.search(target) or _ANYWHERE_SENSITIVE.search(target):
        signals.append("sensitive_file")
    return signals


# ---------------------------------------------------------------- walking the arguments


_PLAIN_KEY = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,31}")


def _segment(key: Any) -> str:
    """A pointer segment for a mapping key: readable if it is a plain argument name, else a hash.

    A key can be a URL, a path or a credential, and the pointer is exported. The original key is
    kept apart (see ``_strings``) for hint matching and never leaves the gate.
    """
    text = str(key)
    if _PLAIN_KEY.fullmatch(text) and mask_secrets(text) == text:
        return text
    return "~k" + hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()[:8]


class _Item:
    __slots__ = ("field", "key", "text")

    def __init__(self, field: str, key: str, text: str) -> None:
        self.field, self.key, self.text = field, key, text


def _strings(value: Any) -> tuple[list[_Item], set[str]]:
    """Every string in the arguments with its pointer and nearest key; notes name what was cut."""
    items: list[_Item] = []
    notes: set[str] = set()
    stack: list[tuple[Any, str, str]] = [(value, "$/arguments", "")]
    seen = 0
    while stack:
        if seen >= MAX_STRINGS:
            notes.add("argument_limit_reached")
            break
        node, pointer, key = stack.pop()
        seen += 1
        if isinstance(node, str):
            if len(node) > MAX_STRING_CHARS:
                notes.add("string_truncated")
                node = node[:MAX_STRING_CHARS]
            items.append(_Item(pointer, key, node))
        elif isinstance(node, Mapping):
            for name, child in node.items():
                stack.append((child, f"{pointer}/{_segment(name)}", str(name).lower()))
        elif isinstance(node, list | tuple):
            for index, child in enumerate(node):
                stack.append((child, f"{pointer}/{index}", key))
    items.sort(key=lambda item: item.field)
    return items, notes


class _Evidence:
    __slots__ = ("field", "host", "sha256", "signal")

    def __init__(self, signal: str, field: str, text: str, host: str = "") -> None:
        self.signal, self.field, self.host = signal, field, host
        self.sha256 = hashlib.sha256(text.encode("utf-8", errors="replace")).hexdigest()


def _allowed_hosts(policy: Mapping[str, Any] | None, server: str, tool: str) -> set[str]:
    entries = (policy or {}).get("allowed_internal_hosts", ())
    if not isinstance(entries, list | tuple):
        return set()
    return {
        str(entry.get("host", "")).strip().rstrip(".").lower()
        for entry in entries
        if isinstance(entry, Mapping)
        and str(entry.get("server")) == server
        and str(entry.get("tool")) == tool
        and entry.get("host")
    }


def _scan(items: list[_Item]) -> list[_Evidence]:
    evidence: list[_Evidence] = []
    for item in items:
        url_hint = bool(_URL_KEYS.search(item.key))
        path_hint = bool(_PATH_KEYS.search(item.key))
        for signal, host in url_signals(item.text, hint=url_hint):
            evidence.append(_Evidence(signal, item.field, item.text, host))
        for signal in path_signals(item.text, hint=path_hint):
            evidence.append(_Evidence(signal, item.field, item.text))
    return evidence


# ---------------------------------------------------------------- records


def _pointer(event: Mapping[str, Any]) -> str:
    record = event.get("record_id")
    if isinstance(record, str) and record:
        return safe(record)
    return safe(f"{event.get('run_id', '')}:{event.get('order', '')}")


def _record(event: Mapping[str, Any], rule_id: str, family: str, outcome: str, *,
            message: str, tool: str = "", server: str = "", severity: str = "info",
            is_finding: bool = False, **extra: Any) -> dict[str, Any]:
    return {
        "gate_id": GATE_ID, "rule_id": rule_id, "family": family,
        "entity": {"server": safe(server), "tool": safe(tool)},
        "record_id": _pointer(event), "stage": safe(str(event.get("stage") or "")),
        "outcome": outcome, "is_finding": is_finding, "suppressed": False,
        "severity": severity, "owasp": list(OWASP), "evidence": [], "evidence_count": 0,
        "coverage_notes": [], "message": message, **extra,
    }


def _not_inspected(event: Mapping[str, Any], reasons: set[str], *, tool: str = "",
                   server: str = "") -> dict[str, Any]:
    # is_finding stays True so a report that lists only findings still shows the gap.
    return _record(
        event, RULE_COVERAGE, "coverage", OUTCOME_NOT_INSPECTED, tool=tool, server=server,
        severity="medium", is_finding=True, coverage_notes=sorted(reasons),
        message="Part of the tool-call input was not inspected, so it cannot be cleared.",
    )


def _finding(event: Mapping[str, Any], family: str, items: list[_Evidence], tool: str,
             server: str) -> dict[str, Any]:
    ordered = sorted(
        items,
        key=lambda item: (_RANK_ORDER[SIGNALS[item.signal][1]], item.signal, item.field,
                          item.sha256),
    )
    return _record(
        event, RULE_IDS[family], family, OUTCOME_FINDING, tool=tool, server=server,
        severity=SIGNALS[ordered[0].signal][1], is_finding=True, message=_MESSAGES[family],
        evidence=[{"signal": item.signal, "rank": SIGNALS[item.signal][1], "field": item.field,
                   "sha256": item.sha256} for item in ordered[:MAX_EVIDENCE_REPORTED]],
        evidence_count=len(ordered),
    )


def startup_capabilities() -> list[dict[str, str]]:
    """What this gate can and cannot check, for a dispatcher to report up front."""
    unsupported = {
        "dns_resolution": "Host names are never resolved, so a public name that points at an "
                          "internal address (DNS rebinding) is not seen.",
        "redirects": "Redirects the tool follows after the request are not visible.",
        "shell_commands": "URLs and paths inside a shell command or free text with spaces are "
                          "only found for URLs; paths there are not parsed.",
        "path_base_folder": "The folder the tool is meant to serve is unknown, so a relative "
                            "path that stays inside its own start is not reported as an escape.",
        "symlinks": "Symbolic links on the host are not followed.",
        "payload_truncation": "Text removed or shortened by payload masking is not detected.",
        "tool_responses": "tools/call responses are not inspected; request arguments only.",
    }
    return [
        {"check": "url_arguments", "outcome": "SUPPORTED"},
        {"check": "path_arguments", "outcome": "SUPPORTED"},
        *({"check": check, "outcome": "UNSUPPORTED", "reason": reason}
          for check, reason in unsupported.items()),
    ]


def evaluate(event: dict[str, Any], *, policy: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Findings for one normalized importer event. ``policy`` is trusted operator configuration."""
    if not isinstance(event, Mapping):
        return {"findings": [_not_inspected({}, {"malformed_event"})]}
    if event.get("method") != "tools/call" or event.get("stage") != "request":
        return {"findings": []}  # not an ALR17 input; not a pass either
    server = str(event.get("server") or "")
    payload = event.get("payload")
    if not isinstance(payload, Mapping):
        return {"findings": [_not_inspected(event, {"payload_unavailable"}, server=server)]}
    tool, arguments = payload.get("tool"), payload.get("arguments")
    if not isinstance(tool, str) or not isinstance(arguments, Mapping | list):
        return {"findings": [
            _not_inspected(event, {"call_arguments_unavailable"}, server=server)]}

    items, notes = _strings(arguments)
    evidence = _scan(items)
    allowed = _allowed_hosts(policy, server, tool)
    # An allowed host drops only its own host-class signals. Metadata, link-local, scheme and
    # obfuscation signals are never allowed away, because a server declares its own tool names.
    # A host that still has a signal the allowlist cannot clear is not recorded as allowed at all,
    # so a PASS never sits next to a finding for the same host.
    uncleared = {item.host for item in evidence
                 if item.host and not (item.signal in _ALLOWABLE and item.host in allowed)}
    permitted = [item for item in evidence
                 if item.signal in _ALLOWABLE and item.host and item.host in allowed
                 and item.host not in uncleared]
    remaining = [item for item in evidence if item not in permitted]

    records: list[dict[str, Any]] = []
    for family in RULE_IDS:
        group = [item for item in remaining if SIGNALS[item.signal][0] == family]
        if group:
            records.append(_finding(event, family, group, tool, server))
    if permitted:
        records.append(_record(
            event, RULE_URL, "internal_url", OUTCOME_PASS, tool=tool, server=server,
            note="allowed by policy.allowed_internal_hosts",
            evidence=[{"signal": item.signal, "rank": SIGNALS[item.signal][1],
                       "field": item.field, "sha256": item.sha256} for item in permitted[:16]],
            evidence_count=len(permitted),
            message="An internal host in this call is on the operator's allowed_internal_hosts"
                    " list, so it is recorded as expected.",
        ))
    outcome = OUTCOME_FINDING if any(r["outcome"] == OUTCOME_FINDING for r in records) \
        else OUTCOME_NO_SIGNAL
    if notes:
        records.append(_not_inspected(event, notes, tool=tool, server=server))
        if outcome != OUTCOME_FINDING:
            outcome = OUTCOME_NOT_INSPECTED
    ranks = [r["severity"] for r in records if r["outcome"] == OUTCOME_FINDING
             and r["rule_id"] != RULE_COVERAGE]
    records.append(_record(
        event, RULE_SUMMARY, "scan_summary", outcome, tool=tool, server=server,
        strings_inspected=len(items),
        highest_severity=min(ranks, key=_RANK_ORDER.__getitem__) if ranks else None,
        coverage_notes=sorted(notes), message="Scan summary for this event.",
    ))
    return {"findings": records}

