"""Small, explainable static checks. Findings are heuristics, not proof of exploitability."""

from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

from agent_latch import js_scan
from agent_latch.agent_code import scan_agent_code, scan_prompt_yaml
from agent_latch.astutil import walk
from agent_latch.findings import Finding, cap_by_confidence, demote_test_findings, is_test_path
from agent_latch.prompts import check_prompt_text
from agent_latch.scan_coverage import ScanCoverage
from agent_latch.skills import is_instruction_file, scan_instruction_file
from agent_latch.taint import analyze_untrusted_flows

__all__ = [
    "DependencyAuditError",
    "Finding",
    "ScanCoverage",
    "audit_requirements",
    "scan_project",
    "scan_project_with_coverage",
]

MANIFEST_NAMES = ("agent-manifest.yaml", "agent-manifest.yml")
# Standalone prompt templates. .md and .txt count only inside a prompts/ (or prompt/) folder.
PROMPT_SUFFIXES = {".prompt", ".prompty", ".j2", ".jinja", ".jinja2"}
_PROMPT_DIRS = {"prompt", "prompts"}


class DependencyAuditError(RuntimeError):
    """Raised when the optional dependency audit cannot complete reliably."""


# Words a credential name ends in. Bare "token", "key" and "id" are left out on purpose: they name
# too many harmless things, and real tokens are caught by their shape (_TOKEN_VALUE) instead. A
# separator may be "_", "-" or "." (api_key, api-key, signing.key).
_CREDENTIAL_WORDS = (
    r"api[_.-]?key|secret(?:[_.-]?(?:access[_.-]?)?key)?|password|passwd|pwd|passphrase"
    r"|access[_.-]?token|auth[_.-]?token|auth[_.-]?key|bearer[_.-]?token|private[_.-]?key"
    r"|signing[_.-]?key|encryption[_.-]?key"
)
# Deliberately avoids returning matched secret text as evidence. The optional quote after the key
# matches JSON and JavaScript object literals, and a quote with `]` a subscript
# (app.config["SECRET_KEY"] = "...", $config['db_password'] = '...').
_SECRET_ASSIGNMENT = re.compile(
    # The key is the whole identifier and ends in a credential word, so prefixed names such as
    # OPENAI_API_KEY, AWS_SECRET_ACCESS_KEY and DB_PASSWORD match. It must start at the beginning
    # of the identifier (a dot is allowed, as in self.api_key), so "mypassword" does not.
    rf"(?i)(?<![\w-])(?P<key>[\w-]*?(?:{_CREDENTIAL_WORDS}))"
    r"\b(?:['\"]\])?['\"]?\s*[:=]\s*(?P<quote>['\"])(?P<value>[^'\"\s]{8,})(?P=quote)"
)
# PHP constants: define('DB_PASSWORD', 'value'), as in wp-config.php. Only define(): other calls
# with a name and a value (getenv defaults, labels, form fields) are too often not a secret.
_DEFINE_ASSIGNMENT = re.compile(
    rf"(?i)\bdefine\s*\(\s*['\"](?P<key>[\w.-]*?(?:{_CREDENTIAL_WORDS}))['\"]\s*,\s*"
    r"(?P<quote>['\"])(?P<value>[^'\"\s]{8,})(?P=quote)"
)
# Unquoted values, accepted only in .env-style files (OPENAI_API_KEY=sk-...).
_ENV_ASSIGNMENT = re.compile(
    rf"(?i)^\s*(?:export\s+)?(?P<key>[\w-]*?(?:{_CREDENTIAL_WORDS}))\s*=\s*(?P<value>[^'\"\s#]{{8,}})"
)
# Unquoted values in config files: `api_key: value` (YAML, also as a `- ` list item), `password =
# value` (INI, TOML, .cfg, .conf), `db.password=value` (.properties). The whole line must be the
# assignment: one value token, then only an optional ` # comment`. A YAML anchor (`&pw`) or the
# core string tag (`!!str`) before the value is skipped over; any other tag (!secret, !ENV, !vault)
# makes the value a reference. Anchored at both ends and bounded, so a hostile long line cannot
# make it backtrack.
_CONFIG_SUFFIXES = frozenset({".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties"})
_CONFIG_ASSIGNMENT = re.compile(
    rf"(?i)^[ \t]*(?:-[ \t]+)?['\"]?(?P<key>[\w.-]*?(?:{_CREDENTIAL_WORDS}))['\"]?[ \t]*[:=][ \t]*"
    r"(?:(?:&[\w-]{1,64}|!!str)[ \t]+)?(?P<value>[^\s'\"#]\S{7,4095})(?:[ \t]+#.*)?[ \t]*$"
)
# Unquoted config values that are YAML syntax or type words rather than a value: null, booleans,
# type and keyword words, and block-scalar, anchor, alias and tag markers (!secret, !ENV, !vault).
_CONFIG_WORDS = frozenset(
    {"null", "~", "true", "false", "yes", "no", "on", "off", "none", "string", "str", "secret",
     "required", "optional", "boolean", "integer", "password"}
)
_CONFIG_MARKER_PREFIXES = ("!", "&", "*", "|", ">")
# Values, quoted or not, that name or point at a secret instead of holding one: secret-store and
# KMS references, SOPS-encrypted values, file paths and key files, HTTP header names, dotted
# references (settings.SECRET_KEY), hyphenated names of secret objects ending in a naming word
# (billing-db-credentials), password
# hashing scheme names and environment variable names. Template references such as ${VAR},
# {{ var }}, %(var)s and $VAR are already placeholders.
_REFERENCE_PREFIXES = (
    "env:", "vault:", "ssm:", "file:", "arn:", "enc[", "classpath:", "secretsmanager:", "awskms:",
    "gcpkms:", "azurekeyvault:", "alias/", "projects/",
)
# A file path. It needs an explicit start (/, ./, ../, ~/) or, without one, two or more
# segments ending in a file name with an extension (config/db.txt). Passwords are often mixed case, and a long segment
# mixing upper case, lower case and digits looks like key material, never like a folder name.
_PATH_PREFIXES = ("/", "./", "../", "~/")
_PATH_SEGMENT = re.compile(r"[\w.@-]{1,64}")
_FILE_NAME = re.compile(r"[\w@-][\w.@-]*\.[A-Za-z0-9]{1,8}")
_RANDOM_SEGMENT = re.compile(r"(?=.*[a-z])(?=.*[A-Z])(?=.*\d).{16,}")
# A dotted name is a reference only in a known place (settings.db.password) or when its last part
# names a credential (config.API_KEY); Summer.Breeze.Rain is a password.
_DOTTED_ROOTS = frozenset(
    {"settings", "config", "conf", "cfg", "secrets", "env", "os", "process", "app", "vars",
     "values", "params", "self", "ctx", "context"}
)
_KEY_FILE_SUFFIXES = (
    ".pem", ".key", ".p12", ".pfx", ".jks", ".der", ".crt", ".ppk", ".gpg", ".asc", ".json",
)
_HEADER_NAME = re.compile(r"(?i)(?:proxy-)?authorization|x-[a-z0-9]+(?:-[a-z0-9]+)*")
_DOTTED_REFERENCE = re.compile(r"[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+")
_CREDENTIAL_NAME = re.compile(rf"(?i)(?:{_CREDENTIAL_WORDS})$")
_NAMING_WORDS = frozenset(
    {"name", "secret", "secrets", "key", "keys", "credentials", "creds", "ref", "token", "password"}
)
_HASH_SCHEMES = frozenset(
    {"plaintext", "bcrypt", "bcrypt_sha256", "argon2", "argon2id", "pbkdf2_sha256",
     "pbkdf2_sha512", "scrypt", "sha256_crypt", "sha512_crypt", "md5_crypt"}
)
# An upper-case NAME_LIKE_THIS value names an environment variable to read the secret from.
_ENV_VAR_NAME = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
# ALR10-S01: the opening line of a PEM or PGP private-key block. PUBLIC KEY and CERTIFICATE blocks
# do not match. A marker alone (a docstring, a regex) is not enough: a body must follow.
_PRIVATE_KEY_BEGIN = re.compile(
    r"-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|PGP|ENCRYPTED) )?PRIVATE KEY(?: BLOCK)?-----"
)
# The body on the same line, after an escaped newline (a service-account JSON string) or after
# spaces (a key flattened onto one line, as in an environment variable). Each run of spaces is
# matched by one repetition only, so a marker followed by a long run of spaces cannot backtrack.
_INLINE_KEY_BODY = re.compile(
    r"(?:[ \t]*(?:\\r)?\\n[ \t]*|[ \t]+)(?P<body>[A-Za-z0-9+/]{20,})"
)
# A body line: base64 only, optionally inside a string literal (`"MIIE...\n"`, `'MIIE...',`), and
# optionally continuing a concatenation (`+ 'MIIE...'`).
_KEY_BODY_LINE = re.compile(
    r"[ \t]*(?:\+[ \t]*)?[bru]?['\"`]?(?P<body>[A-Za-z0-9+/]{20,65536}={0,2})(?:\\n)?['\"`]?"
    r"[ \t]*(?:[,;+\\][ \t]*)?"
)
# Where the block ends on its own line, so a second secret after it is still checked.
_PRIVATE_KEY_END = re.compile(r"-----END (?:[A-Z]+ )?PRIVATE KEY(?: BLOCK)?-----")
# PEM and armor headers that can sit between the marker and the body (Proc-Type:, Version:).
_KEY_HEADER_LINE = re.compile(r"[ \t]*[A-Za-z][\w-]{0,40}:[ \t].*")
# ALR10-S02: user:password@ in a URL, including VCS URLs in requirements files (git+https://).
# Bounded, so a long line cannot make it backtrack.
_URL_CREDENTIALS = re.compile(
    r"(?i)(?<![\w.+-])(?:(?:git|hg|svn|bzr)\+)?(?:https?|s?ftp|postgres(?:ql)?|mysql|mongodb"
    r"|rediss?|amqps?)(?:\+[a-z0-9]{1,20})?://(?P<user>[^\s:/?#@'\"<>`]{0,128}):"
    r"(?P<password>[^\s/?#@'\"<>`]{0,256})@(?P<host>[^\s/:@'\"<>`?#]{1,253})"
)
# Passwords that only show where a password goes, as in documentation (user:pass@host,
# user:token@github.com, postgres:mysecretpassword@localhost). Compared after undoing common
# digit-for-letter swaps, so passw0rd and p@ssword count too.
_URL_PLACEHOLDER_PASSWORDS = frozenset({"pass", "pw", "pwd", "tiger", "guest"})
_URL_PLACEHOLDER_PARTS = (
    "password", "passwd", "secret", "changeme", "changeit", "token", "apikey", "api_key",
    "example",
)
_LEET = str.maketrans("0134@$5", "oieaass")
_PRINTF_PLACEHOLDER = re.compile(r"%(?:\([^)]*\))?s")
# Well-known token shapes, reported whatever the variable is called (TOKEN = "ghp_...").
# Only after "=" or ":", right after an opening quote or backtick (Client("glpat-...")), or after
# "Bearer ", so prose that merely mentions a token does not match. In documentation files a token
# followed by more words is prose too ("Note: ghp_... is the format"). Each vendor shape is
# anchored on its prefix and has a minimum length; fixed-length shapes must end there, so a UUID
# or a hash with a similar start is not taken for a token. Stripe test (sk_test_) and publishable
# (pk_live_) keys are not secrets and do not match.
_TOKEN_SHAPES = (
    r"sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}"
    r"|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}"
    r"|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"|[rs]k_live_[A-Za-z0-9]{24,}"  # Stripe live secret and restricted keys
    r"|AIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])"  # Google API key
    r"|hf_[A-Za-z0-9]{30,}"  # Hugging Face
    r"|npm_[A-Za-z0-9]{36}(?![A-Za-z0-9])"  # npm
    r"|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"  # SendGrid
    r"|SK[0-9a-fA-F]{32}(?![0-9A-Za-z])"  # Twilio API key SID
    r"|glpat-[A-Za-z0-9_-]{20,}"  # GitLab personal access token
)
_TOKEN_VALUE = re.compile(
    rf"(?:[:=]\s*['\"`]?|['\"`>]|\bBearer[ \t]+)(?P<value>{_TOKEN_SHAPES})"
)
_PROSE_SUFFIXES = frozenset({".md", ".markdown", ".rst", ".txt", ".adoc"})
_FOLLOWED_BY_WORDS = re.compile(r"[ \t]+[A-Za-z]")
# Values that are obviously not real credentials: placeholders, test values, and template
# references such as ${API_KEY}, {{ secret }}, <token>, or $TOKEN.
_PLACEHOLDER_PREFIXES = (
    "your", "test", "fake", "dummy", "mock", "example", "sample", "placeholder", "changeme",
    "changeit",
    "not-", "not_", "my-", "my_", "replace", "insert", "xxx", "***", "<", "${", "{{", "{", "%(", "$",
)
# Stripe test-mode keys and publishable keys are meant to be shared, so they are not secrets.
_NON_SECRET_KEY_PREFIXES = ("sk_test_", "rk_test_", "pk_test_", "pk_live_")
# "\\u" catches JSON-escaped text, such as translated UI labels.
_PLACEHOLDER_PARTS = ("...", "xxxx", "****", "redacted", "placeholder", "\\u")
# UI translation folders map keys like "password" to words; letter-only values there are labels.
_I18N_DIRS = {"translations", "locales", "locale", "i18n", "l10n", "lang", "langs"}


def _relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def scan_python(
    path: Path, root: Path, source: str, coverage: ScanCoverage | None = None
) -> list[Finding]:
    findings: list[Finding] = []
    try:
        tree = ast.parse(source, filename=str(path))
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        # A file the parser rejects is not analysed. Say so in the coverage block instead of
        # letting it look clean. (RecursionError and MemoryError come from hostile nesting; the
        # scan must survive them.)
        if coverage is not None:
            coverage.unparsed_python(_relative(path, root))
        return findings

    dataframe_agent_names = {"create_pandas_dataframe_agent"}
    for node in walk(tree):
        if isinstance(node, ast.ImportFrom):
            for imported in node.names:
                if imported.name == "create_pandas_dataframe_agent":
                    dataframe_agent_names.add(imported.asname or imported.name)

    for node in walk(tree):
        if not isinstance(node, ast.Call):
            continue
        called = node.func.id if isinstance(node.func, ast.Name) else None
        qualified_call = (
            f"{node.func.value.id}.{node.func.attr}"
            if isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            else None
        )
        if called in {"eval", "exec"}:
            findings.append(
                Finding(
                    rule_id="AGENTLATCH-PY001",
                    title="Dynamic code execution",
                    severity="high",
                    message=f"{called}() executes dynamically supplied code; verify input provenance and necessity.",
                    path=_relative(path, root),
                    line=node.lineno,
                    column=node.col_offset + 1,
                    owasp=("ASI05", "ASI02"),
                    confidence="high",
                    evidence=f"{called}(...) call",
                )
            )

        if (
            called in dataframe_agent_names
            or (
                qualified_call is not None
                and qualified_call.endswith(".create_pandas_dataframe_agent")
            )
        ):
            findings.append(
                Finding(
                    rule_id="AGENTLATCH-AG002",
                    title="Agent can execute model-generated Python",
                    severity="high",
                    message=(
                        "This LangChain dataframe-agent factory can execute generated Python. "
                        "Review allow_dangerous_code gating and isolate execution from secrets and sensitive files."
                    ),
                    path=_relative(path, root),
                    line=node.lineno,
                    column=node.col_offset + 1,
                    owasp=("ASI05", "ASI02"),
                    confidence="high",
                    evidence="create_pandas_dataframe_agent(...) call",
                )
            )

        if (
            qualified_call
            and qualified_call.startswith("subprocess.")
            and any(
                keyword.arg == "shell"
                and isinstance(keyword.value, ast.Constant)
                and keyword.value.value is True
                for keyword in node.keywords
            )
        ):
            findings.append(
                Finding(
                    rule_id="AGENTLATCH-PY002",
                    title="Subprocess uses shell=True",
                    severity="high",
                    message="Shell command construction can enable command injection, especially with untrusted or model-generated input.",
                    path=_relative(path, root),
                    line=node.lineno,
                    column=node.col_offset + 1,
                    owasp=("ASI05", "ASI02"),
                    confidence="high",
                    evidence="call with shell=True",
                )
            )

        if any(
            keyword.arg == "verify"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is False
            for keyword in node.keywords
        ):
            findings.append(
                Finding(
                    rule_id="AGENTLATCH-PY003",
                    title="TLS certificate verification disabled",
                    severity="high",
                    message="Disabling TLS verification weakens protection against interception of tool or API traffic.",
                    path=_relative(path, root),
                    line=node.lineno,
                    column=node.col_offset + 1,
                    owasp=("ASI02",),
                    confidence="high",
                    evidence="call with verify=False",
                )
            )

        if called == "Agent" and any(
            keyword.arg == "allow_delegation"
            and isinstance(keyword.value, ast.Constant)
            and keyword.value.value is True
            for keyword in node.keywords
        ):
            findings.append(
                Finding(
                    rule_id="AGENTLATCH-AG001",
                    title="CrewAI delegation enabled",
                    severity="low",
                    message="Delegation expands agent actions; review delegated tools, permissions, and approval boundaries.",
                    path=_relative(path, root),
                    line=node.lineno,
                    column=node.col_offset + 1,
                    owasp=("ASI02", "ASI03"),
                    confidence="low",
                    evidence="Agent(..., allow_delegation=True)",
                )
            )

    flows = analyze_untrusted_flows(tree)
    for flow in flows.prompts:
        findings.append(
            Finding(
                rule_id="AGENTLATCH-AG003",
                title="Untrusted web/tool output inserted into prompt",
                severity="medium",
                message=(
                    "Content fetched from the web or a search/loader tool reaches an LLM message unfenced, "
                    "so instructions hidden in that content can hijack the agent (indirect prompt injection). "
                    "Wrap it in delimiters such as <search_results> tags, tell the model to treat it as data, "
                    "and limit what tools the agent can call afterwards."
                ),
                path=_relative(path, root),
                line=flow.line,
                column=flow.column,
                owasp=("ASI01",),
                confidence="low",
                evidence=f"web/tool output reaches {flow.sink}",
            )
        )

    findings.extend(scan_agent_code(tree, _relative(path, root), flows.memories))
    return demote_test_findings(findings, _relative(path, root))


def is_prompt_file(relative_parts: tuple[str, ...]) -> bool:
    suffix = Path(relative_parts[-1]).suffix.lower()
    if suffix in PROMPT_SUFFIXES:
        return True
    return suffix in {".md", ".txt"} and any(part.lower() in _PROMPT_DIRS for part in relative_parts[:-1])


def scan_prompt_file(path: Path, root: Path, source: str) -> list[Finding]:
    """PRM001 on a prompt template; PRM002 too when the file name says it is a system prompt."""
    is_system = "system" in path.name.lower()
    label = "System prompt file" if is_system else "Prompt file"
    return check_prompt_text(source, _relative(path, root), 1, label, is_system)


def _normalize_key(text: str) -> str:
    return re.sub(r"[^a-z]", "", text.lower())


def _named_after_key(value: str, key: str) -> bool:
    """The value repeats its key or a word of it (`"password": "Password"`,
    POSTGRES_PASSWORD: postgres), so it is a label or a service default rather than a secret.
    Only letters, with `_`, `-` or `.` between or around them, count (`__anonymous__`); a value
    with digits or other symbols, such as Password2026!, is a password."""
    letters = re.sub(r"[_.-]", "", value)
    return bool(key) and letters.isalpha() and len(letters) >= 4 and (
        letters.lower() in _normalize_key(key)
    )


def is_placeholder_secret(value: str, key: str = "", relative_path: str = "") -> bool:
    lowered = value.lower()
    if (
        lowered.startswith(_PLACEHOLDER_PREFIXES)
        or lowered.startswith(_NON_SECRET_KEY_PREFIXES)
        or any(part in lowered for part in _PLACEHOLDER_PARTS)
        or len(set(lowered)) <= 2
        or lowered.endswith("example")
        or _named_after_key(value, key)
    ):
        return True
    in_i18n = any(part.lower() in _I18N_DIRS for part in relative_path.split("/")[:-1])
    return in_i18n and value.isalpha()


def _looks_like_path(value: str) -> bool:
    explicit = value.startswith(_PATH_PREFIXES)
    segments = [part for part in value.split("/") if part not in ("", ".", "..", "~")]
    if not segments or not all(_PATH_SEGMENT.fullmatch(part) for part in segments):
        return False
    if any(_RANDOM_SEGMENT.fullmatch(part) for part in segments):
        return False
    if explicit:
        return len(segments) >= 2 or not value.startswith("/")
    # No explicit start: only a relative path to a file (config/db.txt) is a reference. Lower-case
    # words joined by slashes (blue/green/sky) can be a password.
    return len(segments) >= 2 and bool(_FILE_NAME.fullmatch(segments[-1]))


def _is_dotted_reference(value: str) -> bool:
    if not _DOTTED_REFERENCE.fullmatch(value):
        return False
    parts = value.split(".")
    return parts[0].lower() in _DOTTED_ROOTS or bool(
        _CREDENTIAL_NAME.search(parts[-1]) or parts[-1].lower() in _NAMING_WORDS
    )


# Supabase and similar configs: "env(OPENAI_API_KEY)" names a variable. The whole value must match.
_ENV_CALL = re.compile(r"env\([A-Za-z_][A-Za-z0-9_]*\)")


def is_reference_value(value: str) -> bool:
    """True when a value, quoted or not, names or points at a secret rather than holding one."""
    lowered = value.lower()
    words = value.split("-")
    return (
        bool(_ENV_CALL.fullmatch(value))
        or lowered.startswith(_REFERENCE_PREFIXES)
        or lowered.endswith(_KEY_FILE_SUFFIXES)
        or _looks_like_path(value)
        or bool(_HEADER_NAME.fullmatch(value))
        or _is_dotted_reference(value)
        # A Kubernetes-style object name: billing-db-credentials, oauth2-client-secret-name.
        or (len(words) >= 3 and value.islower() and words[-1] in _NAMING_WORDS)
        or lowered in _HASH_SCHEMES
        or bool(_ENV_VAR_NAME.fullmatch(value))
    )


def is_config_reference(value: str, key: str = "") -> bool:
    """True when an unquoted config value is YAML syntax, a type word or a reference."""
    lowered = value.lower()
    return (
        lowered in _CONFIG_WORDS
        or lowered.startswith(_CONFIG_MARKER_PREFIXES)
        or is_reference_value(value)
        # Helm's existingSecret, existingPassword: the name of a Kubernetes Secret to read.
        or key.lower().startswith("existing")
    )


def _credential_match(
    line: str,
    relative_path: str,
    is_env_file: bool,
    is_config_file: bool,
    is_prose_file: bool,
    taken: tuple[tuple[int, int], ...] | list[tuple[int, int]] = (),
) -> re.Match[str] | None:
    """The first SEC001 match on the line whose value is not a placeholder or a reference."""
    patterns: list[tuple[re.Pattern[str], str]] = [
        (_SECRET_ASSIGNMENT, "quoted"),
        (_DEFINE_ASSIGNMENT, "quoted"),
    ]
    if is_env_file:
        patterns.append((_ENV_ASSIGNMENT, "unquoted"))
    if is_config_file:
        patterns.append((_CONFIG_ASSIGNMENT, "unquoted"))
    patterns.append((_TOKEN_VALUE, "token"))
    for pattern, kind in patterns:
        for match in pattern.finditer(line):
            key = match.groupdict().get("key") or ""
            value = match["value"]
            start, end = match.span("value")
            if any(start < taken_end and taken_start < end for taken_start, taken_end in taken):
                continue
            if is_placeholder_secret(value, key, relative_path):
                continue
            if kind == "unquoted" and is_config_reference(value, key):
                continue
            if kind == "quoted" and (is_reference_value(value) or key.lower().startswith("existing")):
                continue
            if kind == "token" and is_prose_file and _FOLLOWED_BY_WORDS.match(line, match.end()):
                continue
            return match
    return None


def _has_private_key_body(lines: list[str], index: int, marker_end: int) -> bool:
    """True when key material follows the BEGIN marker at lines[index], inline or below it."""
    inline = _INLINE_KEY_BODY.match(lines[index], marker_end)
    if inline is not None:
        return not is_placeholder_secret(inline["body"])
    for following in lines[index + 1 : index + 8]:
        if not following.strip() or _KEY_HEADER_LINE.fullmatch(following):
            continue
        body = _KEY_BODY_LINE.fullmatch(following)
        return body is not None and not is_placeholder_secret(body["body"])
    return False


def _is_placeholder_host(host: str) -> bool:
    """A documentation host such as example.com, <host> or ${HOST}. Plain names (db, host) pass."""
    return host.startswith(("example.", "your", "<", "$", "{", "%")) or host.endswith(
        (".example", ".invalid", ".example.com", ".example.org", ".example.net")
    )


def _is_placeholder_url_password(password: str, user: str) -> bool:
    """A password that only shows where one goes: empty, short, a template or a stock word."""
    plain = password.lower().translate(_LEET)
    return (
        len(password) < 4
        or plain in _URL_PLACEHOLDER_PASSWORDS
        or plain.endswith("pass")
        or any(part in plain for part in _URL_PLACEHOLDER_PARTS)
        or bool(_PRINTF_PLACEHOLDER.fullmatch(password))
        or is_placeholder_secret(password, user)
    )


def _url_credentials(line: str) -> re.Match[str] | None:
    """The first URL on the line carrying a real-looking user:password, or None."""
    for match in _URL_CREDENTIALS.finditer(line):
        if _is_placeholder_url_password(match["password"], match["user"]):
            continue
        if _is_placeholder_host(match["host"].lower()):
            continue
        return match
    return None


def scan_secrets(path: Path, root: Path, source: str) -> list[Finding]:
    findings: list[Finding] = []
    relative_path = _relative(path, root)
    in_tests = is_test_path(relative_path)
    is_env_file = path.name.lower().startswith(".env") or path.suffix.lower() == ".env"
    is_config_file = path.suffix.lower() in _CONFIG_SUFFIXES
    is_prose_file = path.suffix.lower() in _PROSE_SUFFIXES
    lines = source.splitlines()
    for index, line in enumerate(lines):
        line_number = index + 1
        # Spans already reported by the more specific rules; SEC001 does not report them again.
        taken: list[tuple[int, int]] = []
        key_block = _PRIVATE_KEY_BEGIN.search(line)
        if key_block is not None and _has_private_key_body(lines, index, key_block.end()):
            block_end = _PRIVATE_KEY_END.search(line, key_block.end())
            taken.append((key_block.start(), block_end.end() if block_end else len(line)))
            findings.append(
                Finding(
                    rule_id="ALR10-S01",
                    title="Private key in the project",
                    severity="high",
                    message=(
                        "A private-key block is stored in the project. Anyone who can read the code "
                        "or the agent's context can use it. Move it to a secret manager or a file "
                        "outside the repository, and rotate it if it was ever committed or shared."
                    ),
                    path=relative_path,
                    line=line_number,
                    column=key_block.start() + 1,
                    owasp=("ASI03", "ASI04"),
                    confidence="high",
                    evidence="private key block; contents redacted",
                )
            )
        url = _url_credentials(line)
        if url is not None:
            taken.append(url.span())
            findings.append(
                Finding(
                    rule_id="ALR10-S02",
                    title="Credentials embedded in a URL",
                    severity="high",
                    message=(
                        "A URL in this file carries a user name and password. Read the password "
                        "from a secret manager or environment variable and build the URL at "
                        "runtime, and rotate it if this file was ever committed or shared."
                    ),
                    path=relative_path,
                    line=line_number,
                    column=url.start() + 1,
                    owasp=("ASI03", "ASI04"),
                    confidence="medium",
                    evidence="credentials embedded in a URL; value redacted",
                )
            )
        match = _credential_match(
            line, relative_path, is_env_file, is_config_file, is_prose_file, taken
        )
        if match is None:
            continue
        message = "A credential-like variable appears to contain a literal value. Use a secret manager or environment variable."
        if in_tests:
            message += " This is a test file, so it is reported at low severity; confirm the value is fake."
        findings.append(
            Finding(
                rule_id="AGENTLATCH-SEC001",
                title="Possible hardcoded credential",
                severity="low" if in_tests else "high",
                message=message,
                path=relative_path,
                line=line_number,
                column=(match.start("key") if match.groupdict().get("key") else match.start("value")) + 1,
                owasp=("ASI03", "ASI04"),
                confidence="low" if in_tests else "medium",
                evidence="credential-like assignment; value redacted",
            )
        )
    return demote_test_findings(findings, relative_path)


# Installed environments hold third-party packages, not project code. A folder is skipped only when
# it really is one, so a project cannot hide code from the scan by naming a folder "venv".
_NODE_MODULES_MARKERS = (".package-lock.json", ".yarn-integrity", ".yarn-state.yml", ".modules.yaml")


def is_installed_environment(directory: Path) -> bool:
    name = directory.name
    try:
        if (directory / "pyvenv.cfg").is_file():
            return True
        if name == ".tox":
            return any((child / "pyvenv.cfg").is_file() for child in directory.iterdir())
        if name == "node_modules":
            return any((directory / marker).exists() for marker in _NODE_MODULES_MARKERS)
    except OSError:
        return False
    return False


def _is_text(sample: bytes) -> bool:
    return b"\0" not in sample


def iter_project_files(root: Path, coverage: ScanCoverage | None = None) -> list[Path]:
    """Every regular file under root, minus .git, installed environments, and symlinks.

    Symlinks are not followed because they can point outside the project (for example to ~/.ssh).
    When ``coverage`` is given, each skipped installed environment and each folder that cannot be
    listed is recorded in it.
    """
    if root.is_file():
        return [root]
    files: list[Path] = []

    def listing_failed(error: OSError) -> None:
        # os.walk drops a folder it cannot list without a word. Record it, keep walking siblings.
        if coverage is not None:
            name = getattr(error, "filename", None)
            try:
                label = Path(name).relative_to(root).as_posix() if name else "."
            except ValueError:
                label = str(name)
            coverage.unreadable_directory(label)

    for directory, subdirectories, names in os.walk(root, onerror=listing_failed, followlinks=False):
        current = Path(directory)
        kept: list[str] = []
        for name in sorted(subdirectories):
            if name == ".git":
                continue
            if is_installed_environment(current / name):
                if coverage is not None:
                    coverage.environment((current / name).relative_to(root).as_posix())
                continue
            kept.append(name)
        subdirectories[:] = kept
        files.extend(current / name for name in sorted(names))
    return files


def scan_project(target: Path, max_file_bytes: int = 1_000_000) -> list[Finding]:
    """Scan every text file under target: source and prompt rules where they apply, secrets everywhere."""
    return scan_project_with_coverage(target, max_file_bytes)[0]


def scan_project_with_coverage(
    target: Path, max_file_bytes: int = 1_000_000
) -> tuple[list[Finding], ScanCoverage]:
    """scan_project, plus a record of what was read, skipped and not parsed."""
    root = target.resolve()
    base = root if root.is_dir() else root.parent
    findings: list[Finding] = []
    coverage = ScanCoverage(size_limit_bytes=max_file_bytes)

    for path in iter_project_files(root, coverage):
        coverage.files_seen += 1
        relative = path.relative_to(base).as_posix()
        try:
            if path.is_symlink():
                coverage.skip("symlink", relative)
                continue
            if not path.is_file():
                coverage.files_seen -= 1  # a socket, FIFO or device is not a project file
                continue
            if path.stat().st_size > max_file_bytes:
                coverage.skip("too_large", relative)
                continue
            raw = path.read_bytes()
        except OSError:
            coverage.skip("unreadable", relative)
            continue
        if not _is_text(raw[:8192]):
            coverage.skip("binary", relative)
            continue
        coverage.files_read += 1
        source = raw.decode("utf-8", errors="replace")
        relative_parts = path.relative_to(base).parts

        suffix = path.suffix.lower()
        if suffix in js_scan.JS_SUFFIXES:
            if js_scan.available():
                coverage.javascript_files += 1
                findings.extend(js_scan.scan_javascript(relative, suffix, raw, coverage))
            else:
                coverage.javascript_not_checked += 1
        if suffix == ".py":
            coverage.python_files += 1
            findings.extend(scan_python(path, base, source, coverage))
        elif suffix in {".yaml", ".yml"} and path.name not in MANIFEST_NAMES:
            # Manifests get their own prompt checks in manifest.py; any other YAML may hold prompts.
            coverage.yaml_files += 1
            findings.extend(scan_prompt_yaml(relative, source, coverage))
        elif is_instruction_file(relative_parts):
            coverage.prompt_files += 1
            findings.extend(scan_instruction_file(path, base, source))
        elif is_prompt_file(relative_parts):
            coverage.prompt_files += 1
            findings.extend(scan_prompt_file(path, base, source))
        findings.extend(scan_secrets(path, base, source))

    findings = cap_by_confidence(findings)
    findings.sort(key=lambda finding: (finding.path, finding.line, finding.rule_id))
    return findings, coverage


def _requirement_line(path: Path, package_name: str) -> int:
    normalized = re.sub(r"[-_.]+", "-", package_name).lower()
    try:
        for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            candidate = line.strip()
            if not candidate or candidate.startswith(("#", "-")):
                continue
            match = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:[<>=!~;\[]|$)", candidate)
            if match and re.sub(r"[-_.]+", "-", match.group(1)).lower() == normalized:
                return line_number
    except OSError:
        pass
    return 1


def audit_requirements(target: Path) -> tuple[list[Finding], int]:
    """Audit exact-pinned requirements via pip-audit without installing packages.

    This contacts the configured vulnerability service and discloses package names
    and versions, but not project source. Dependency resolution and pip are disabled.
    """
    root = target.resolve()
    if root.is_file():
        manifests = [root] if root.name.startswith("requirements") and root.suffix == ".txt" else []
        base = root.parent
    else:
        base = root
        manifests = [
            path
            for path in iter_project_files(root)
            if fnmatch.fnmatch(path.name, "requirements*.txt") and path.is_file() and not path.is_symlink()
        ]

    if not manifests:
        return [], 0

    findings: list[Finding] = []
    seen_advisories: set[tuple[str, str, str, str]] = set()
    for manifest in manifests:
        command = [
            sys.executable,
            "-m",
            "pip_audit",
            "--requirement",
            str(manifest),
            "--no-deps",
            "--disable-pip",
            "--format",
            "json",
            "--progress-spinner",
            "off",
        ]
        try:
            completed = subprocess.run(
                command,
                cwd=base,
                capture_output=True,
                text=True,
                timeout=180,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise DependencyAuditError(
                "Could not run pip-audit; install AgentLatch with its audit extra and retry"
            ) from exc

        try:
            payload: Any = json.loads(completed.stdout)
        except json.JSONDecodeError as exc:
            raise DependencyAuditError(
                "pip-audit did not return valid JSON; check its availability, requirements format, and network access"
            ) from exc

        dependencies = dependency_entries(payload)
        if dependencies is None:
            raise DependencyAuditError("pip-audit returned an unexpected JSON format")

        for dependency in dependencies:
            if not isinstance(dependency, dict):
                continue
            package = str(dependency.get("name", "unknown"))
            version = str(dependency.get("version", "unknown"))
            vulnerabilities = dependency.get("vulns") or []
            if not isinstance(vulnerabilities, list):
                continue
            for vulnerability in vulnerabilities:
                if not isinstance(vulnerability, dict):
                    continue
                advisory = str(vulnerability.get("id", "unknown advisory"))
                dedupe_key = (
                    manifest.relative_to(base).as_posix(),
                    re.sub(r"[-_.]+", "-", package).lower(),
                    version,
                    advisory.upper(),
                )
                if dedupe_key in seen_advisories:
                    continue
                seen_advisories.add(dedupe_key)
                aliases = vulnerability.get("aliases") or []
                fixes = vulnerability.get("fix_versions") or []
                alias_text = ", ".join(sorted({str(alias) for alias in aliases})[:5])
                fix_text = ", ".join(sorted({str(fix) for fix in fixes})[:5]) or "no fix version listed"
                message = (
                    f"{package} {version} has known advisory {advisory}; "
                    f"suggested fix: {fix_text}. Advisory severity was not provided by pip-audit."
                )
                if alias_text:
                    message += f" Aliases: {alias_text}."
                findings.append(
                    Finding(
                        rule_id="AGENTLATCH-DEP001",
                        title="Known vulnerable Python dependency",
                        severity="unknown",
                        message=message,
                        path=manifest.relative_to(base).as_posix(),
                        line=_requirement_line(manifest, package),
                        column=1,
                        owasp=("ASI04",),
                        confidence="high",
                        evidence=f"{package}=={version} ({advisory})",
                    )
                )

        if completed.returncode not in {0, 1} or (
            completed.returncode == 1 and not vulnerabilities_in_payload(dependencies)
        ):
            raise DependencyAuditError(
                "pip-audit could not complete; verify exact-pinned requirements and network access (raw output is suppressed to avoid exposing credentials)"
            )

    return (
        sorted(findings, key=lambda finding: (finding.path, finding.line, finding.message)),
        len(manifests),
    )


def dependency_entries(payload: Any) -> list[Any] | None:
    """Accept pip-audit's current object schema and older list-shaped output."""
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict) and isinstance(payload.get("dependencies"), list):
        return payload["dependencies"]
    return None


def vulnerabilities_in_payload(dependencies: list[Any]) -> bool:
    return any(
        isinstance(dependency, dict)
        and isinstance(dependency.get("vulns"), list)
        and bool(dependency["vulns"])
        for dependency in dependencies
    )
