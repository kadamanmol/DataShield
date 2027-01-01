"""The fix catalogue (catalog_v1.json): plain steps, an optional DataShield agent command and
optional AWS CLI commands for every rule, filled in per finding.

Pure: no database and no web framework, so the unit tests run it directly.

Lookup (entry_for): the rule's own entry first; then the wildcards for device secret findings:
  confidential:*   the on-device AI's confidential-document labels (confidential-*)
  secret:*         every other device secret rule (aws-access-key-id, private-key, ...)
AI-* and AWS-* rules have no wildcard: a rule without its own entry has no fix.

Filling in (fix_for):
- The agent command is `datashield-agent fix <command> --tool T --server S [--keep DIR]`, the
  flags of the agent's `fix` command. Every value is shell-quoted. It is None when a value is
  missing (a hashed path, an unknown server).
- AWS commands are text templates with {name} holes. A value goes in only when it matches a
  strict pattern for its kind (bucket names, IAM names, regions, ...), so nothing read from an
  account can inject shell syntax; a command whose holes can't all be filled is left out. The
  user runs them; DataShield never changes an AWS account.
- Nothing here ever holds a secret value: an access key is known by its last 4 only.
"""

import json
import ntpath
import posixpath
import re
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CATALOG_FILE = Path(__file__).with_name("catalog_v1.json")
SECRET_KEY = "secret:*"  # noqa: S105  # nosec B105 - a catalogue key, not a secret
CONFIDENTIAL_KEY = "confidential:*"
CONFIDENTIAL_PREFIX = "confidential-"
AGENT_BINARY = "datashield-agent"
AGENT_COMMANDS = ("narrow-folders", "remove-server", "wrap-server")
AGENT_ARGS = {"tool": "--tool", "server": "--server", "keep": "--keep"}
# narrow-folders needs a folder to keep that DataShield can't know: this stands in for it.
# The agent refuses a folder that doesn't exist, so running the command unchanged is harmless.
KEEP_PLACEHOLDER = "YOUR-PROJECT-FOLDER"
VERIFY_KINDS = ("next_scan",)

# Every hole an AWS command may have, with the only shape its value may take.
CLOUD_VARS: dict[str, re.Pattern[str]] = {
    "bucket": re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$"),
    "user_name": re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$"),
    "role_name": re.compile(r"^[A-Za-z0-9+=,.@_-]{1,64}$"),
    "key_last4": re.compile(r"^[A-Z0-9]{4}$"),
    "db_id": re.compile(r"^[A-Za-z][A-Za-z0-9-]{0,62}$"),
    "region": re.compile(r"^[a-z]{2}(-[a-z]+)+-[0-9]{1,2}$"),
    "kms_key_id": re.compile(r"^(mrk-)?[A-Za-z0-9-]{1,64}$"),
    "trail_name": re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{2,127}$"),
    "account_id": re.compile(r"^[0-9]{12}$"),
}
HOLE = re.compile(r"\{([a-z][a-z0-9_]*)\}")


@dataclass(frozen=True)
class AgentFix:
    command: str  # one of AGENT_COMMANDS
    args_from: tuple[str, ...]  # keys of AGENT_ARGS, in order


@dataclass(frozen=True)
class FixEntry:
    rule_id: str
    title: str
    steps: tuple[str, ...]
    agent_fix: AgentFix | None
    cloud_commands: tuple[str, ...]  # templates; "run it yourself"
    verify: str


@dataclass(frozen=True)
class Fix:
    steps: list[str]
    agent_command: str | None
    cloud_commands: list[str]
    verify: str


def _entry(raw: Mapping[str, Any]) -> FixEntry:
    agent = raw.get("agent_fix")
    cloud = raw.get("cloud_fix") or {}
    return FixEntry(
        rule_id=raw["rule_id"],
        title=raw["title"],
        steps=tuple(raw["steps"]),
        agent_fix=AgentFix(agent["command"], tuple(agent["args_from"])) if agent else None,
        cloud_commands=tuple(cloud.get("commands") or ()),
        verify=raw["verify"],
    )


def load(path: Path = CATALOG_FILE) -> tuple[str, dict[str, FixEntry]]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    entries: dict[str, FixEntry] = {}
    for item in raw["entries"]:
        entry = _entry(item)
        if entry.rule_id in entries:
            raise RuntimeError(f"{path.name}: {entry.rule_id} listed twice")
        entries[entry.rule_id] = entry
    return str(raw["version"]), entries


VERSION, ENTRIES = load()


def is_device_secret_rule(rule_id: str) -> bool:
    """Device secret rules are the agent's slugs; risk (AI-*) and AWS rules are upper case."""
    return not rule_id.startswith(("AI-", "AWS-"))


def entry_for(rule_id: str) -> FixEntry | None:
    if rule_id in ENTRIES:
        return ENTRIES[rule_id]
    if not is_device_secret_rule(rule_id):
        return None
    if rule_id.startswith(CONFIDENTIAL_PREFIX):
        return ENTRIES.get(CONFIDENTIAL_KEY)
    return ENTRIES.get(SECRET_KEY)


# ---------------------------------------------------------------- filling in


def _join(folder: str, name: str) -> str:
    if folder.startswith("/"):
        return posixpath.join(folder, name)
    return ntpath.join(folder, name)


def agent_command(fix: AgentFix | None, context: Mapping[str, str | None]) -> str | None:
    """The `datashield-agent fix ...` line for this finding, or None when a value is missing.
    context: tool, server and, for narrow-folders, folder (the reached folder)."""
    if fix is None or fix.command not in AGENT_COMMANDS:
        return None
    values = dict(context)
    folder = values.get("folder")
    if "keep" in fix.args_from:
        values["keep"] = _join(folder, KEEP_PLACEHOLDER) if folder else None
    parts = [AGENT_BINARY, "fix", fix.command]
    for arg in fix.args_from:
        value = values.get(arg)
        if arg not in AGENT_ARGS or not value:
            return None
        parts += [AGENT_ARGS[arg], shlex.quote(value)]
    return " ".join(parts)


def fill_template(template: str, context: Mapping[str, str | None]) -> str | None:
    """One AWS command with its holes filled, or None when a hole has no valid value."""
    missing = False

    def value(m: re.Match[str]) -> str:
        nonlocal missing
        name = m.group(1)
        pattern = CLOUD_VARS.get(name)
        raw = context.get(name)
        if pattern is None or not isinstance(raw, str) or not pattern.match(raw):
            missing = True
            return ""
        return raw

    filled = HOLE.sub(value, template)
    return None if missing else filled


def cloud_commands(templates: tuple[str, ...], context: Mapping[str, str | None]) -> list[str]:
    return [c for c in (fill_template(t, context) for t in templates) if c is not None]


def fix_for(rule_id: str, context: Mapping[str, str | None]) -> Fix:
    """Steps and commands for one finding. A rule with no entry gets an empty fix."""
    entry = entry_for(rule_id)
    if entry is None:
        return Fix(steps=[], agent_command=None, cloud_commands=[], verify="next_scan")
    return Fix(
        steps=list(entry.steps),
        agent_command=agent_command(entry.agent_fix, context),
        cloud_commands=cloud_commands(entry.cloud_commands, context),
        verify=entry.verify,
    )


# ---------------------------------------------------------------- contexts


def _str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _arn_resource(arn: str) -> tuple[str, str]:
    """(service, resource) of an ARN; ("", "") when it is not one."""
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return "", ""
    return parts[2], parts[5]


def cloud_context(details: Mapping[str, Any] | None) -> dict[str, str | None]:
    """Values for the AWS command holes, from a cloud finding's stored details."""
    d = details or {}
    arn = _str(d.get("subject_arn")) or ""
    kind = _str(d.get("subject_kind"))
    service, resource = _arn_resource(arn)
    ctx: dict[str, str | None] = {
        "key_last4": _str(d.get("key_last4")),
        "region": _str(d.get("region")) or _str(d.get("home_region")),
        "db_id": _str(d.get("db_id")),
        "kms_key_id": _str(d.get("key_id")),
    }
    if service == "s3" and resource and "/" not in resource:
        ctx["bucket"] = resource
    if service == "iam" and resource.startswith("user/"):
        ctx["user_name"] = resource.rsplit("/", 1)[-1]
    if service == "iam" and resource.startswith("role/"):
        ctx["role_name"] = resource.rsplit("/", 1)[-1]
    if arn.startswith("arn:"):
        account = arn.split(":", 5)[4]
        ctx["account_id"] = account or None
    if kind == "trail":
        name = _str(d.get("name"))
        if name is None and service == "cloudtrail" and resource.startswith("trail/"):
            name = resource.split("/", 1)[1]
        ctx["trail_name"] = name or (arn if arn and not arn.startswith("arn:") else None)
    if kind == "key" and ctx["kms_key_id"] is None and resource.startswith("key/"):
        ctx["kms_key_id"] = resource.split("/", 1)[1]
    return ctx


def device_context(
    rule_id: str,
    details: Mapping[str, Any] | None,
    *,
    tool_id: str | None = None,
    server: str | None = None,
    folder: str | None = None,
) -> dict[str, str | None]:
    """Values for the agent command, from a device finding.

    tool_id / server / folder come from the stored accessor and asset when known (folder risks
    AI-002 / AI-003, MCP risks AI-005 / AI-006); otherwise from the risk's evidence. For a file
    risk (AI-001 / AI-004) the server is the first reader that can itself send data out, else
    the first whose tool can, else the first reader."""
    d = details or {}
    ctx: dict[str, str | None] = {
        "tool": tool_id or _str(d.get("tool_id")),
        "server": server or _str(d.get("server")),
        "folder": folder or _str(d.get("folder_path")),
    }
    reach = [r for r in d.get("reachable_by") or [] if isinstance(r, Mapping)]
    if rule_id in ("AI-001", "AI-004") and reach:
        pick = next(
            (r for r in reach if r.get("egress")),
            next((r for r in reach if r.get("tool_egress")), reach[0]),
        )
        ctx["tool"] = _str(pick.get("tool_id"))
        ctx["server"] = _str(pick.get("server"))
    return ctx
