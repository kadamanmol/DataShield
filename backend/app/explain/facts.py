"""The details an explanation may use, reduced to a few fixed values.

Everything here is a closed set (rule family, folder kind, file kind, tool ids, three flags),
so nothing a user or a file controls can reach the model as free text.
"""

import ntpath
import posixpath
from dataclasses import dataclass

# Rule id -> family. Unknown rules fall back to "secret".
RULE_FAMILY = {
    "aws-access-key-id": "cloud-key",
    "aws-secret-access-key": "cloud-key",
    "gcp-service-account-key": "cloud-key",
    "github-token": "code-host-token",
    "slack-token": "chat-token",
    "stripe-secret-key": "payment-key",
    "openai-api-key": "ai-api-key",
    "anthropic-api-key": "ai-api-key",
    "private-key": "private-key",
    "generic-secret-assignment": "secret",
    "card-number": "card",
    "aadhaar-number": "national-id",
    "pan-number": "tax-id",
    "passport-mrz": "passport",
    "passport-number": "passport",
    "sensitive-file-name": "document-name",
    "confidential-payroll": "confidential",
    "confidential-medical": "confidential",
    "confidential-personal-data": "confidential",
    "confidential-legal": "confidential",
    "confidential-hr": "confidential",
    "confidential-financial": "confidential",
    "confidential-business": "confidential",
}

KNOWN_TOOLS = {"claude-desktop", "cursor", "claude-code"}

# First matching folder name (at any depth) decides the kind; checked in this order.
_FOLDER_KINDS = (
    (
        {".codex", ".hermes", ".claude", ".gemini", ".qwen", ".cursor", ".continue"},
        "ai-tool-settings",
    ),
    ({".ssh", ".gnupg"}, "key-folder"),
    ({".aws", ".azure", ".kube", ".docker", ".config"}, "app-settings"),
    ({"library", "appdata"}, "app-data"),
    (
        {"code", "src", "projects", "repos", "developer", "dev", "git", "workspace", "github"},
        "code-project",
    ),
    ({"desktop"}, "desktop"),
    ({"documents"}, "documents"),
    ({"downloads"}, "downloads"),
)

_FILE_KINDS = (
    ((".env",), "env-file"),
    ((".pem", ".key", ".p12", ".pfx", ".ppk"), "key-file"),
    (
        (".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".plist", ".xml"),
        "settings-file",
    ),
    ((".pdf",), "pdf"),
    ((".doc", ".docx", ".docm", ".pages", ".rtf"), "word-document"),
    ((".xls", ".xlsx", ".xlsm", ".csv", ".numbers"), "spreadsheet"),
    ((".jpg", ".jpeg", ".png", ".heic", ".heif", ".webp", ".tif", ".tiff"), "image"),
    ((".txt", ".md", ".markdown", ".log"), "notes"),
    (
        (
            ".py",
            ".js",
            ".ts",
            ".tsx",
            ".go",
            ".rb",
            ".java",
            ".sh",
            ".swift",
            ".kt",
            ".rs",
            ".php",
            ".cs",
        ),
        "code-file",
    ),
)


@dataclass(frozen=True)
class Facts:
    """What an explanation is written from. Hashable, so it doubles as a cache key."""

    rule_id: str
    family: str
    severity: str
    folder_kind: str
    file_kind: str
    tools: tuple[str, ...]  # known tool ids only, sorted
    can_write: bool
    can_send_out: bool
    ai_marked: bool = False  # lowered or added by the on-device AI (A1, A2)

    def key(self) -> str:
        return "|".join(
            [
                self.rule_id,
                self.severity,
                self.folder_kind,
                self.file_kind,
                ",".join(self.tools),
                "w" if self.can_write else "-",
                "o" if self.can_send_out else "-",
                "ai" if self.ai_marked else "",
            ]
        )

    def as_dict(self) -> dict:
        return {
            "finding_type": self.rule_id,
            "severity": self.severity,
            "folder_kind": self.folder_kind,
            "file_kind": self.file_kind,
            "ai_tools_that_reach_it": list(self.tools),
            "ai_tools_can_change_it": self.can_write,
            "ai_tools_can_send_data_off_the_device": self.can_send_out,
        }


def _parts(path: str) -> list[str]:
    split = posixpath.split if path.startswith("/") else ntpath.split
    parts = []
    head = path
    while True:
        head, tail = split(head)
        if tail:
            parts.append(tail)
        if not tail or not head or head in ("/", "\\"):
            break
        if len(parts) > 64:
            break
    return list(reversed(parts))


def folder_kind(path: str) -> str:
    """The kind of folder a file sits in, from its path's folder names (the file name and the
    home folder's own name are never used)."""
    parts = [p.lower() for p in _parts(path)[:-1]]
    # Skip /Users/<name> and /home/<name>: the name is a person.
    if len(parts) >= 2 and parts[0] in ("users", "home"):
        rest = parts[2:]
        at_home = len(rest) == 0
    else:
        rest = parts
        at_home = False
    for names, kind in _FOLDER_KINDS:
        if any(p in names for p in rest):
            return kind
    return "home-folder" if at_home else "other-folder"


def file_kind(path: str) -> str:
    name = _parts(path)[-1].lower() if path else ""
    if name == ".env" or name.startswith(".env."):
        return "env-file"
    for exts, kind in _FILE_KINDS:
        if name.endswith(exts):
            return kind
    if name in ("credentials", "config", "auth", "token"):
        return "settings-file"
    return "other-file"


def facts_for(
    rule_id: str,
    severity: str,
    path: str,
    tools: list[str],
    can_write: bool,
    can_send_out: bool,
    ai_marked: bool = False,
) -> Facts:
    return Facts(
        rule_id=rule_id,
        family=RULE_FAMILY.get(rule_id, "secret"),
        severity=severity if severity in ("high", "medium", "low") else "medium",
        folder_kind=folder_kind(path),
        file_kind=file_kind(path),
        tools=tuple(sorted({t for t in tools if t in KNOWN_TOOLS})),
        can_write=can_write,
        can_send_out=can_send_out,
        ai_marked=ai_marked,
    )
