"""Built-in explanations: used when no model is set up, when the model fails, and as the draft
the model improves. Every sentence is fixed text chosen by the facts."""

from app.explain.facts import Facts

TOOL_NAMES = {"claude-desktop": "Claude Desktop", "cursor": "Cursor", "claude-code": "Claude Code"}

_WHAT = {
    "cloud-key": "This is a cloud account key. Anyone who gets it can use or run up costs on that cloud account.",
    "code-host-token": "This is a GitHub token. Anyone who gets it can read or change code the account can reach.",
    "chat-token": "This is a Slack token. Anyone who gets it can read messages and post as that account.",
    "payment-key": "This is a live Stripe key. Anyone who gets it can see payments and issue refunds.",
    "ai-api-key": "This is an AI service API key. Anyone who gets it can spend on that account.",
    "private-key": "This is a private key. Anyone who gets it can log in to the servers or sign as its owner.",
    "secret": "This is a password, token or secret in a settings file. Anyone who gets it may be able to log in to the service it belongs to.",  # nosec B105 -- wording, not a password
    "card": "This is a payment card number. With it, someone can attempt online payments or fraud.",
    "national-id": "This is an Aadhaar number, a government ID that can be misused for identity fraud.",
    "tax-id": "This is a PAN number, a tax ID that can be misused for identity or financial fraud.",
    "passport": "This is passport information, which can be misused for identity fraud.",
    "document-name": "This file is named like an ID or card document, so it may hold a photo or scan of one.",
    "confidential": "This document looks confidential, such as pay, medical, legal or company information.",
}

_FIXES = {
    "cloud-key": ["Turn off this key in the cloud console and create a new one"],
    "code-host-token": ["Revoke this token in GitHub's settings and create a new one if needed"],
    "chat-token": ["Revoke this token in Slack's app settings"],
    "payment-key": ["Roll this key in the Stripe dashboard"],
    "ai-api-key": ["Delete this key in the AI service's dashboard and create a new one"],
    "private-key": [
        "Replace the key pair and remove the old public key from servers that trust it"
    ],
    "secret": ["Change the password or revoke the token at the service it belongs to"],
    "card": ["Delete the file, or keep the card details in a password manager instead"],
    "national-id": ["Keep ID documents in an encrypted folder or a password manager"],
    "tax-id": ["Keep ID documents in an encrypted folder or a password manager"],
    "passport": ["Keep ID documents in an encrypted folder or a password manager"],
    "document-name": [
        "Check the file, and if it holds an ID or card, move it to an encrypted folder"
    ],
    "confidential": [
        "Move the document out of folders AI tools can read, or into an encrypted folder"
    ],
}

_CREDENTIAL = {
    "cloud-key",
    "code-host-token",
    "chat-token",
    "payment-key",
    "ai-api-key",
    "private-key",
    "secret",
}


def tool_list(ids: tuple[str, ...]) -> str:
    names = [TOOL_NAMES.get(t, t) for t in ids]
    if not names:
        return ""
    if len(names) == 1:
        return names[0]
    return ", ".join(names[:-1]) + " and " + names[-1]


def explain(f: Facts) -> tuple[str, list[str]]:
    """Why it matters (one to three sentences) and up to four fixes."""
    parts = [_WHAT.get(f.family, _WHAT["secret"])]
    tools = tool_list(f.tools)
    if tools:
        reach = f"{tools} can read this file"
        if f.can_send_out:
            reach += " and can send data off this Mac, so the file could leave it"
        elif f.can_write:
            reach += " and change it"
        parts.append(reach + ".")
    else:
        parts.append("No AI tool reaches this file right now.")
    if f.ai_marked and f.severity == "low":
        parts.append(
            "The on-device check thinks this is probably an example, so check it before acting."
        )
    fixes = list(_FIXES.get(f.family, _FIXES["secret"]))
    if f.family in _CREDENTIAL and f.file_kind not in ("env-file", "settings-file", "key-file"):
        fixes.append(
            "Remove it from this file and keep it in a password manager or .env file instead"
        )
    if f.tools:
        fixes.append("Move the file out of the folders AI tools can read")
        fixes.append("Limit the AI tool to the project folders it needs")
    return " ".join(parts), fixes[:4]


def fix_first_title(f: Facts) -> str:
    """A short name for a "fix these first" line."""
    return {
        "cloud-key": "Cloud account key",
        "code-host-token": "GitHub token",
        "chat-token": "Slack token",
        "payment-key": "Stripe key",
        "ai-api-key": "AI service key",
        "private-key": "Private key",
        "secret": "Password or token",  # nosec B105 -- a label, not a password
        "card": "Payment card number",
        "national-id": "Aadhaar number",
        "tax-id": "PAN number",
        "passport": "Passport details",
        "document-name": "Possible ID document",
        "confidential": "Confidential document",
    }.get(f.family, "Secret")
