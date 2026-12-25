"""Approval prompts that never hide the end of what is being approved.

A plugin's approval text is shown by Hermes as the card's *reason*, which chat cards and the CLI cut short (300-500
characters, 10 rows) while still offering Once / Session / Always. Hermes's *command* field has the protection a long
text needs: it is sent in full before the card, or only Deny is offered. So short texts use the public
``request_tool_approval``; longer ones go through the same gate with the text in the command field.
"""

from __future__ import annotations

import re
from typing import Any

_INLINE_COST = 280  # below Discord's 300-character reason limit, counted after markup escaping
_INLINE_LINES = 4
# Characters that can hide or reorder text on a card: controls (except newline and tab), zero-width, bidi overrides.
_HIDDEN_RE = re.compile("[\x00-\x08\x0b-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]")


def visible(text: str) -> str:
    """*text* with hidden characters written out (``\\u202e``). Joiners used by Indic scripts and emoji stay as they are
    between two non-ASCII characters."""
    def show(m: re.Match) -> str:
        c, i = m.group(), m.start()
        if c in "\u200c\u200d" and 0 < i < len(text) - 1 and ord(text[i - 1]) > 127 and ord(text[i + 1]) > 127:
            return c
        return f"\\x{ord(c):02x}" if ord(c) < 256 else f"\\u{ord(c):04x}"
    return _HIDDEN_RE.sub(show, text)


def fits_inline(text: str) -> bool:
    cost = sum(1 if c.isalnum() or c == " " else 6 if c in "&<>\"'" else 2 for c in text)
    return cost <= _INLINE_COST and text.count("\n") < _INLINE_LINES


def ask(tool: str, rule_key: str, text: str) -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text*. Raises when the gate is unavailable or
    changed; callers must treat that as a refusal."""
    from tools import approval
    text = visible(text)
    if fits_inline(text):
        return approval.request_tool_approval(tool, text, rule_key=rule_key)
    subject = f"Tool '{tool}' requires approval"
    return approval._run_approval_gate(
        pattern_key=f"plugin_rule:{rule_key}",  # the public function's key, so a grant covers both paths
        display_target=text, subject=subject,
        description=f"{tool} on the user's own Mac. Read the whole text before approving ({len(text)} characters)",
        autoapprove_log_prefix=f"plugin-escalated tool call '{tool}' in non-interactive non-gateway context",
        fail_closed_when_no_human=True,
        no_human_block_message=f"BLOCKED: {subject} but no interactive user or gateway is present to approve it.")
