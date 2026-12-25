"""Approval prompts that never hide part of what is being approved.

Hermes shows a plugin's approval text as the card's *reason*, which chat cards and the CLI cut short (300-500
characters, 10 rows) while still offering Once / Session / Always. Its *command* field is what long text needs: chat
platforms show it whole or offer only Deny. So every prompt here goes through Hermes's own gate with the text in the
command field, plus two things the gate doesn't do:

* the CLI panel cuts a long command to the height of the terminal, so the whole text is printed above the panel;
* Hermes masks secrets on every card. The masked part of a text is still executed, so it is announced on the card and
  approved for one call only, and a text whose masked part could hold more than a secret value is refused.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import sys
import unicodedata
from typing import Any, Optional

# What a masked secret may consist of: no spaces, quotes, line breaks or shell syntax that could hide a command.
_SECRET_VALUE_RE = re.compile(r"[A-Za-z0-9_\-.+/=:@%,]*|\$\w+|\$\{\w+\}", re.ASCII)  # or one $NAME


def _hidden_chars(plain: str, shown: str) -> Optional[int]:
    """How many characters of *plain* are masked in *shown* (both as displayed), or None when the masked part could
    hold something other than a secret value. Each line is compared from both ends; what differs is what is hidden."""
    a, b = plain.split("\n"), shown.split("\n")
    if len(a) != len(b):
        return None
    total = 0
    for x, y in zip(a, b):
        if x == y:
            continue
        head = len(os.path.commonprefix([x, y]))
        tail = len(os.path.commonprefix([x[head:][::-1], y[head:][::-1]]))
        hidden = x[head:len(x) - tail]
        if not _SECRET_VALUE_RE.fullmatch(hidden):
            return None
        total += len(hidden)
    return total


def _needs_scrollback(text: str) -> bool:
    cells = sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)
    return "\n" in text or cells > 60 or shutil.get_terminal_size().lines < 30


def _cli_callback(approval: Any) -> Any:
    """The CLI's approval panel callback, printing the whole text first when the panel may cut it. None when this
    isn't the CLI panel (Hermes then uses its own default)."""
    callback = approval._resolve_cli_approval_callback(None)
    if not hasattr(getattr(callback, "__self__", None), "_approval_choices"):
        return None

    @functools.wraps(callback)
    def show_then_ask(command: str, description: str, **kwargs: Any) -> Any:
        if _needs_scrollback(command):
            sys.modules["cli"]._cprint(f"\nFull text to approve:\n{command}\n")  # raising here means "not approved"
        return callback(command, description, **kwargs)

    return show_then_ask


def ask(tool: str, rule_key: str, text: str) -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text*. Raises when the gate is unavailable or
    changed; callers must treat that as a refusal."""
    from agent.redact import redact_approval_display, sanitize_command_for_display
    from tools import approval
    note = ""
    plain, shown = sanitize_command_for_display(text), redact_approval_display(text)
    if plain != shown:
        hidden = _hidden_chars(plain, shown)
        if hidden is None:
            return {"approved": False, "message": (
                "Refused without asking: Hermes masks part of this text as a secret on approval cards, and the masked "
                "part is more than a plain value, so the user could not see what they approve. Keep the secret in a "
                "file or environment variable on the Mac and refer to it, or ask the user to do this step.")}
        rule_key = f"{rule_key}:once:{os.urandom(8).hex()}"
        note = f". ⚠ {hidden} characters are hidden: Hermes masks what looks like a secret"
    subject = f"Tool '{tool}' requires approval"
    nobody = (f"BLOCKED: {subject}, and nobody is present to give it. This action is reserved for a human decision: do "
              "not retry it by another route; ask the user how to proceed when they are available.")
    return approval._run_approval_gate(
        pattern_key=f"plugin_rule:{rule_key}",  # the key request_tool_approval would use
        display_target=text, subject=subject, description=f"{tool} on the user's own Mac{note}",
        approval_callback=_cli_callback(approval),
        autoapprove_log_prefix=f"plugin-escalated tool call '{tool}' in non-interactive non-gateway context",
        fail_closed_when_no_human=True, no_human_block_message=nobody, cron_deny_message=nobody,
        single_query_deny_message=nobody, unattended_deny_message=nobody)
