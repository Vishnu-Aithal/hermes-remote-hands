"""Approval prompts that never hide part of what is being approved.

Hermes shows a plugin's approval text as the card's *reason*, which chat cards and the CLI cut short (300-500
characters, 10 rows) while still offering Once / Session / Always. Its *command* field is what long text needs: chat
platforms show it whole or offer only Deny. So every prompt here goes through Hermes's own gate with the text in the
command field, plus two things the gate doesn't do:

* the CLI panel cuts a long command to the height of the terminal, so the whole text is printed above the panel;
* Hermes masks secrets on every card, and chat cards are masked a second time. The masked part is still executed, and
  nothing can tell a hidden secret from a hidden command for every program (a setting called PASSWORD can be an alias).
  So a text with anything masked in it is refused, except phone numbers, of which only digits are hidden.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import sys
import unicodedata
from typing import Any, Optional

MAX_TEXT = 100_000  # nobody can review more on a card, and masking it several times would take minutes


def _as_displayed(text: str) -> Optional[str]:
    """*text* after Hermes's masking, repeated until no display path (CLI: once; chat: again, forced) changes it."""
    from agent.redact import redact_approval_display
    for _ in range(8):
        masked = redact_approval_display(redact_approval_display(text), force=True)
        if masked == text:
            return text
        text = masked
    return None


def _hidden_phone_numbers(plain: str, shown: str) -> Optional[int]:
    """How many phone numbers of *plain* are masked in *shown*, or None when anything else is."""
    a, b = re.split(r"(\s+)", plain), re.split(r"(\s+)", shown)
    if len(a) != len(b):
        return None
    hidden = 0
    for word, masked in zip(a, b):
        if word != masked:
            head = len(os.path.commonprefix([word, masked]))
            tail = len(os.path.commonprefix([word[head:][::-1], masked[head:][::-1]]))
            if not re.search(r"\+[0-9]+$", word[:head]) or not re.fullmatch("[0-9]+", word[head:len(word) - tail]):
                return None
            hidden += 1
    return hidden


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


def quoted(text: str) -> tuple[str, str]:
    """(what to put before it, *text*) for the end of a prompt, on its own lines and without added quotes: a mask that
    swallows a closing quote would make the rest of the card read wrongly."""
    if not text.strip():
        return f": {text!r}", ""
    around = "" if text == text.strip() else " (spaces or line breaks around it)"
    return f"{around}:\n", text


def ask(tool: str, rule_key: str, text: str, command: str = "", content: str = "") -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text* followed by *command*, or by *content*: text that
    nothing runs by itself, whose masked parts are announced, never refused. Raises when the gate is unavailable or
    changed; callers must treat that as a refusal."""
    from agent.redact import sanitize_command_for_display
    from tools import approval
    text += command
    if len(text) + len(content) > MAX_TEXT:
        return {"approved": False, "message": (
            f"Refused without asking: more than {MAX_TEXT:,} characters can't be reviewed on an approval card. Nothing "
            "was done. Write large content to a file with mac_file instead.")}
    plain, shown = sanitize_command_for_display(text), _as_displayed(text)
    hidden = None if shown is None else _hidden_phone_numbers(plain, shown)
    notes = [f"{hidden} phone number{'s' if hidden > 1 else ''} partly hidden"] if hidden else []
    if content and hidden is not None:
        body = _as_displayed(content)
        if body != sanitize_command_for_display(content):
            notes.append("parts of the content are hidden")
        shown = f"{shown}\n{body}"
        if body is None or _as_displayed(shown) != shown:
            hidden = None
    if hidden is None:
        return {"approved": False, "message": (
            "Refused: this text contains something Hermes hides as a secret on approval cards, so the user could not "
            "check all of what would run. Nothing was done. Keep the secret in a file on the Mac and let the command "
            "read it, for example API_KEY=$(cat ~/.keys/api) some-command (no quotes around $(...), or it is hidden "
            "too), or ask the user to do this step.")}
    note = ""
    if notes:
        rule_key = f"{rule_key}:once:{os.urandom(8).hex()}"
        note = f". ⚠ {', '.join(notes)} by Hermes"
    subject = f"Tool '{tool}' requires approval"
    nobody = (f"BLOCKED: {subject}, and nobody is present to give it. This action is reserved for a human decision: do "
              "not retry it by another route; ask the user how to proceed when they are available.")
    return approval._run_approval_gate(
        pattern_key=f"plugin_rule:{rule_key}",  # the key request_tool_approval would use
        display_target=shown, subject=subject, description=f"{tool} on the user's own Mac{note}",
        approval_callback=_cli_callback(approval),
        autoapprove_log_prefix=f"plugin-escalated tool call '{tool}' in non-interactive non-gateway context",
        fail_closed_when_no_human=True, no_human_block_message=nobody, cron_deny_message=nobody,
        single_query_deny_message=nobody, unattended_deny_message=nobody)
