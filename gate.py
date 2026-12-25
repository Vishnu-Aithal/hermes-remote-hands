"""Approval prompts that never hide part of what is being approved.

Hermes shows a plugin's approval text as the card's *reason*, which chat cards and the CLI cut short (300-500
characters, 10 rows) while still offering Once / Session / Always. Its *command* field is what long text needs: chat
platforms show it whole or offer only Deny. So every prompt here goes through Hermes's own gate with the text in the
command field, plus two things the gate doesn't do:

* the CLI panel cuts a long command to the height of the terminal, so the whole text is printed above the panel;
* Hermes masks secrets on every card, and chat cards are masked a second time. The masked part is still executed. So
  the card gets the text exactly as it looks after all masking, the prompt says that values are hidden and covers one
  call, and a text is refused when a masked word could be anything but a plain value.
"""

from __future__ import annotations

import functools
import os
import re
import shutil
import sys
import unicodedata
from typing import Any, Optional

# Shell syntax that could run something from inside a masked word: substitution, separators, redirection, escapes, brace
# lists. `&name=` is a URL parameter, and in a shell only starts another (masked) assignment.
_SYNTAX_RE = re.compile(r"[`;|<>()\\]|&(?![\w.\-]+=)|\{.*,.*\}")
_PATH_RE = re.compile(r"""["']?[/~.]""")


def _as_displayed(text: str) -> Optional[str]:
    """*text* after Hermes's masking, repeated until no display path (CLI: once; chat: again, forced) changes it."""
    from agent.redact import redact_approval_display
    for _ in range(8):
        masked = redact_approval_display(redact_approval_display(text), force=True)
        if masked == text:
            return text
        text = masked
    return None


def _plain_value(word: str, shown: str, last: bool) -> bool:
    """Whether *word*, displayed as *shown*, can only be data: no shell syntax, not a path that could be a program, and
    no quote whose loss would make the visible text after it read differently."""
    if _SYNTAX_RE.search(word) or _PATH_RE.match(word) or not word.isprintable():
        return False
    quotes = {q: word.count(q) for q in "\"'" if q in word}
    if len(quotes) > 1:
        return False
    return last or all(n % 2 == 0 or shown.count(q) % 2 for q, n in quotes.items())


def _hidden_values(plain: str, shown: str) -> Optional[int]:
    """How many words of *plain* are masked in *shown*, or None when one could be more than a plain value. The whole word
    is checked, not just the masked middle: a visible `$(` with a hidden program is no better than hiding both."""
    a, b = re.split(r"(\s+)", plain), re.split(r"(\s+)", shown)
    if len(a) != len(b) or a[1::2] != b[1::2]:  # a mask that swallowed a space or a line break
        return None
    for i in range(2, len(a), 2):  # a masked word where a shell expects a command: a new line, `; word`, `NAME= word`
        if a[i] != b[i] and not re.search("[=:]", a[i]) and ("\n" in a[i - 1] or re.search(r"[;|&({`]$|\w=$", a[i - 2])):
            return None
    changed = [(x, y, i >= len(a) - 1) for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return len(changed) if all(_plain_value(*c) for c in changed) else None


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


def quoted(text: str) -> str:
    """*text* as the end of a prompt, on its own lines and without added quotes: a mask that swallows a closing quote
    would make the rest of the card read wrongly."""
    if not text.strip():
        return f": {text!r}"
    around = "" if text == text.strip() else " (spaces or line breaks around it)"
    return f"{around}:\n{text}"


def ask(tool: str, rule_key: str, text: str) -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text*. Raises when the gate is unavailable or
    changed; callers must treat that as a refusal."""
    from agent.redact import sanitize_command_for_display
    from tools import approval
    note = ""
    plain, shown = sanitize_command_for_display(text), _as_displayed(text)
    if plain != shown:
        hidden = None if shown is None else _hidden_values(plain, shown)
        if hidden is None:
            return {"approved": False, "message": (
                "Refused without asking: Hermes hides part of this text as a secret on approval cards, and what it hides "
                "has spaces, quotes or shell syntax in it, so the user could not check what would run. Nothing was "
                "done. Put the secret in a file on the Mac and run a script that reads it, or ask the user to do this "
                "step.")}
        rule_key = f"{rule_key}:once:{os.urandom(8).hex()}"
        note = f". ⚠ {hidden} hidden value{'s' if hidden > 1 else ''}: Hermes masks what looks like a secret"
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
