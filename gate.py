"""Approval prompts that never hide part of what is being approved.

Hermes shows a plugin's approval text as the card's *reason*, which chat cards and the CLI cut short (300-500
characters, 10 rows) while still offering Once / Session / Always. Its *command* field is what long text needs: chat
platforms show it whole or offer only Deny. So every prompt here goes through Hermes's own gate with the text in the
command field, plus two things the gate doesn't do:

* the CLI panel cuts a long command to the height of the terminal, so the whole text is printed above the panel;
* Hermes masks secrets on every card, and chat cards are masked a second time. The masked part is still executed. So
  the card gets the text exactly as it looks after all masking, the prompt says that values are hidden and covers one
  call, and a text is refused unless every masked word has a form that can only be data (see ``_only_data``).
"""

from __future__ import annotations

import functools
import json
import os
import re
import shutil
import sys
import unicodedata
from typing import Any, Optional

# The forms a masked word may have. Each is data wherever a shell meets it: at worst it is looked up as a program with
# the visible part in its name (`TOKEN=…`, `user:…`, `"key":"…",`). A bare masked word could itself be the program.
_V = r"[A-Za-z0-9_\-.+/=:@%,~!?#^*]*"  # a plain value: no spaces, quotes, `$`, brackets, separators or escapes
_VAR = r"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})"  # or exactly one variable
_VALUE = rf"""(?:{_V}|{_VAR}|"(?:{_V}|{_VAR})"|'{_V}'|\$\(\(\w+[+\-]\d+\)\))"""
# Group 1 is the part that has to stay visible: hidden as well, the word could be the name of a program.
_NAMED_RE = re.compile(rf"""(-{{0,2}}[A-Za-z_][\w.\-]*[=:]){_VALUE};?""", re.ASCII)
_QUOTED_NAMED_RE = re.compile(rf"""((["'])-{{0,2}}[A-Za-z_][\w.\-]*[=:]){_V}\2;?""", re.ASCII)
_URL_RE = re.compile(rf"""(?=(.*?://))(["']?)(?:-{{0,2}}[A-Za-z_][\w.\-]*=)?[a-z][a-z0-9+.\-]*://{_V}(?:&[A-Za-z_]\w*={_V})*\2""",
                     re.ASCII)
_JSON_WORD_RE = re.compile(rf"""'?[{{\[]*(?:"[\w.\-]+":(?:"{_V}"|[\w.\-]+|[{{\[]+)[,}}\]]*)+'?""", re.ASCII)
_JSON_VALUE_RE = re.compile(rf"""(?:"{_V}"|[\w.\-]+)[,}}\]]+'?""", re.ASCII)
_JSON_ARG_RE = re.compile(r"(?<=[ \t\n])'([{\[][^']*[}\]])'(?=[ \t\n]|$)")
_HEADER_RE = re.compile(rf"""(?:^|[ \t\n])(["'])[A-Za-z][\w\-]*:[ ](?:(?:Bearer|Basic|Token|token)[ ])?(?:{_V}|{_VAR})\1$""", re.ASCII)
_KEY_LINE_RE = re.compile(rf"""[ \t]*(["']?)[A-Za-z_][\w.\-]*\1(?::|[ ]=)[ ]{_VALUE},?$""", re.ASCII)


def _as_displayed(text: str) -> Optional[str]:
    """*text* after Hermes's masking, repeated until no display path (CLI: once; chat: again, forced) changes it."""
    from agent.redact import redact_approval_display
    for _ in range(8):
        masked = redact_approval_display(redact_approval_display(text), force=True)
        if masked == text:
            return text
        text = masked
    return None


# `NAME=value;` is masked together with its `;`, so the card gets the same command written `NAME=value ;`
_BEFORE_SEMICOLON_RE = re.compile(rf"(?<![^ \t\n])([A-Za-z_]\w*={_VALUE});(?=[ \t\n]|$)", re.ASCII)


def _spaced_as_shown(plain: str, shown: str) -> str:
    """*plain* with the spacing Hermes gives a masked `"key": "…"` or `key=…` line, so that the words can be compared."""
    plain = re.sub(r'("[\w.\-]+":)(?=")', lambda m: f"{m[1]} " if f"{m[1]} " in shown and f"{m[1]} " not in plain else m[1], plain)
    return re.sub(r"(?m)^([ \t]*([A-Za-z_][\w.\-]*)) = (?=\S)",
                  lambda m: f"{m[1]}=" if f"{m[2]}=" in shown and f"{m[2]} = " not in shown else m[0], plain)


def _json_args(text: str) -> list[tuple[int, int]]:
    spans = []
    for m in _JSON_ARG_RE.finditer(text):
        try:
            json.loads(m[1])
        except ValueError:
            continue
        spans.append(m.span(1))
    return spans


def _only_data(before: str, word: str, shown: str, in_json: bool, last: bool) -> bool:
    """Whether the masked *word*, displayed as *shown* after *before*, has a form that can only be data."""
    for c in "\"'":  # a quote that is closed in the text but not on the card would change how the rest reads
        if word.count(c) % 2 and not shown.count(c) % 2 and not last:
            return False
    if word.endswith(";") and not shown.endswith(";"):
        return False
    if named := _NAMED_RE.fullmatch(word) or _QUOTED_NAMED_RE.fullmatch(word) or _URL_RE.fullmatch(word):
        return shown.startswith(named[1])
    line = before[before.rfind("\n") + 1:] + word
    continued = before[:len(before) - (len(line) - len(word))].endswith("\\\n")  # then the line isn't a command's start
    return bool(_JSON_WORD_RE.fullmatch(word)
                or in_json and _JSON_VALUE_RE.fullmatch(word)
                or _HEADER_RE.search(line) or not continued and _KEY_LINE_RE.match(line))


def _hidden_values(plain: str, shown: str) -> Optional[int]:
    """How many words of *plain* are masked in *shown*, or None unless all of them can only be data."""
    plain = _spaced_as_shown(plain, shown)
    a, b = re.split(r"([ \t\n]+)", plain), re.split(r"([ \t\n]+)", shown)
    if len(a) != len(b) or a[1::2] != b[1::2]:  # a mask that swallowed a space or a line break
        return None
    spans, at, hidden = _json_args(plain), 0, 0
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            in_json = any(start <= at < end for start, end in spans)
            if not _only_data(plain[:at], x, y, in_json, i == len(a) - 1):
                return None
            hidden += 1
        at += len(x)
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


def quoted(text: str) -> str:
    """*text* as the end of a prompt, on its own lines and without added quotes: a mask that swallows a closing quote
    would make the rest of the card read wrongly."""
    if not text.strip():
        return f": {text!r}"
    around = "" if text == text.strip() else " (spaces or line breaks around it)"
    return f"{around}:\n{text}"


def ask(tool: str, rule_key: str, text: str, content: str = "") -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text*. *content* is file content shown below it that
    nothing runs by itself: masked parts of it are announced, never refused. Raises when the gate is unavailable or
    changed; callers must treat that as a refusal."""
    from agent.redact import sanitize_command_for_display
    from tools import approval
    plain, shown = sanitize_command_for_display(text), _as_displayed(text)
    if plain != shown:
        text = _BEFORE_SEMICOLON_RE.sub(r"\1 ;", text)
        plain, shown = sanitize_command_for_display(text), _as_displayed(text)
    hidden = 0 if plain == shown else None if shown is None else _hidden_values(plain, shown)
    notes = [f"{hidden} hidden value{'s' if hidden > 1 else ''}"] if hidden else []
    if content and hidden is not None:
        body = _as_displayed(content)
        if body != sanitize_command_for_display(content):
            notes.append("parts of the content are hidden")
        shown = f"{shown}\n{body}"
        if body is None or _as_displayed(shown) != shown:
            hidden = None
    if hidden is None:
        return {"approved": False, "message": (
            "Refused without asking: Hermes hides part of this text as a secret on approval cards, and the hidden part "
            "might be more than a value, so the user could not check what would run. Nothing was done. Hidden secrets "
            "are accepted as NAME=value or --option=value without spaces, in a URL, in JSON or in a quoted HTTP header. "
            "Otherwise put the secret in a file on the Mac and run a script that reads it, or ask the user to do this "
            "step.")}
    note = ""
    if notes:
        rule_key = f"{rule_key}:once:{os.urandom(8).hex()}"
        note = f". ⚠ {', '.join(notes)}: Hermes masks what looks like a secret"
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
