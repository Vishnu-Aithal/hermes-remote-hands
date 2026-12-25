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
import os
import re
import shutil
import sys
import unicodedata
from typing import Any, NamedTuple, Optional

MAX_TEXT = 100_000  # nobody can review more on a card, and masking it several times would take minutes

_V = r"[A-Za-z0-9_\-.+/=:@%,~!?#^*]"  # characters of a plain value: no space, quote, `$`, bracket, separator or escape
_VAR = r"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})"  # or exactly one variable
_VALUE = rf"""(?:{_V}*|{_VAR}|"(?:{_V}*|{_VAR})"|'{_V}*'|\$\(\(\w+[+\-]\d+\)\))"""
_WORD_RE = re.compile(rf"(?:{_V}|&[A-Za-z_]\w*=)*;?", re.ASCII)
_NAME_RE = re.compile(r"[A-Za-z_][\w.\-]*[=:]", re.ASCII)
_ASSIGN_RE = re.compile(rf"[A-Za-z_]\w*={_VALUE};?", re.ASCII)
_KEY_LINE_RE = re.compile(rf"""[ \t]*(["']?)[A-Za-z_][\w.\-]*\1(?::|[ ]=)[ ]{_VALUE},?""", re.ASCII)
_QUOTED_ARG_RE = re.compile(r"""["'](?:[{\[]|[A-Za-z][\w\-]*:[ ])""", re.ASCII)
# {quote character: what a masked word in such an argument may look like, up to the end of the argument}
_IN_QUOTES_RE = {q: re.compile(rf"""(?:{_V}|[{{}}\[\]{other}]|{_VAR})*;?(?:{q};?)?""", re.ASCII) for q, other in ("'\"", "\"'")}
_AFTER_KEY_RE = re.compile(rf"""(?:[\w"]:[ \t]*|[ ](?:Bearer|Basic|Token|token)[ ])"?{_V}*$""", re.ASCII)
_DATA_PROGRAMS = {"curl", "wget", "http", "https", "xh", "echo"}  # they never run their arguments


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


class _Place(NamedTuple):
    program: str  # the first word of the same simple command
    assigning: bool  # only NAME=value words (or `export`) come before
    quoted: bool  # it starts inside quotes
    argument: str  # the start of the quoted argument it is in or opens, or ""


def _shell_places(text: str) -> dict[int, _Place]:
    """{offset: place} for every offset where a run of non-blank characters starts in shell text *text*. Offsets after
    the first construct this small reader does not follow (substitution, heredoc, grouping, a comment with quotes in it)
    are missing."""
    out: dict[int, _Place] = {}
    program, assigning, word_at, quote, quote_at, i, blank = "", True, -1, "", 0, 0, True
    while i < len(text):
        c, two = text[i], text[i:i + 2]
        if blank and c not in " \t\n":
            opened = quote_at if quote else i if c in "\"'" else -1
            out[i] = _Place(program, assigning, bool(quote), text[opened:opened + 80] if opened == (word_at if quote else i) else "")
        blank = c in " \t\n"
        if quote:
            if c == quote:
                quote = ""
            elif quote == '"' and (c == "`" or two == "$("):
                break
            elif quote == '"' and c == "\\":
                i += 1
            i += 1
        elif c in " \t\n;|&" and not (c == "&" and text[i - 1:i] in ("<", ">")):
            if word_at >= 0:
                word, word_at = text[word_at:i], -1
                assigning = assigning and bool(_ASSIGN_RE.fullmatch(word) or not program and word == "export")
                program = program or word
            if c not in " \t":
                program, assigning = "", True
            i += 1
        elif c == "$" and (known := re.compile(rf"\$\(\(\w+[+\-]\d+\)\)|{_VAR}", re.ASCII).match(text, i)):
            word_at = i if word_at < 0 else word_at
            i = known.end()
        elif c in "`(){}" or two in ("<<", "$'", '$"'):
            break
        elif c == "#" and word_at < 0:
            i = re.compile(r"[^\n\"'\\`]*").match(text, i).end()
            if text[i:i + 1] not in ("", "\n"):
                break
        else:
            word_at = i if word_at < 0 else word_at
            if c in "\"'":
                quote, quote_at = c, i
            i += 2 if c == "\\" else 1
    return out


def _only_data(command: str, at: int, word: str, shown: str, place: Optional[_Place]) -> bool:
    """Whether the masked *word* at offset *at* of *command*, displayed as *shown*, can only be data: either its name is
    visible, or it stands where the shell or the visible program treats it as data."""
    end = at + len(word)
    for c in "\"'":  # a quote that is closed in the text but not on the card would change how the rest reads
        if word.count(c) % 2 and not shown.count(c) % 2 and end < len(command):
            return False
    if word.endswith(";") and not shown.endswith(";"):
        return False
    head = len(os.path.commonprefix([word, shown]))
    tail = len(os.path.commonprefix([word[head:][::-1], shown[head:][::-1]]))
    before, hidden, after = word[:head], word[head:len(word) - tail], word[len(word) - tail:]
    path = "/" in hidden or "$" in hidden  # it could lead to any file
    argument = place.argument if place else ""
    marks = [c for c in word if c in "\"'"]
    bare = word if len(marks) > 2 or len(set(marks)) > 1 else re.sub("[\"']", "", word)
    whole = argument and len(marks) == 2 and word[0] == argument[0] == word.rstrip(";")[-1]
    if not path and ("&" not in word or whole) and _WORD_RE.fullmatch(bare):
        # Even looked up as a program, its file name shows: `TOKEN=…`, `user:…`, or what follows `https://…@host/`.
        if _NAME_RE.search(before.rpartition("/")[2]):
            return True
        if re.fullmatch(r"[\"']?[a-z][a-z0-9+.\-]*://", before) and re.match(r"[\w.\-]*@[\w.\-]+(?::\d+)?/.*\w", after, re.ASCII):
            return True
    if place and place.assigning and not place.quoted and _ASSIGN_RE.fullmatch(word) and "=" in before:
        return True
    if place and place.program in _DATA_PROGRAMS and _QUOTED_ARG_RE.match(argument):
        opens = command.startswith(argument, at) and word[0] == argument[0] and command[at - 1] in " \t"
        if _IN_QUOTES_RE[argument[0]].fullmatch(word[opens:]) and _AFTER_KEY_RE.search(command[max(0, at - 100):at] + before):
            return True
    start = command.rfind("\n", max(0, at - 200), at) + 1  # a `key: value` line: at worst `key:` is the program
    if not start and at > 200 or command[max(0, start - 2):start] == "\\\n":
        return False
    return bool(_KEY_LINE_RE.fullmatch(command[start:end])) and (not path or place is not None and not place.quoted)


def _hidden_values(plain: str, shown: str) -> Optional[int]:
    """How many words of the command *plain* are masked in *shown*, or None unless all of them can only be data."""
    plain = _spaced_as_shown(plain, shown)
    a, b = re.split(r"([ \t\n]+)", plain), re.split(r"([ \t\n]+)", shown)
    if len(a) != len(b) or a[1::2] != b[1::2]:  # a mask that swallowed a space or a line break
        return None
    places, at, hidden = _shell_places(plain), 0, 0
    for x, y in zip(a, b):
        if x != y:
            if not _only_data(plain, at, x, y, places.get(at)):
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


def quoted(text: str) -> tuple[str, str]:
    """(what to put before it, *text*) for the end of a prompt, on its own lines and without added quotes: a mask that swallows a closing quote
    would make the rest of the card read wrongly."""
    if not text.strip():
        return f": {text!r}", ""
    around = "" if text == text.strip() else " (spaces or line breaks around it)"
    return f"{around}:\n", text


def ask(tool: str, rule_key: str, text: str, command: str = "", content: str = "") -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text* followed by *command*, or by *content*: text that
    nothing runs by itself, whose masked parts are announced, never refused. Nothing may be masked in *text*. Raises when
    the gate is unavailable or changed; callers must treat that as a refusal."""
    from agent.redact import sanitize_command_for_display
    from tools import approval
    if len(text) + len(command) + len(content) > MAX_TEXT:
        return {"approved": False, "message": (
            f"Refused without asking: more than {MAX_TEXT:,} characters can't be reviewed on an approval card. Nothing "
            "was done. Write large content to a file with mac_file instead.")}
    top = sanitize_command_for_display(text)
    plain, shown = sanitize_command_for_display(text + command), _as_displayed(text + command)
    if plain != shown:
        command = _BEFORE_SEMICOLON_RE.sub(r"\1 ;", command)
        plain, shown = sanitize_command_for_display(text + command), _as_displayed(text + command)
    hidden: Optional[int] = 0
    if plain != shown:
        hidden = None if shown is None or not shown.startswith(top) else _hidden_values(plain[len(top):], shown[len(top):])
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
            "might be more than a value, so the user could not check what would run. Nothing was done. The README "
            "(Approvals) lists what is accepted. Simplest: put the secret in a file on the Mac and run a script that "
            "reads it, or write it as NAME=value in front of the command, where the value has no spaces, quotes, "
            "brackets or any of $ & ; | < > \\. Or ask the user to do this step.")}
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
