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
from typing import Any, NamedTuple, Optional

MAX_TEXT = 100_000  # nobody can review more on a card, and masking it several times would take minutes

_V = r"[A-Za-z0-9_\-.+/=:@%,~?#^*]"  # characters of a plain value: no space, quote, bracket, escape or any of `$!&;|<>`
_VAR = r"\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})"  # or exactly one variable
_VALUE = rf"""(?:{_V}*|{_VAR}|"(?:{_V}*|{_VAR})"|'{_V}*'|\$\(\(\w+[+\-]\d+\)\))"""
_WORD_RE = re.compile(rf"(?:{_V}|&[A-Za-z_]\w*=)*;?", re.ASCII)
_NAME_RE = re.compile(r"[A-Za-z_][\w.\-]{0,99}[=:]", re.ASCII)
# Names whose value is a secret. Others that Hermes masks can hold a command (RESTIC_PASSWORD_COMMAND, alias.password).
_SECRET = r"(?:token|key|secret|password|passwd|passphrase|(?<!ask)pass|pwd|auth|credential|cookie|jwt|(?:key|client)_?id)s?(?:_?\d+)?"
_SECRET_VAR_RE = re.compile(rf"(?!git_config_)\w*(?:{_SECRET}|url|uri|dsn)", re.ASCII | re.IGNORECASE)
_NAMED_WORD_RE = re.compile(rf"-{{0,2}}(?!git_config_)(?=[a-z_])[\w\-]*{_SECRET}[=:]\w*;?", re.ASCII | re.IGNORECASE)
_URL_START_RE = re.compile(r"(?:[A-Za-z_]\w*=)?[a-z][a-z0-9+.\-]*://", re.ASCII)
_ASSIGN_RE = re.compile(rf"[A-Za-z_]\w*={_VALUE};?", re.ASCII)
_KNOWN_DOLLAR_RE = re.compile(rf"\$\(\(\w+[+\-]\d+\)\)|{_VAR}|\$(?![\w({{\['\"])", re.ASCII)
_CURL_DATA = {"-H", "--header", "-d", "--data", "--data-raw", "--data-binary", "--json"}  # curl only sends what follows
_HEADER_ARG_RE = re.compile(rf"""(["'])[A-Za-z][\w\-]*:[ ](?:(?:Bearer|Basic|Token|token)[ ])?(?:{_V}*|{_VAR})\1(?=[ \t\n;|&]|$)""",
                            re.ASCII)
_JSON_ARG_RE = re.compile(r"'([{\[][^']*)'(?=[ \t\n;|&]|$)")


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
    """*plain* with the space Hermes adds in a masked `"key": "…"`, so that the words can be compared."""
    def spaced(m: re.Match) -> str:
        return f"{m[1]} " if f"{m[1]} " in shown and f"{m[1]} " not in plain else m[1]
    return re.sub(r'("[\w.\-]+":)(?=")', spaced, plain)


def _curl_data_end(text: str, at: int) -> int:
    """Where the quoted argument at *at* ends, if as a whole it is one HTTP header or a JSON object or list; else 0."""
    if m := _HEADER_ARG_RE.match(text, at):
        return m.end()
    try:
        return m.end() if (m := _JSON_ARG_RE.match(text, at)) and isinstance(json.loads(m[1]), (dict, list)) else 0
    except (ValueError, RecursionError):
        return 0


class _Place(NamedTuple):
    quoted: bool  # it starts inside quotes
    assigning: bool  # in command position, or only NAME=value words (or `export`) come before
    curl_data: int  # how long the header or JSON that curl is told to send goes on from here, or 0


def _shell_places(text: str) -> dict[int, _Place]:
    """{offset: place} for every offset where a run of non-blank characters starts in shell command *text*. Offsets after
    the first thing this small reader does not follow (substitution, redirection, grouping, comment) are missing."""
    out: dict[int, _Place] = {}
    program, previous, assigning, data_end, word_at, quote, i, blank = "", "", True, 0, -1, "", 0, True
    while i < len(text):
        c = text[i]
        if blank and c not in " \t\n":
            if not quote:
                sent = c in "\"'" and program == "curl" and previous in _CURL_DATA
                data_end = _curl_data_end(text, i) if sent else 0
            out[i] = _Place(bool(quote), assigning, max(0, data_end - i))
        blank = c in " \t\n"
        known = _KNOWN_DOLLAR_RE.match(text, i) if c == "$" and quote != "'" else None
        if c == "$" and quote != "'" and not known or c == "`" and quote != "'":
            break
        if quote:
            quote = "" if c == quote else quote
            i = known.end() if known else i + (2 if quote == '"' and c == "\\" else 1)
        elif c in " \t\n;|&":
            if word_at >= 0:
                word, word_at = text[word_at:i], -1
                assigning = assigning and bool(_ASSIGN_RE.fullmatch(word) or not program and word == "export")
                program, previous = program or word, word
            if c not in " \t":
                program, previous, assigning = "", "", True
            i += 1
        elif c in "(){}<>" or c == "#" and word_at < 0:
            break
        else:
            word_at = i if word_at < 0 else word_at
            quote = c if c in "\"'" else ""
            i = known.end() if known else i + (2 if c == "\\" else 1)
    return out


def _only_data(word: str, shown: str, place: Optional[_Place], last: bool) -> bool:
    """Whether the masked *word*, displayed as *shown*, can only be data: either its name is visible, or it stands where
    the shell or the visible program treats it as data."""
    for c in "\"'":  # a quote that is closed in the text but not on the card would change how the rest reads
        if word.count(c) % 2 and not shown.count(c) % 2 and not last:
            return False
    if word.endswith(";") and not shown.endswith(";"):
        return False
    if place and place.curl_data and word[place.curl_data:] in ("", ";"):
        return True
    head = len(os.path.commonprefix([word, shown]))
    tail = len(os.path.commonprefix([word[head:][::-1], shown[head:][::-1]]))
    before, hidden, after = word[:head], word[head:len(word) - tail], word[len(word) - tail:]
    if re.search(r"\+\d+$", before, re.ASCII) and re.fullmatch(r"\d+", hidden, re.ASCII):  # the middle of a phone number
        return True
    if (place and place.assigning and not place.quoted and _ASSIGN_RE.fullmatch(word) and "=" in before
            and _SECRET_VAR_RE.fullmatch(word[:word.index("=")])):
        return True
    # Anywhere else the word may be part of a script in any language, so what is hidden can only be one plain name: no
    # separator, path, operator or quote-like delimiter (perl's `qx-…-`). What it is for has to be visible.
    if not re.fullmatch(r"\w*[\"']?;?", hidden, re.ASCII):
        return False
    marks = [c for c in word if c in "\"'"]
    bare = word if len(marks) > 2 or len(set(marks)) > 1 else re.sub("[\"']", "", word)
    if _NAMED_WORD_RE.fullmatch(bare) and re.search("[=:]", before):
        return True
    whole = place and not place.quoted and len(marks) == 2 and word[0] == marks[0] == word.rstrip(";")[-1]
    if "&" in word and not whole or not _WORD_RE.fullmatch(bare) or not _URL_START_RE.match(before.lstrip("\"'")):
        return False
    return bool(_NAME_RE.search(before.rpartition("/")[2])  # even as a program, its file name shows: `https://user:…`
                or re.match(r"[\w.\-]*@[\w.\-]+(?::\d+)?/.*\w", after, re.ASCII))


def _hidden_values(plain: str, shown: str, shell: bool) -> Optional[int]:
    """How many words of *plain* are masked in *shown*, or None unless all of them can only be data. *shell*: *plain* is
    a whole shell command. Otherwise what comes before it (a file's content, a job's input line) is unknown."""
    plain = _spaced_as_shown(plain, shown)
    a, b = re.split(r"([ \t\n]+)", plain), re.split(r"([ \t\n]+)", shown)
    if len(a) != len(b) or a[1::2] != b[1::2]:  # a mask that swallowed a space or a line break
        return None
    places, at, hidden = _shell_places(plain) if shell else {}, 0, 0
    for x, y in zip(a, b):
        if x != y:
            if not _only_data(x, y, places.get(at), at + len(x) >= len(plain)):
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
    """(what to put before it, *text*) for the end of a prompt, on its own lines and without added quotes: a mask that
    swallows a closing quote would make the rest of the card read wrongly."""
    if not text.strip():
        return f": {text!r}", ""
    around = "" if text == text.strip() else " (spaces or line breaks around it)"
    return f"{around}:\n", text


def ask(tool: str, rule_key: str, text: str, command: str = "", content: str = "", *,
        shell: bool = False) -> dict[str, Any]:
    """Hermes's approval result (``approved``, ``message``) for *text* followed by *command*, or by *content*: text that
    nothing runs by itself, whose masked parts are announced, never refused. *shell*: *command* is a whole shell command.
    Nothing may be masked in *text*. Raises when the gate is unavailable or changed; callers must treat that as a
    refusal."""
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
        hidden = None if shown is None or not shown.startswith(top) else _hidden_values(
            plain[len(top):], shown[len(top):], shell)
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
            "reads it, or start the mac_shell command with NAME=value, where NAME ends in TOKEN, KEY, SECRET or PASSWORD "
            "and the value has only ASCII letters, digits and _-.+/=:@%,~?#^*. Or ask the user to do this step.")}
    note = ""
    if notes:
        rule_key = f"{rule_key}:once:{os.urandom(8).hex()}"
        note = f". ⚠ {', '.join(notes)}: Hermes masks what looks like a secret or phone number"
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
