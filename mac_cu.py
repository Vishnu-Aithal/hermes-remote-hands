"""``mac_computer_use``: the built-in ``computer_use`` tool, pointed at the user's Mac.

The built-in ``computer_use`` keeps driving THIS machine's screen (the Bot Screen on the server). This tool reuses
the same action vocabulary, schema, hard blocks, element-token stale protection, screenshot dedup and dispatch
(``tools.computer_use.tool``), but with the ``RemoteMacBackend`` from ``remote_backend.py`` (cua-driver
over SSH), its own per-session backend cache, and its own approval keys (``mac_cua:*``), so a grant for the
server screen never covers the Mac and vice versa. The Bot Screen lease does not apply: the Mac is the user's own
desktop, not the server's.

Approval policy (stricter than the server screen, because this is the user's personal desktop):
  * observe (capture / list_apps / list_windows) — one grant per session (``mac_cua:observe``)
  * type / key — with ``shell_grants: per_command`` (default) a grant covers only that exact text / key combo,
    so approving one keystroke can't turn a focused Terminal into an unrestricted shell; the prompt shows the
    full text. ``per_session`` restores one grant per action.
  * other input actions — one grant per action + delivery mode, as in the built-in tool.
  * anything not listed here is refused: Hermes adds actions over time (1.1 added ``run_steps`` and ``program``,
    which send several inputs in one call), and one this file has no approval rule for must not reach the Mac.
"""

from __future__ import annotations

import atexit
import contextlib
import copy
import hashlib
import importlib.util
import json
import logging
import re
import threading
import time
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger("plugins.hermes_remote_hands.mac_cu")


def _load_gate():
    """gate.py next to this file (plugins are loaded by path, so there is no package to import it from)."""
    spec = importlib.util.spec_from_file_location("_hermes_remote_hands_gate", Path(__file__).with_name("gate.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


_gate = _load_gate()

_lock = threading.Lock()
_backends: dict[str, Any] = {}
_call_locks: dict[str, threading.RLock] = {}
_start_locks: dict[str, threading.Lock] = {}
_generation: dict[str, int] = {}   # bumped on release: a start that began before it must not be cached
_remote_mod = None

# Every action the Mac tool accepts, with its approval class. This list is ours on purpose: deriving it from Hermes's
# action table would expose new actions on the Mac before they have an approval rule.
_OBSERVE = frozenset({"capture", "list_apps", "list_windows"})
_INPUT = frozenset({"click", "double_click", "right_click", "middle_click", "drag", "scroll", "type", "key",
                    "set_value", "focus_app"})
_SUPPORTED = _OBSERVE | _INPUT | {"wait"}
# Every argument it forwards. Anything else is dropped before the approval card is written, so the card can't describe
# an argument the action ignores (Hermes 1.1 summarises a drag by a `path` that a plain drag never uses).
_ARGS = frozenset({"action", "amount", "app", "bring_to_front", "button", "capture_after", "coordinate",
                   "delivery_mode", "direction", "element", "from_coordinate", "keys", "mode", "modifiers", "pid",
                   "raise_window", "seconds", "text", "to_coordinate", "value", "window_id"})

_POINTER = frozenset({"click", "double_click", "right_click", "middle_click", "drag", "scroll"})

# Hermes internals this tool relies on. Checked on every call so a Hermes update that renames one fails closed
# with a clear message instead of silently skipping a safety step.
_REQUIRED_TOOL_SYMBOLS = ("_reject_unsafe", "_ACTIONS", "_summarize_action", "_dispatch", "reset_screenshot_dedup",
                          "_scoped_sid")


def _tool_module():
    from tools.computer_use import tool as T
    missing = [s for s in _REQUIRED_TOOL_SYMBOLS if not hasattr(T, s)]
    if missing:
        raise RuntimeError(f"this Hermes version changed computer_use internals ({', '.join(missing)}); "
                           "update hermes-remote-hands and run its tests/selftest_screen.py")
    return T


_settings_fn = None  # the plugin's settings reader (hermes-remote-hands __init__._node), set by configure()


def configure(*, settings_fn) -> None:
    """Called once from register(): route node settings (ssh_host, driver, home, …) through the plugin config."""
    global _settings_fn
    _settings_fn = settings_fn
    if _remote_mod is not None:
        _remote_mod.configure(settings_fn=settings_fn)


def _remote_mac_module(hermes_home: Optional[Path] = None):
    """Load remote_backend.py (next to this file) under a private module name, once per process."""
    del hermes_home  # kept for call-site compatibility; the backend ships inside this plugin
    global _remote_mod
    with _lock:
        if _remote_mod is None:
            path = Path(__file__).with_name("remote_backend.py")
            spec = importlib.util.spec_from_file_location("_hermes_remote_hands_backend", path)
            if spec is None or spec.loader is None:
                raise RuntimeError(f"remote backend not found at {path}")
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if _settings_fn is not None:
                mod.configure(settings_fn=_settings_fn)
            _remote_mod = mod
        return _remote_mod


def _key(session_id: str) -> str:
    """Cache key, profile-scoped exactly like the built-in tool's backend cache."""
    try:
        return _tool_module()._scoped_sid(session_id)
    except Exception:
        return str(session_id or "")


# ── backend lifecycle ───────────────────────────────────────────────────────

def _stop_async(backend: Any, lock: Optional[threading.RLock] = None, *, wait: bool = False) -> None:
    """Stop a backend off the caller's thread: stop() waits for an in-flight action and then talks to the Mac
    (up to ~30 s if it went to sleep), which must never stall session teardown in the gateway."""
    def _run():
        with contextlib.suppress(Exception), (lock or contextlib.nullcontext()):
            backend.stop()
    t = threading.Thread(target=_run, name="mac-cu-stop", daemon=True)
    t.start()
    if wait:
        t.join(timeout=10)


def _backend_for(key: str, hermes_home: Path) -> tuple[Any, threading.RLock]:
    """One backend per session. Start-up (SSH connect) runs under a PER-SESSION lock, never the global one.
    A failed start is torn down; a start overtaken by a release, or by a concurrent start, is discarded."""
    with _lock:
        if key in _backends:
            return _backends[key], _call_locks[key]
        start_lock = _start_locks.setdefault(key, threading.Lock())
        gen = _generation.get(key, 0)
    with start_lock:
        with _lock:
            if key in _backends:
                return _backends[key], _call_locks[key]
        backend = _remote_mac_module(hermes_home)._build_backend_cls()(permission_mode="standard")
        try:
            backend.start()  # raises a clear "Mac not reachable" error when asleep / off Tailscale
        except BaseException:
            _stop_async(backend)
            raise
        with _lock:
            if _generation.get(key, 0) != gen:
                discard, result = True, None           # the session ended while we were connecting
            elif key in _backends:
                discard, result = True, (_backends[key], _call_locks[key])  # a concurrent start won
            else:
                _backends[key], _call_locks[key] = backend, threading.RLock()
                return backend, _call_locks[key]
        if discard:
            _stop_async(backend)
        if result is None:
            raise RuntimeError("the session ended while connecting to the Mac")
        return result


def _release_key(key: str, *, wait: bool = False) -> None:
    with _lock:
        _generation[key] = _generation.get(key, 0) + 1
        backend, lock = _backends.pop(key, None), _call_locks.pop(key, None)
        sl = _start_locks.get(key)
        if sl is not None and not sl.locked():
            _start_locks.pop(key, None)
    with contextlib.suppress(Exception):
        _tool_module().reset_screenshot_dedup(_dedup_sid_for_key(key))
    if backend is not None:
        _stop_async(backend, lock, wait=wait)


def _dedup_sid(session_id: str) -> Optional[str]:
    return f"{session_id}#mac" if session_id else None


def _dedup_sid_for_key(key: str) -> str:
    return key.split("@", 1)[0] + "#mac"


def release(session_id: str = "", old_session_id: str = "", **_kw) -> None:
    """on_session_finalize / on_session_reset: drop the finished session's Mac connection (both ids on a reset)."""
    for sid in {str(session_id or ""), str(old_session_id or "")} - {""}:
        _release_key(_key(sid))


def on_compaction(session_id: str = "", old_session_id: str = "", **_kw) -> None:
    """post_compaction: (1) reset the Mac tool's screenshot dedup (core only resets the built-in tool's), so a
    "screen unchanged" note can't point at a dropped frame; (2) when compaction rotated the session id, carry the
    live Mac backend over to the new id instead of orphaning it."""
    with contextlib.suppress(Exception):
        T = _tool_module()
        for sid in {str(session_id or ""), str(old_session_id or "")} - {""}:
            T.reset_screenshot_dedup(f"{sid}#mac")
    old, new = str(old_session_id or ""), str(session_id or "")
    if not old or not new or old == new:
        return
    old_k, new_k = _key(old), _key(new)
    with _lock:
        if old_k in _backends and new_k not in _backends:
            _backends[new_k], _call_locks[new_k] = _backends.pop(old_k), _call_locks.pop(old_k)
            _generation[old_k] = _generation.get(old_k, 0) + 1
            return
    _release_key(old_k)


@atexit.register
def _release_all() -> None:
    for key in list(_backends):
        _release_key(key, wait=True)


# ── approvals ───────────────────────────────────────────────────────────────

def _shell_grants(hermes_home: Path) -> str:
    with contextlib.suppress(Exception):
        return str(_remote_mac_module(hermes_home).node_config().get("shell_grants") or "per_command")
    return "per_command"


# Input actions whose grant is keyed by the exact text they send (a per-action grant would let one approved
# keystroke into a focused Terminal become an open shell).
_PER_TEXT = {"type": "text", "key": "keys", "set_value": "value"}


def _approval(action: str, scope: str, args: dict[str, Any], summary: str, grants: str, *,
              name: str = "the Mac") -> tuple[str, str, str]:
    """(rule_key, description, text shown after it) for one approval scope; *name* is the Mac's configured display name."""
    mode = "foreground" if args.get("delivery_mode") == "foreground" else "background"
    if scope in _PER_TEXT and grants != "per_session":
        raw = args.get(_PER_TEXT[scope])
        payload = "" if raw is None else str(raw)  # 0 and False are real values: show and key them as sent
        target = f" on element {args.get('element')}" if scope == "set_value" else ""
        digest = hashlib.sha256((payload + "\x00" + target).encode("utf-8", "surrogatepass")).hexdigest()
        breaks = "; a line break in the text may act as Return" if scope == "type" and re.search(r"[\r\n]", payload) else ""
        lead, payload = _gate.quoted(payload)
        return f"mac_cua:{scope}:{mode}:{digest}", f"On {name}: {scope}{target} ({mode}){breaks}{lead}", payload
    key = f"mac_cua:{scope}:{mode}"
    if scope in _POINTER:  # Hermes's summary leaves these out; an unusual button or a held key is its own grant
        button, held = str(args.get("button") or "left"), args.get("modifiers")
        if button != "left" and scope in ("double_click", "drag"):
            key, summary = f"{key}:{button}", f"{summary} with the {button} button"
        if held:
            held = "+".join(sorted(map(str, held))) if isinstance(held, (list, tuple)) else str(held)
            key, summary = f"{key}:{held}", f"{summary} holding {held}"
        if scope == "scroll" and args.get("element") is not None:
            summary += f" on element #{args['element']}"
        elif scope == "scroll" and args.get("coordinate"):
            summary += f" at {args['coordinate']}"
    return key, f"On {name}: {summary}", ""


def _approve(rule_key: str, description: str, text: str, scope: str) -> Optional[str]:
    try:
        res = _gate.ask("mac_computer_use", rule_key, description, text)
    except Exception as e:  # fail closed
        return json.dumps({"error": f"approval gate unavailable ({e}); refusing to act on the Mac"})
    return None if res.get("approved") else json.dumps({"error": res.get("message") or "denied by user",
                                                        "action": scope})


# ── handler ─────────────────────────────────────────────────────────────────

def make_handler(hermes_home_fn):
    def mac_computer_use(args: dict[str, Any], session_id: str = "", **_kw) -> Any:
        home = hermes_home_fn()
        try:  # settings first: an unconfigured plugin must not ask the user to approve anything
            mac_name = str(_remote_mac_module(home).node_config().get("name") or "the Mac")
        except Exception as e:
            return json.dumps({"error": f"Mac computer use unavailable: {e}"})
        try:
            T = _tool_module()
        except Exception as e:
            return json.dumps({"error": str(e)})
        args = {k: v for k, v in args.items() if k in _ARGS}
        action = str(args.get("action") or "").strip().lower()
        if not action:
            return json.dumps({"error": "missing `action`"})
        if args.get("button") is not None:  # Hermes lowercases it later: settle it before the approval is worded
            args["button"] = str(args["button"]).strip().lower() or "left"
            if args["button"] not in ("left", "right", "middle"):
                return json.dumps({"error": "button must be left, right or middle; nothing was sent to the Mac"})
            if action == "click" and args["button"] != "left":  # same input as right_click, so the same grant
                action = f"{args['button']}_click"
        if args.get("delivery_mode") not in (None, "", "background", "foreground"):
            return json.dumps({"error": "delivery_mode must be background or foreground; nothing was sent to the Mac"})
        if action == "scroll" and args.get("amount") is not None:
            try:
                args["amount"] = max(1, min(50, int(args["amount"])))  # the range Hermes sends, so the card is right
            except (TypeError, ValueError, OverflowError):
                return json.dumps({"error": "amount must be a number from 1 to 50; nothing was sent to the Mac"})
        if action == "wait" and not args.get("capture_after"):  # nothing to do on the Mac, so don't connect to it
            try:
                slept = max(0.0, min(float(args.get("seconds", 1.0)), 30.0))
            except (TypeError, ValueError):
                return json.dumps({"error": "seconds must be a number from 0 to 30"})
            time.sleep(slept)
            return json.dumps({"ok": True, "action": "wait", "message": f"waited {slept:.2f}s"})
        if action not in _SUPPORTED:
            return json.dumps({"error": f"`{action}` is not supported by mac_computer_use; nothing was sent to the Mac",
                               "hint": "Send one action per call. Supported: " + ", ".join(sorted(_SUPPORTED))})
        if action == "drag" and not (args.get("from_coordinate") and args.get("to_coordinate")):
            # cua-driver on macOS has no element drag: say so instead of asking for approval and then failing.
            return json.dumps({"error": "drag on the Mac needs from_coordinate and to_coordinate (element indices are not "
                                        "supported); nothing was sent to the Mac"})
        if (err := T._reject_unsafe(action, args)) is not None:
            return err
        # capture_after returns a screenshot too, so it needs the same grant as looking at the screen.
        scopes = (["observe"] if action in _OBSERVE or args.get("capture_after") else []) + (
            [action] if action in _INPUT else []) + (
            ["bring_to_front"] if args.get("bring_to_front") or (action == "focus_app" and args.get("raise_window"))
            else [])
        grants = _shell_grants(home) if action in _PER_TEXT else ""
        for scope in scopes:
            summary = "look at the screen (capture / list apps & windows)" if scope == "observe" \
                else T._summarize_action(scope, args)
            rule_key, description, text = _approval(action, scope, {} if scope == "observe" else args, summary, grants,
                                              name=mac_name)
            if (err := _approve(rule_key, description, text, scope)) is not None:
                return err
        sid = str(session_id or "")
        key = _key(sid)
        for _attempt in range(3):
            try:
                backend, call_lock = _backend_for(key, home)
            except Exception as e:
                hint = "" if "not reachable" in str(e) else (
                    ". Check that cua-driver is installed on the Mac at the 'driver' setting's path and its daemon "
                    "is running (`cua-driver permissions status`)")
                return json.dumps({"error": f"Mac computer use unavailable: {e}{hint}"})
            try:
                with call_lock:
                    with _lock:  # re-validate: a release/compaction may have retired this backend while we waited
                        current = _backends.get(key) is backend and _call_locks.get(key) is call_lock
                    if not current:
                        continue
                    # Separate dedup namespace from the server screen's computer_use in the same session.
                    return T._dispatch(backend, action, args, session_id=_dedup_sid(sid))
            except Exception as e:
                logger.exception("mac_computer_use %s failed", action)
                return json.dumps({"error": f"{action} failed: {e}"})
        return json.dumps({"error": "the Mac session was released while this call waited; retry"})
    return mac_computer_use


def schema(name: str = "Mac") -> dict[str, Any]:
    from tools.computer_use.schema import COMPUTER_USE_SCHEMA
    s = copy.deepcopy(COMPUTER_USE_SCHEMA)
    s["name"] = "mac_computer_use"
    props = s["parameters"]["properties"]  # offer only what the handler accepts (see _SUPPORTED)
    props["action"]["enum"] = [a for a in props["action"]["enum"] if a in _SUPPORTED]
    for extra in set(props) - _ARGS:
        del props[extra]
    if "capture_after" in props:
        props["capture_after"]["description"] = "If true, include a fresh capture after the action."
    s["description"] = (
        f"Drive the screen of the USER'S OWN MAC ({name}, over SSH) — same actions and arguments as computer_use. "
        "Use this for anything in the user's Mac apps; `computer_use` drives the SERVER's own virtual screen "
        "instead. macOS shortcuts use cmd (cmd+s, cmd+t). Open apps with mac_shell(\"open -a <App>\") first, then "
        "capture(app=...). If the Mac is asleep or locked, captures fail: tell the user.\n\n" + s.get("description", ""))
    return s
