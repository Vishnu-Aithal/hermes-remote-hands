"""Offline tests: settings validation, the bypass guard, project-root limits, approval keys, driver-path checks.

No Mac, no network, no Hermes checkout needed (stdlib only; ssh lookups and remote path resolution are stubbed).

    python3 tests/test_offline.py        # or: python3 -m pytest tests/test_offline.py
"""

import importlib.util
import json
import os
import sys
import tempfile
import time
import types
from pathlib import Path

PLUGIN_DIR = Path(__file__).resolve().parent.parent
os.environ["HERMES_HOME"] = tempfile.mkdtemp(prefix="rh-offline-")


def _load(name, file):
    spec = importlib.util.spec_from_file_location(name, PLUGIN_DIR / file)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Ctx:
    def __init__(self, **settings):
        self.settings = settings

    def get_config(self, key, default=None):
        return self.settings.get(key, default)


class _Done:
    def __init__(self, stdout):
        self.stdout, self.returncode = stdout, 0


def _fake_run(argv, **_kw):  # `ssh -G -- macbook`
    if argv[:2] == ["ssh", "-G"] and argv[-1] == "macbook":
        return _Done("hostname 100.64.1.2\nport 22\nidentityfile ~/.ssh/hermes_remote_hands\n"
                     "identityfile ~/.ssh/id_ed25519\n")
    return _Done("")


m = _load("_rh_offline", "__init__.py")
m.subprocess.run = _fake_run
m._resolve = lambda p: p  # remote realpath: identity


def configure(**settings):
    m._CTX = Ctx(**settings)
    m._roots_cache.clear()
    m._target_cache.clear()
    m._key_cache.clear()


def raises(fn, exc=ValueError):
    try:
        fn()
    except exc:
        return True
    return False


GOOD = dict(ssh_host="macbook", home="/Users/u", projects_dir="~/Code")


def test_settings_validation():
    configure()
    assert raises(m._node, m.NotConfigured) and not m._configured()
    for bad in ("mac book", "-oProxyCommand=x", "a;b", "a\nb"):
        configure(ssh_host=bad, home="/Users/u")
        assert raises(m._node), bad
    configure(ssh_host="macbook", home=["/Users/u"])
    assert raises(m._node)
    configure(ssh_host="macbook", home="relative/home")
    assert raises(m._node)
    configure(ssh_host="macbook", home="/Users//u/.", write_roots="~/a, ~/b", shell_grants="PER_SESSION")
    n = m._node()
    assert n["home"] == "/Users/u" and n["write_roots"] == ["~/a", "~/b"] and n["shell_grants"] == "per_command"
    configure(ssh_host=1234, home="/Users/u", write_roots=["~/a", 5, {"x": 1}])
    n = m._node()
    assert n["ssh_host"] == "1234" and n["write_roots"] == ["~/a"]
    configure(**GOOD)
    assert m._configured()


def test_project_roots_never_cover_home():
    configure(ssh_host="macbook", home="/Users/u", projects_dir="~/Code",
              write_roots=["~", "/Users", "~/..", "/", "/Users/u/", "~/Sites"])
    assert m._roots() == ("/Users/u/Code", "/Users/u/Sites"), m._roots()


def _hook(cmd):
    return m._pre_tool_call("terminal", {"command": cmd})


def test_bypass_guard_configured():
    configure(**GOOD)
    for cmd in ("ssh macbook id", "ssh mac''book id", "ssh mac\\book id", "ssh you@macbook:22 id",
                "ssh 100.64.1.2 id", "cat ~/.ssh/hermes_remote_hands", "scp x macbook:/tmp/",
                "ssh -S /tmp/sock x id", "ssh -o ControlPath=/x/y anyhost id"):
        assert _hook(cmd) is not None, cmd
    for cmd in ("ls -la && git status", "echo umbrella", "ssh other-server du -sh /var", "cat ~/.ssh/id_ed25519.pub",
                "macbookpro-notes.txt"):
        assert _hook(cmd) is None, cmd
    a, b = _hook("ssh macbook id"), _hook("ssh macbook id")
    assert a["action"] == "approve" and a["rule_key"] != b["rule_key"]  # single-use
    assert m._pre_tool_call("mac_shell", {"command": "ssh macbook"}) is None  # own tools gate themselves


def test_bypass_guard_survives_broken_settings():
    configure()  # unconfigured: static markers still guarded
    assert _hook("ssh -S ~/.hermes/cache/ssh/cm-hermes-abc x id") is not None
    assert _hook("hermes config set plugins.entries.hermes-remote-hands.settings.write_roots /") is not None
    assert _hook("ls") is None
    configure(ssh_host="macbook ", home=5)  # invalid settings: fall back to the raw alias
    assert _hook("ssh macbook id") is not None


def test_bypass_guard_messages():
    configure(**GOOD)
    mac = _hook("ssh macbook id")["message"]
    assert "reaching the user's Mac" in mac and "One-time approval" in mac, mac
    for cmd in ("git -C ~/.hermes/plugins/hermes-remote-hands rev-parse HEAD",
                "hermes config set plugins.entries.hermes-remote-hands.settings.name Mac"):
        own = _hook(cmd)["message"]
        assert "plugin's own code or settings" in own and "reaching" not in own and "One-time" in own, own
    both = _hook("scp ~/.hermes/plugins/hermes-remote-hands/x.py macbook:/tmp/")["message"]
    assert "reaching the user's Mac" in both, both  # the Mac message wins when both match
    own = m._pre_tool_call("search_files", {"pattern": "entries\\.hermes-remote-hands", "path": "."})
    assert own is not None and "own code or settings" in own["message"], own
    run = _hook("python3 ~/.hermes/plugins/hermes-remote-hands/tests/selftest_dev.py")["message"]
    assert "running the plugin's code connects to the Mac" in run, run  # never sounds local-only
    for cmd in ("cat ~/.hermes/plugins//hermes-remote-hands/x.py", "cat ~/.hermes/plugins/./hermes-remote-hands/x"):
        assert _hook(cmd) is not None, cmd


def test_bypass_guard_large_args_stay_fast():
    # The hook runs on every tool call while holding the GIL: a big argument full of `ssh` words must not make the
    # control-socket check quadratic. The old `\bssh\b.*(...)` regex took ~2 s on 40 KB of these lines and grew with
    # the square of the size. Indented: in the JSON blob a bare "\n" glues to the next word ("nssh"), so unindented
    # lines leave only one `ssh` word and never showed the slowdown.
    configure(**GOOD)
    content = "  ssh host x\n" * (200_000 // 13)
    for args, want in (({"path": "notes.txt", "content": content}, None),
                       ({"path": "notes.txt", "content": content + "ssh -S /tmp/sock h id\n"}, "ssh control socket"),
                       ({"command": "ssh " + "-o a=b " * 200 + "-S /tmp/sock h id"}, "ssh control socket")):
        t0 = time.perf_counter()
        res = m._pre_tool_call("write_file" if "content" in args else "terminal", args)
        took = time.perf_counter() - t0
        assert took < 1.0, f"guard took {took:.2f}s"
        assert (res is None) if want is None else (want in res["message"]), res
    assert m._control_socket_use("x ssh y -s ~/s") and not m._control_socket_use("-s ~/s then ssh y")


def test_bypass_guard_sees_line_breaks_as_separators():
    # In the JSON blob a newline/tab is the escape `\n`/`\t`; once backslashes are stripped it must not glue onto
    # the next word (`nssh`), or a command or alias at the start of a line slips past the guard.
    configure(**GOOD)
    ssh, sock = "s" + "sh", "-" + "S /tmp/s"
    for cmd in (f"cd /tmp\n{ssh} {sock} x id", f"cd /tmp\t{ssh} {sock} x id", f"{ssh}\t{sock} x id",
                f"{ssh} -{chr(83)}\n/tmp/s x id", "cat hosts\nmacbook\n", "a\r\nmacbook:/tmp"):
        assert _hook(cmd) is not None, repr(cmd)
    for cmd in ("printf 'a\\nb'", "echo \\\\n\\\\t", "ls\n\tgit status\r\n", "caf\u00e9 \u2028 notes"):
        assert _hook(cmd) is None, repr(cmd)
    # An escaped backslash before n/t stays a backslash (stripped like any other), not a line break.
    assert m._flatten(json.dumps("mac\\nbook")) == "macnbook" and m._flatten(json.dumps("a\nb")) == "a b"


def test_guard_fast_paths_match_reference_regexes():
    # The hook's string-scan helpers must keep the exact behaviour of the simple regexes they replace.
    import random
    import re
    rnd = random.Random(1)
    ssh, dash, cp = "s" + "sh", "-" + "s", "control" + "path"  # built here so this file itself stays unflagged
    toks = [ssh, " ", dash, "~", "/", "$", "${", "{", "}", "'", '"', "`", "\\", "\n", "\t", cp, "macbook", "mac",
            "book", "aa", "a", "_", "-", "0", "é", "@", ":", "."]
    old_socket = re.compile(r"\b" + ssh + r"\b.*(\s" + dash + r"(\s|[~/$])|" + cp + ")")
    for _ in range(20_000):
        t = "".join(rnd.choice(toks) for _ in range(rnd.randint(0, 12)))
        assert m._strip_quoting(t) == re.sub(r"[\\'\"`]|\$\{?\w*\}?", "", t), t
        assert m._control_socket_use(t) == (old_socket.search(t) is not None) or "\n" in t, t
        for mk in ("macbook", "aa", "a.a"):
            assert m._mentions(mk, t) == (re.search(r"(?<![a-z0-9])" + re.escape(mk) + r"(?![a-z0-9])", t)
                                          is not None), (mk, t)


def test_ssh_lookups_get_minimal_env():
    # `ssh -G` can run `Match exec` commands from ssh_config: it must never inherit provider keys.
    configure(**GOOD)
    seen = []

    def run(argv, **kw):
        seen.append(kw.get("env"))
        return _fake_run(argv, **kw)

    saved_key, orig = os.environ.get("OPENAI_API_KEY"), m.subprocess.run  # one shared subprocess module
    try:
        cu = _load("_rh_offline_cu_env", "mac_cu.py")
        cu.configure(settings_fn=m._node)
        rb = cu._remote_mac_module()
        os.environ["OPENAI_API_KEY"] = "sk-test-secret"
        m.subprocess.run = run
        assert m._env() == rb._ssh_env()  # the two modules' allow-lists must not drift apart
        m._ssh_target("macbook")
        m._identity_files("macbook")
        rb._target_cache.clear()
        rb._ssh_target("macbook")
    finally:
        m.subprocess.run = orig
        if saved_key is None:
            os.environ.pop("OPENAI_API_KEY", None)
        else:
            os.environ["OPENAI_API_KEY"] = saved_key
    assert len(seen) == 3, seen
    for env in seen:
        assert env is not None and "OPENAI_API_KEY" not in env and "PATH" in env, env


def test_tools_need_home_too():
    configure(ssh_host="macbook")
    assert not m._configured()  # tools stay hidden until home is set as well
    configure(**GOOD)
    assert m._configured()


def test_ssh_argv_has_end_of_options():
    configure(**GOOD)
    seen = {}

    def run(argv, **kw):
        seen["argv"] = argv
        return type("P", (), {"returncode": 0, "stdout": b"", "stderr": b""})()

    orig = m.subprocess.run
    m.subprocess.run = run
    try:
        m._ssh("true", timeout=5)
    finally:
        m.subprocess.run = orig
    argv = seen["argv"]
    assert argv[argv.index("--") + 1] == "macbook"
    assert not any(".ssh/cm-" in a for a in argv)  # control socket lives under $HERMES_HOME, not ~/.ssh


def test_screen_backend_settings_and_grants():
    configure(**GOOD)
    cu = _load("_rh_offline_cu", "mac_cu.py")
    cu.configure(settings_fn=m._node)
    rb = cu._remote_mac_module()
    assert rb.node_config()["driver"] == "/Users/u/.local/bin/cua-driver"
    for bad in ("-oProxyCommand=/tmp/x", "=cmd", "relative/cua-driver"):
        configure(**GOOD, driver=bad)
        assert raises(rb.node_config), bad
    configure(**GOOD)
    k1, *_ = cu._approval("set_value", "set_value", {"value": "rm -rf ~"}, "", "per_command")
    k2, *_ = cu._approval("set_value", "set_value", {"value": "ls"}, "", "per_command")
    k3, *_ = cu._approval("type", "type", {"text": "ls"}, "", "per_session")
    assert k1 != k2 and k1.startswith("mac_cua:set_value:") and k3 == "mac_cua:type:background"
    _, d, _ = cu._approval("click", "click", {}, "click element 3", "per_command", name="MacBook Pro")
    assert d == "On MacBook Pro: click element 3", d
    configure()
    handler = cu.make_handler(lambda: Path(os.environ["HERMES_HOME"]))
    err = json.loads(handler({"action": "capture"}))["error"]  # no approval prompt when unconfigured
    assert "not configured" in err, err


def _with_fake_hermes(fn):
    """Run fn(cu, asked, sent) against stand-ins for the Hermes modules mac_cu imports: a core whose action table has
    actions this plugin doesn't know, and marks nothing as needing approval (the worst case for us)."""
    known = ["capture", "click", "double_click", "right_click", "middle_click", "drag", "scroll", "type", "key",
             "set_value", "wait", "list_apps", "list_windows", "focus_app"]
    actions = [*known, "run_steps", "program", "brand_new_action"]
    asked, sent = [], []

    def approve(_tool, _description, rule_key=None):
        asked.append(rule_key)
        return {"approved": True}

    def dispatch(_backend, action, _args, session_id=None):
        sent.append(action)
        return json.dumps({"ok": True})

    tool = types.ModuleType("tools.computer_use.tool")
    tool.__dict__.update(
        _reject_unsafe=lambda action, args: None, _summarize_action=lambda action, args: action, _dispatch=dispatch,
        _ACTIONS={a: types.SimpleNamespace(destructive=False) for a in actions},
        reset_screenshot_dedup=lambda sid: None, _scoped_sid=lambda sid: sid)
    schema = types.ModuleType("tools.computer_use.schema")
    schema.COMPUTER_USE_SCHEMA = {"name": "computer_use", "description": "core", "parameters": {"properties": {
        "action": {"type": "string", "enum": list(actions)}, "steps": {"type": "array"},
        "capture_after": {"type": "boolean", "description": "(run_steps: after the last step)"}}}}
    pkg, sub, approval = (types.ModuleType(n) for n in ("tools", "tools.computer_use", "tools.approval"))
    pkg.__path__, sub.__path__, sub.tool, sub.schema = [], [], tool, schema
    approval._resolve_cli_approval_callback = lambda cb=None: None
    approval._run_approval_gate = lambda **k: approve("", k["display_target"], k["pattern_key"].removeprefix("plugin_rule:"))
    agent, red = types.ModuleType("agent"), types.ModuleType("agent.redact")
    agent.__path__, agent.redact = [], red
    red.sanitize_command_for_display = red.redact_approval_display = lambda t, force=False: t
    fakes = {"tools": pkg, "tools.computer_use": sub, "tools.computer_use.tool": tool,
             "tools.computer_use.schema": schema, "tools.approval": approval, "agent": agent, "agent.redact": red}
    saved = {k: sys.modules.get(k) for k in fakes}
    sys.modules.update(fakes)
    try:
        configure(**GOOD)
        cu = _load("_rh_offline_cu_actions", "mac_cu.py")
        cu.configure(settings_fn=m._node)
        import threading
        cu._backend_for = lambda key, home: (cu._backends.setdefault(key, object()),
                                             cu._call_locks.setdefault(key, threading.RLock()))
        fn(cu, asked, sent)
        cu._backends.clear()
        return known, schema
    finally:
        for k, v in saved.items():
            if v is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = v


def test_unknown_screen_actions_never_reach_the_mac():
    # Hermes 1.1 added `run_steps` (a batch of inputs) and `program`; 0.5.3 forwarded both with no approval prompt.
    def check(cu, asked, sent):
        h = cu.make_handler(lambda: Path(os.environ["HERMES_HOME"]))
        steps = [{"action": "type", "text": "echo hi"}, {"action": "key", "keys": "return"}]
        for args in ({"action": "run_steps", "steps": steps}, {"action": " RUN_STEPS ", "steps": steps},
                     {"action": "program", "code": "x"}, {"action": "brand_new_action"}):
            assert "not supported" in json.loads(h(args, session_id="s"))["error"], args
        assert asked == [] and sent == [], (asked, sent)
        s = cu.schema()["parameters"]["properties"]
        assert set(s["action"]["enum"]) == cu._SUPPORTED and "steps" not in s, s
        assert "run_steps" not in json.dumps(s)

    known, core = _with_fake_hermes(check)
    core_props = core.COMPUTER_USE_SCHEMA["parameters"]["properties"]
    assert "steps" in core_props and "run_steps" in core_props["action"]["enum"]  # core's own schema is untouched


def test_every_screen_action_asks_first():
    def check(cu, asked, sent):
        h = cu.make_handler(lambda: Path(os.environ["HERMES_HOME"]))
        for action in sorted(cu._INPUT):
            asked.clear(), sent.clear()
            assert json.loads(h({"action": action, "text": "a", "keys": "a", "value": "a", "from_coordinate": [1, 1],
                                 "to_coordinate": [2, 2]}, session_id="s"))["ok"]
            assert len(asked) == 1 and asked[0].startswith(f"mac_cua:{action}:background"), (action, asked)
            assert sent == [action]
        for action in sorted(cu._OBSERVE):
            asked.clear()
            h({"action": action}, session_id="s")
            assert asked == ["mac_cua:observe:background"], (action, asked)
        # A follow-up screenshot needs the look-at-the-screen grant, shared with `capture` whatever the delivery mode.
        asked.clear()
        h({"action": "click", "element": 1, "capture_after": True, "delivery_mode": "foreground"}, session_id="s")
        assert asked == ["mac_cua:observe:background", "mac_cua:click:foreground"], asked
        # A denial sends nothing.
        sent.clear()
        sys.modules["tools.approval"]._run_approval_gate = lambda **k: {"approved": False, "message": "no"}
        assert json.loads(h({"action": "type", "text": "a"}, session_id="s"))["error"] == "no" and sent == []

    known, _ = _with_fake_hermes(check)
    assert len(known) == 14


def _asked_for(fn):
    """[(rule_key, card)] the plugin asks for while fn() runs; approvals granted, nothing sent."""
    asked, names = [], ("_approve", "_ssh", "_ssh_raw", "_reachable", "_guard_command")
    saved = {n: getattr(m, n) for n in names}
    m._approve = lambda tool, key, reason, cmd="", c="", **_: asked.append((key, reason + cmd + ("\n" + c if c else "")))
    m._ssh, m._ssh_raw = (lambda *a, **k: (0, "", "")), (lambda *a, **k: (0, b"", ""))
    m._reachable, m._guard_command = (lambda: True), (lambda c: None)
    try:
        fn()
    finally:
        for n, v in saved.items():
            setattr(m, n, v)
    return asked


def test_other_spellings_of_protected_paths_ask_every_time():
    # macOS opens all of these as .git / .config/gh / .ssh; 0.5.3 let a session grant cover them.
    configure(**GOOD)
    for path in ("~/Code/r/.git/hooks/pre-commit", "~/Code/r/.GIT/hooks/pre-commit", "~/Code/r/.g\u200cit/config"):
        [(key, card)] = _asked_for(lambda: m.mac_file({"action": "write", "path": path, "content": "x"}))
        assert ":once:" in key and ".git" in card, (path, key)
    for path in ("~/.con\ufb01g/gh/hosts.yml", "~/.\u017fsh/id", "~/.SSH/id", "/.vol/1/2", "/.nofollow/etc/x"):
        [(key, _)] = _asked_for(lambda: m.mac_file({"action": "read", "path": path}))
        assert ":once:" in key, (path, key)
        [(key, _)] = _asked_for(lambda: m.mac_shell({"command": "ls", "cwd": path}))
        assert ":once:" in key, (path, key)
    for path, want in (("~/Code/r/.github/x.yml", "mac_file:write"), ("~/Code/caf\u00e9/a.py", "mac_file:write")):
        assert _asked_for(lambda: m.mac_file({"action": "write", "path": path, "content": "x"}))[0][0] == want, path


def test_path_resolver_script():
    # The script that runs on the Mac, on this machine's filesystem: links followed, missing tail kept, one line out.
    import subprocess as sp
    root = os.path.realpath(tempfile.mkdtemp(prefix="rh-real-"))
    os.makedirs(f"{root}/a/.ssh")
    os.symlink("a/.ssh", f"{root}/lnk")
    os.symlink("a/none/x", f"{root}/dangling")
    for path, want in (("lnk/id", "a/.ssh/id"), ("dangling", "a/none/x"), ("a", "a"), ("a/x\ny", None)):
        out = sp.Popen([sys.executable, "-I", "-c", m._REALPATH_PY, f"{root}/{path}"],
                       stdout=sp.PIPE).communicate()[0].decode()
        assert out == (f"{root}/{want}\n" if want else "\n"), (path, out)


def test_job_input_approval_says_whether_enter_is_pressed():
    configure(**GOOD)
    send = lambda **kw: _asked_for(lambda: m.mac_process({"action": "send", "name": "a", "input": "make x", **kw}))[0]
    (typed, card1), (ran, card2) = send(enter=False), send()
    assert typed != ran and "without Enter" in card1 and "then press Enter" in card2, (card1, card2)
    assert send(enter=True)[0] == ran
    assert "acts as Enter" in send(input="make x\n", enter=False)[1] and "acts as Enter" not in card1
    sent, real = [], m._ssh
    try:
        for text in ("SELECT 1;", "a;b"):
            _asked_for(lambda: (setattr(m, "_ssh", lambda c, **k: sent.append(c) or (0, "", "")),
                                m.mac_process({"action": "send", "name": "a", "input": text})))
    finally:
        m._ssh = real
    assert "'SELECT 1\\;'" in sent[0] and "'a;b'" in sent[1], sent


def test_screen_approval_matches_what_is_sent():
    cu = _load("_rh_offline_cu_cards", "mac_cu.py")
    ask = lambda **a: (lambda k, d, t: (k, d + t))(*cu._approval("set_value", "set_value", a, "", "per_command"))
    assert len({ask(value=v, element=1)[0] for v in ("", 0, False)}) == 3
    assert ask(value="x", element=1)[0] != ask(value="x", element=2)[0]
    assert ask(value=0, element=4)[1] == 'On the Mac: set_value on element 4 (background):\n0'

    def check(cu, asked, sent):
        seen = []
        sys.modules["tools.computer_use.tool"]._summarize_action = lambda action, args: seen.append(args) or action
        h = cu.make_handler(lambda: Path(os.environ["HERMES_HOME"]))
        drag = {"action": "drag", "from_coordinate": [1, 2], "to_coordinate": [3, 4]}
        h({**drag, "path": [[0, 0], [9, 9]]}, session_id="s")
        assert seen == [drag] and sent == ["drag"], seen
        asked.clear()
        assert "from_coordinate" in json.loads(h({"action": "drag", "from_element": 1, "to_element": 2}))["error"]
        assert asked == [] and sent == ["drag"]

    _with_fake_hermes(check)


def _fake_gate(run, callback=None, redact=lambda t, force=False: t):
    """run(calls) with stand-ins for Hermes's gate; calls collects what the gate is given."""
    calls = []
    approval, red, pkg, agent = (types.ModuleType(n) for n in ("tools.approval", "agent.redact", "tools", "agent"))
    approval._resolve_cli_approval_callback = lambda cb=None: callback
    approval._run_approval_gate = lambda **k: calls.append(k) or {"approved": True}
    red.sanitize_command_for_display, red.redact_approval_display = (lambda t: t), redact
    pkg.__path__, pkg.approval, agent.__path__, agent.redact = [], approval, [], red
    fakes = {"tools": pkg, "tools.approval": approval, "agent": agent, "agent.redact": red}
    saved = {k: sys.modules.get(k) for k in fakes}
    sys.modules.update(fakes)
    try:
        run(calls, approval)
    finally:
        for k, v in saved.items():
            sys.modules.pop(k, None) if v is None else sys.modules.__setitem__(k, v)


def test_approval_text_goes_in_the_field_hermes_never_cuts():
    # Hermes cuts a card's reason at 300-500 characters without saying so; its command field is shown whole or Deny-only.
    def run(calls, approval):
        for text in ("Run on Mac: ls", "git status\n" * 60 + "mv ~/Documents/taxes ~/.Trash/"):
            assert m._approve("mac_shell", "k", text) is None
            k = calls.pop()
            assert k["display_target"] == text and k["pattern_key"] == "plugin_rule:k" and k["fail_closed_when_no_human"]
            assert all("another route" in k[f"{w}_message"] for w in ("no_human_block", "cron_deny", "single_query_deny", "unattended_deny"))
        del approval._run_approval_gate
        assert m._approve("mac_shell", "k", "ls") is not None  # a changed Hermes refuses, never runs unasked

    _fake_gate(run)


def test_masked_text_is_announced_or_refused():
    # Whatever Hermes masks, only words that can be nothing but data are accepted.
    def run(calls, _approval):
        def hides(text, *secrets, content="", shell=True):
            red = sys.modules["agent.redact"]
            red.redact_approval_display = lambda t, force=False: _mask(t, secrets)
            res = m._gate.ask("mac_shell", "k", "Run on Mac: ", text, content, shell=shell)
            return calls.pop() if res["approved"] else None

        def _mask(t, secrets):
            for s in secrets:
                t = t.replace(s, "***")
            return t

        for text, *secrets in (
            ("exec -a --token rm -rf x", "rm"), ("exec -a --token 'r''m' -rf x", "'r''m'"), ("exec sk-now", "sk-now"), ("sk-now", "sk-now"),
            ("PASS='rm$IFS-rf$IFS~' && eval $PASS", "rm$IFS-rf$IFS~"), ("TOKEN=`x` y", "`x`"), ("TOKEN=$(/tmp/x) y", "/tmp/x"),
            ("LOGIN=a;{rm,-rf,x} y", "a;{rm,-rf,x}"), ("TOKEN={rm,x} y", "{rm,x}"), ("TOKEN=x\\ny", "x\\ny"), ("a 'b c d' e", "b c"),
            ("x\nrm y", "\nrm"), ("PASS= rm x", "rm"), ("PASS=\nrm x", "rm"), ("TOKEN=a\u00a0b", "a\u00a0b"),
            ("TOKEN=a' b 'rm x", "a'"), ("exec -a \"password\": \"rm\" x", "rm"), ("TOKEN=a&&rm x", "a&&rm"),
            ("sh -c '{ exec -a \"password\": \"rm\", }'", "rm"), ("echo <KEY> ; mv x y ; echo </KEY>", "<KEY> ; mv x y ; echo </KEY>"),
            ("mkdir -p Key:; Key:/../../bin/touch x", "/../../bin/touch"), ("mkdir a-b=; a-b=/../bin/sh x", "/../bin/sh"),
            ("\"Key:/../bin/sh\" x", "/../bin/sh"), ("postgres://u:/../../evil@x y", "/../../evil"), ("https://u:/../evil@x/bin/sh y", "/../evil"),
            ("A=' 'X-Key: ./evil' '", "./evil"), ("curl A=' 'X-Key: ./evil' '", "./evil"), ("A=' '[\n{\n\"x\":\n\"./evil\"}\n]' '", "./evil"),
            ("PATH=.:$PATH; \"evil\":\"x\" y", "evil"), ("nice 'X-Key: evil'", "evil"), ("curl x; 'X-Key: ./evil'", "./evil"),
            ("sudo A=/bin/sh x", "/bin/sh", "A="), ("curl \"$(x)\" -H 'X-Key: a b'", "a b"),
            ("curl 'X-Key: a';evil", "a';evil", "a'"), ("echo '{\"k\":a;evil}' | " "sh", "a;evil"), ("echo '{ \"evil\"; }' | " "sh", "evil"),
            ("X=/../bin/sh; a-b=$X y", "$X"), ("TOKEN=x&PATH=. ls", "x&PATH=."), ("' 'https://x/?token=a&PATH=. ls' '", "a&PATH=."),
            ("nohup \\\n A=/bin/sh x", "/bin/sh"), ("curl x \"$(y)\" 'X-Key: a/b'", "a/b"), ("sh <<E\nA=/bin/sh x\nE", "/bin/sh"),
            ("\"# K=a/../evil '\" x", "a/../evil"), ("x\"\nKey: /../evil \"", "/../evil"), ("token: rm x", "rm"), ("perl -e '@API_TOKEN=qx-evil-;'", "qx-evil-"), ("perl -e 'x; API_TOKEN=qx:evil+x: ;'", "qx:evil+x:"),
            ("perl -e API_TOKEN=qx-evil-", "evil"), ("ruby -e 'API_TOKEN=%x-evil- ;'", "%x-evil-"), ("git -c alias.password=evil password", "evil"),
            ("GIT_CONFIG_KEY_0=evil git", "evil"), ("x GIT_CONFIG_KEY_0=evil", "evil"), ("gh --token=a-b", "a-b"), ("perl -e 'a://u:qx-evil-@h/p'", "qx-evil-"),
            ("RESTIC_PASSWORD_COMMAND=/bin/x restic", "/bin/x"), ("git -c credential.helper=x y", "x y", "x"),
            ("git -c credential.helper=evil y", "evil"), ("PASSWORD_FILE=evil y", "evil"), ("SUDO_ASKPASS=evil y", "evil"),
            ("curl -u bob:abc x", "abc"), ("+1555;evil;1234 x", "5;evil;1"), ("wget --use-askpass 'X-Key: a/b' x", "a/b"), ("curl -o 'X-Key: a/b' x", "a/b"),
            ("curl -K 'X-Key: ab' x", "ab"), ("curl 'X-Key: ab' x", "ab"), ("x -H 'X-Key: ab' x", "ab"), ("curl; -H 'X-Key: ab'", "ab"), ("nohup >| curl 'X-Key: a/b' x", "a/b"), ("nohup >| A=/b/sh x", "/b/sh"),
            ("echo '[ 1 ]; exec -a \"k\": \"/bin/x\" y' | " "sh", "/bin/x"), ("curl '[ 1 ]; exec -a \"k\": \"/bin/x\" y' | " "sh", "/bin/x"),
            ("echo 'X-Key: ab'", "ab"), ("curl -d '{\"k\": \"a\"}';evil", "a\"}';evil"), ("curl -H 'X-Key: a';evil", "a';evil"), ("TOKEN=x!!:$:Q", "x!!:$:Q"), ("TOKEN=x!! y", "x!!"), ("nohup \"${x:-\";A=/b/sh\"}\"", "/b/sh"),
            (": 'x '&TOKEN=a&PATH=. '; ls", "a&PATH=."), ("exec -a \"Token: rm x", "rm"), ("x\nsk-now:x y", "sk-now"), ("x\nsk-now=x y", "sk-now=x"), ("ftp://x/y z", "ftp:"),
            ("'T=$(x):b' y", "$(x)"), ("\"T=`x`:b\" y", "`x`"), ("exec -a \\\ntoken: rm x", "rm"),
            ("exec -a " + "x" * 199 + " token: rm x", "rm"), ("exec -a " + "x" * 400 + "\ttoken: rm x", "rm")):
            assert hides(text, *secrets) is None, text
        for n, text, *secrets in (
            (1, "TOKEN=abc123 make", "abc123"), (2, "API_KEY=a1 DB_PASSWORD2=b2 make", "a1", "b2"), (1, "echo 'TOKEN=abc' >> .env", "abc'"),
            (1, "TOKEN=$T make", "$T"), (1, "export TOKEN=\"${T}\"; make", "${T}"), (1, "export TOKEN=abc; make", "abc;", "abc"), (1, "gh --token=abc x", "abc"), (1, "KEY=a/b/c= make", "a/b/c="), (1, "export KEY=a/b; make", "a/b"),
            (1, "curl -H 'X-Key: a/b' x", "a/b"), (1, "x && curl -H \"Authorization: Bearer $T\" x", "$T"), (1, "API_KEY=sk-a.b/c+d= make", "sk-a.b/c+d="), (1, "DATABASE_URL=postgres://u:a-b@h/d make", "a-b"), (1, "x '+15551234567', y", "5123"), (1, "echo Call +15551234567.", "5123"),
            (1, "curl 'https://x/?a=1&token=abc&b=2'", "abc"), (1, "git clone https://u:abc@x/y.git", "abc"), (1, "PASS=$((PASS+1)); x", "$((PASS+1))"),
            (1, "curl -H \"Authorization: Bearer abc\" x", "abc"), (1, "curl -d '{\"u\":\"bob\",\"password\":\"abc\"}' x", "abc"),
            (1, "curl -d '{\"u\": \"bob\", \"password\": \"a/b!\"}' x", "a/b!"), (1, "curl 'https://x/?a=1&TOKEN=abc'; x", "abc")):
            keys = set()
            for _ in range(2):
                k = hides(text, *secrets)
                assert k and f"{n} hidden value" in k["description"] and "***" in k["display_target"], text
                keys.add(k["pattern_key"])
            assert len(keys) == 2 and all(":once:" in x for x in keys)
        for text, secret in (("TOKEN=a/b x", "a/b"), ("curl 'X-Key: a' x", "a'"), ("TOKEN=$X x", "$X")):  # typed text, file content
            assert hides(text, secret, shell=False) is None, text
        assert hides("TOKEN=abc x", "abc", shell=False)
        k = hides("Write /tmp/x", "abc d", content="see abc d")  # plain file content: announced only
        assert "parts of the content" in k["description"] and k["display_target"].endswith("see ***")
        assert hides("Write /tmp/sk-now", "sk-now", content="x") is None

        red = sys.modules["agent.redact"]  # the forced second pass of chat cards counts too
        red.redact_approval_display = lambda t, force=False: t.replace("`x`", "***") if force else t
        assert not m._gate.ask("mac_shell", "k", "Run: ", "LOGIN=`x` y")["approved"]
        red.redact_approval_display = lambda t, force=False: t + "*"  # never settles
        assert not m._gate.ask("mac_shell", "k", "ls")["approved"] and not calls

    _fake_gate(run)


def test_cli_prints_text_its_panel_may_cut():
    printed = []

    class Cli:
        _approval_choices = None

        def panel(self, command, description, *, allow_permanent=True):
            return f"asked {len(printed)}"

    cli = types.ModuleType("cli")
    cli._cprint = printed.append
    saved, sys.modules["cli"] = sys.modules.get("cli"), cli
    try:
        def run(calls, _approval):
            m._gate.ask("mac_shell", "k", "x")
            show = calls.pop()["approval_callback"]
            assert show("a\nb", "d", allow_permanent=False) == "asked 1" and "a\nb" in printed[0]
            show("\u4e00" * 40, "d")
            assert len(printed) == 2
        _fake_gate(run, callback=Cli().panel)
        _fake_gate(lambda calls, _a: (m._gate.ask("mac_shell", "k", "x"), calls[0]["approval_callback"] is None or 1 / 0),
                   callback=lambda c, d: "once")  # an editor's callback shares stdout with a protocol: never print
    finally:
        sys.modules.pop("cli", None) if saved is None else sys.modules.__setitem__("cli", saved)


def test_lost_link_is_reported_as_unknown():
    class Base:
        _TRANSPORT_REPLAY_SAFE_TOOLS = frozenset({"list_windows"})
        _tool_schemas = {}

        def __init__(self, *_a):
            pass

        @staticmethod
        def _is_closed_session_error(exc):
            return isinstance(exc, EOFError)

        def call_tool(self, name, args, timeout=30.0):
            if args.get("result"):
                return args["result"]
            try:
                raise args["first"]
            except Exception:
                raise RuntimeError("reconnect failed")

    MCPError = type("MCPError", (Exception,), {})
    backend, session = types.ModuleType("tools.computer_use.cua_backend"), types.ModuleType("tools.computer_use.cua_backend_session")
    unknown = lambda name, exc, code: {"structuredContent": {"code": code}}
    session.__dict__.update(_CuaDriverSession=Base, _cli_result=None, _cli_run_json=None, _outcome_unknown=unknown)
    pkg, sub = types.ModuleType("tools"), types.ModuleType("tools.computer_use")
    pkg.__path__, sub.__path__, pkg.computer_use, sub.cua_backend, sub.cua_backend_session = [], [], sub, backend, session
    fakes = {"tools": pkg, "tools.computer_use": sub, backend.__name__: backend, session.__name__: session}
    saved = {k: sys.modules.get(k) for k in fakes}
    sys.modules.update(fakes)
    try:
        s = _load("_rh_offline_rb_link", "remote_backend.py")._build_session_cls()(None, {})
        assert s._is_closed_session_error(MCPError("Connection closed")) and not s._is_closed_session_error(MCPError("x"))
        want = {"code": "transport_outcome_unknown", "effect": "unverifiable"}
        assert s.call_tool("click", {"first": MCPError("Connection closed")})["structuredContent"] == want
        late = s.call_tool("click", {"result": unknown("click", None, "timeout_outcome_unknown")})["structuredContent"]
        assert late["effect"] == "unverifiable"
        for name, first in (("list_windows", MCPError("Connection closed")), ("click", ValueError("bad"))):
            try:
                s.call_tool(name, {"first": first})
            except RuntimeError:
                continue
            raise AssertionError(name)
    finally:
        for k, v in saved.items():
            sys.modules.pop(k, None) if v is None else sys.modules.__setitem__(k, v)


def test_job_folder_never_reaches_tmux_and_jobs_have_their_own_grant():
    configure(**GOOD)
    ran, real = [], m._ssh
    cwd = "~/Code/#(touch pwned)"
    m._reachable_saved, m._reachable = m._reachable, lambda: True
    approve, guard = m._approve, m._guard_command
    m._approve, m._guard_command = (lambda *a, **k: None), (lambda c: None)
    m._ssh = lambda c, **k: ran.append(c) or (0, "/Users/u/Code/x\n", "")
    try:
        m.mac_process({"action": "start", "name": "a", "command": "ls", "cwd": cwd})
    finally:
        m._ssh, m._approve, m._guard_command, m._reachable = real, approve, guard, m._reachable_saved
    start = next(c for c in ran if "new-session" in c)
    assert " -c " not in start.split("new-session", 1)[1].split("zsh", 1)[0], start
    keys = [_asked_for(lambda: m.mac_shell({"command": "pnpm dev"}))[-1]]
    keys += [_asked_for(lambda: m.mac_process({"action": "start", "name": n, "command": "pnpm dev"}))[-1] for n in "ab"]
    assert len({k for k, _ in keys}) == 3 and "background job b" in keys[2][1], keys


def test_single_use_write_prompts_show_the_content():
    configure(**GOOD)
    write = lambda path, text: _asked_for(lambda: m.mac_file({"action": "write", "path": path, "content": text}))
    assert "evil-line" in write("~/.zshrc", "x\n" * 900 + "evil-line")[0][1]
    assert write("~/.zshrc", "x" * 30_000) == []  # can't be reviewed: refused without asking
    card = write("~/notes.txt", "x" * 30_000)[0][1]
    assert "of 30000 characters shown" in card
    assert "of 30000 characters shown" in write("/private/tmp/report.csv", "x" * 30_000)[0][1]
    assert write("/private/tmp/r/.git/hooks/x", "x" * 30_000) == write("/private/tmp/.ssh/x", "x" * 30_000) == []
    assert "secret-text" not in write("~/Code/a.py", "secret-text")[0][1]


def test_pointer_grants_separate_buttons_and_held_keys():
    cu = _load("_rh_offline_cu_pointer", "mac_cu.py")
    ask = lambda scope, **a: (lambda k, d, t: (k, d + t))(*cu._approval(scope, scope, a, "", "per_command"))
    plain = ask("click", element=5)
    held = ask("click", element=5, modifiers=["shift", "cmd"])
    assert plain[0] == "mac_cua:click:background" and held[0] != plain[0] and "cmd+shift" in held[1], held
    assert ask("drag", button="right")[0] != ask("drag")[0]
    assert "#7" in ask("scroll", element=7)[1]

    def check(cu, asked, sent):
        h = cu.make_handler(lambda: Path(os.environ["HERMES_HOME"]))
        h({"action": "click", "element": 1, "button": "right"}, session_id="s")
        assert sent == ["right_click"] and asked == ["mac_cua:right_click:background"], (sent, asked)
        for button in ("RIGHT", " Middle "):
            h({"action": "click", "element": 1, "button": button}, session_id="s")
        assert sent[1:] == ["right_click", "middle_click"] and "mac_cua:click:background" not in asked, (sent, asked)
        for bad in ({"button": "side"}, {"delivery_mode": "FOREGROUND"}):
            assert "nothing was sent" in h({"action": "click", "element": 1, **bad}, session_id="s")
        assert '"ok": true' in h({"action": "wait", "seconds": 0}, session_id="s") and len(sent) == 3

    _with_fake_hermes(check)


if __name__ == "__main__":
    tests = [(k, v) for k, v in sorted(globals().items()) if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        fn()
        print("ok  ", name)
    print(f"ALL OK ({len(tests)} tests)")
