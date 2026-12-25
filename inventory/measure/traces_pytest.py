"""
A pytest plugin for traces.py: runs only the cases it names, traced, and
keeps the standard error of every program each case runs.

The tests/http harness writes each run's standard error over the last
(`CurlClient._run`, `LocalClient.run`), so each is copied out as it ends,
into `$TRACES_KEEP/<case>/<seq>.<phase>.<program>.err`. Only the `call`
phase's runs are the case's own: a fixture of a wider scope runs in the
setup of whichever case comes first on its worker, which differs from run
to run. Nor are a server's own requests to itself, made to learn that it is
up or down (`wait_live`, `wait_dead`): a case restarts the server or not by
what the one before it on its worker left. A client given an environment of its own (`run_env`) gets
`CURL_DEBUG` added, as `LocalClient` already passes it on: otherwise its
case would run untraced on both legs and compare equal.

Loaded with `-p traces_pytest`, this directory on PYTHONPATH; xdist loads it
in every worker.
"""

import functools
import importlib
import json
import os
import pkgutil
import re
import shutil

import pytest

KEEP = os.environ.get("TRACES_KEEP")
_state = {"dir": None, "seq": 0, "phase": None, "patched": False,
          "asking": 0}


def case_name(item):
    """Return the case as suite.parse_pytest names it: `module::name[x]`."""
    return f"{item.module.__name__.split('.')[-1]}::{item.name}"


def case_dir(case):
    """Return the directory under KEEP a case's runs are kept in."""
    return os.path.join(KEEP, re.sub(r"[^\w.\[\]=,+-]", "_", case))


def pytest_collection_modifyitems(config, items):
    if not KEEP:
        return
    with open(os.environ["TRACES_CASES"]) as f:
        wanted = set(json.load(f))
    keep = [i for i in items if case_name(i) in wanted]
    config.hook.pytest_deselected(
        items=[i for i in items if case_name(i) not in wanted])
    items[:] = keep


def keep(path, program):
    """
    Copy the standard error a program run wrote, if a case is running and
    the run is not a server's own.
    """
    if _state["dir"] is None or _state["asking"]:
        return
    _state["seq"] += 1
    os.makedirs(_state["dir"], exist_ok=True)
    name = f"{_state['seq']:03d}.{_state['phase']}.{program}.err"
    dst = os.path.join(_state["dir"], name)
    if os.path.exists(path):
        shutil.copyfile(path, dst)
    else:
        with open(dst + ".missing", "w"):
            pass


def with_debug(env):
    """`env` with CURL_DEBUG as the process has it, if `env` is given."""
    if env is None or "CURL_DEBUG" in env or "CURL_DEBUG" not in os.environ:
        return env
    return {**env, "CURL_DEBUG": os.environ["CURL_DEBUG"]}


def asking(wait):
    """`wait`, a server's, its runs told from the case's."""
    @functools.wraps(wait)
    def wrapped(self, *args, **kwargs):
        _state["asking"] += 1
        try:
            return wait(self, *args, **kwargs)
        finally:
            _state["asking"] -= 1
    return wrapped


def patch_servers():
    """Wrap what each server of the harness asks itself with."""
    import testenv

    for found in pkgutil.iter_modules(testenv.__path__):
        module = importlib.import_module(f"testenv.{found.name}")
        for cls in vars(module).values():
            if not isinstance(cls, type) or cls.__module__ != module.__name__:
                continue
            for name in ("wait_live", "wait_dead", "wait_for_state"):
                if name in vars(cls):
                    setattr(cls, name, asking(vars(cls)[name]))


def patch():
    """Wrap the harness's two ways of running a program, once."""
    if _state["patched"]:
        return
    _state["patched"] = True
    from testenv import client, curl

    patch_servers()

    run_curl = curl.CurlClient._run

    def _run(self, *args, **kwargs):
        self._run_env = with_debug(self._run_env)
        try:
            return run_curl(self, *args, **kwargs)
        finally:
            keep(self._stderrfile, "curl")

    curl.CurlClient._run = _run

    run_client = client.LocalClient.run

    def run(self, *args, **kwargs):
        self._run_env = with_debug(self._run_env)
        try:
            return run_client(self, *args, **kwargs)
        finally:
            keep(self._stderrfile, re.sub(r"\W", "_", self.name))

    client.LocalClient.run = run


@pytest.hookimpl(hookwrapper=True)
def pytest_runtest_protocol(item, nextitem):
    if KEEP:
        patch()
        case = case_name(item)
        _state["dir"], _state["seq"] = case_dir(case), 0
        os.makedirs(_state["dir"], exist_ok=True)
        with open(os.path.join(_state["dir"], "case"), "w") as f:
            f.write(case + "\n")
    yield
    _state["dir"] = None


def _phase(name):
    @pytest.hookimpl(hookwrapper=True)
    def hook(item):
        _state["phase"] = name
        yield
        _state["phase"] = None
    return hook


pytest_runtest_setup = _phase("setup")
pytest_runtest_call = _phase("call")
pytest_runtest_teardown = _phase("teardown")
