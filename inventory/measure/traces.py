#!/usr/bin/env python3
"""
Compare what the C build and the Rust build trace, case by case.

Runs every runtests.pl case and every tests/http pytest case that passes on
both the C build and the Rust build (the score's `passes`, read from
build/rust/score/score.json) with `CURL_DEBUG=all`, which a debug build of
either library takes as `--trace-config all` for every handle it makes,
the multi's internal handle among them. It keeps what each case traced:
for runtests.pl the tool's `--trace-ascii` file and the case's standard
error (a hook runtests.pl loads with `-L` copies them before the next case
clears the runner's log directory); for pytest the standard error of every
program a case runs (`traces_pytest.py`, a plugin loaded with `-p`).

Three legs run, one after the other, each in a tree of its own under
build/traces (the C build is never run in place): `c`, `rust` (laid out
as score.py lays out build/rust) and `c-again`, the C build a second time.
Each kept file is masked (the times, ports, descriptors and lines below),
filtered by the allowlist, and compared:

- a file the two C runs agree on is compared with the Rust one line by
  line, in order;
- a file the two C runs do not agree on is unstable: its Rust lines are
  compared by shape (digits as N) with the lines of either C run, and a
  shape one side has that the other lacks is a difference.

A difference fails unless an entry of the tracked allowlist,
traces-allow.json beside this script, names it. Each entry names the
DIVERGENCE.md section it rests on, or is `owner-pending` with its reason;
an entry whose section is gone, or which matched nothing in a full run,
fails too. An entry of a category the allowlist switches off is not
applied: `debug-build`, the lines only a debug build traces, is off until
the owner rules that those lines are not contract, and its lines are
compared meanwhile.

As a positive control every comparison is run again with one line of a
Rust trace changed before masking, once through each of the two paths
above, and must report it.

  traces.py                     run the three legs, then compare
  traces.py --compare           compare the stored runs again
  traces.py --cases 1 1500 'test_01_basic::*'   a few cases only

Results go to build/traces/report.json and report.txt; the masked files
beside each kept one (`.m`), and a unified diff per differing file
(`.diff`), for reading.
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import difflib
import fnmatch
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "gen"))
import baseline
import common
import score
import suite
from common import ROOT, check

MEASURE = pathlib.Path(__file__).resolve().parent
ALLOW = MEASURE / "traces-allow.json"
OUT = ROOT / "build" / "traces"
LEGS = ("c", "rust", "c-again")
RUNTESTS_ARGS = ["-a", "-n", "-j8"]
PYTEST_ARGS = ["-n", "auto", "-p", "no:cacheprovider", "-p", "traces_pytest"]

# Loaded by runtests.pl with -L: copies a case's trace and standard error
# before the case is checked, as the runner clears its log directory at
# the start of its next case.
KEEP_PL = r"""
use strict;
use warnings;
use File::Copy qw(copy);
no warnings 'redefine';
my $check = \&main::singletest_check;
*main::singletest_check = sub {
    my ($runnerid, $testnum) = @_;
    my $logdir = main::getrunnerlogdir($runnerid);
    my $dest = "$ENV{TRACES_KEEP}/$testnum";
    mkdir $dest unless -d $dest;
    for my $f ("trace$testnum", "stderr$testnum") {
        if(-e "$logdir/$f") {
            copy("$logdir/$f", "$dest/$f") or die "copy $logdir/$f: $!";
        }
    }
    return $check->(@_);
};
1;
"""

# `--trace-time`'s stamp, at the start of each line.
STAMP = re.compile(r"^\d\d:\d\d:\d\d\.\d{6} ")
# A trace line with its transfer and connection ids: `* [0-1] `.
IDS = r"\[[\dx]+-[\dx]+\] "
# The progress meter, which C and the tool write to standard error between
# trace lines, glued to the next one by its carriage returns.
GLUED = re.compile(r"(?<=[\d ])(?=\* " + IDS + ")")
PROGRESS = re.compile(r"^\s*(% Total|Dload|#+\s+[\d.]+%|"
                      r"[\d.]+[kMGTP]?(\s+[-\d.:]+[kMGTP]?){5,}\s*$)")
# What varies from run to run on either leg, replaced. The ports and
# descriptors a run is given; durations and the timer values made of
# them (timer_trace.rs's `added Nus`); the multi's internal timeout;
# addresses; the dates a server stamps.
SUBS = [
    (re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|localhost|\]|"
                r"[a-z0-9-]+(?:\.[a-z0-9-]+)+):\d{2,5}\b", re.IGNORECASE), r"\1:PORT"),
    (re.compile(r"\bport \d+"), "port PORT"),
    (re.compile(r"\b_\d+\._https\b"), "_PORT._https"),
    (re.compile(re.escape(str(ROOT)) + "/"), "ROOT/"),
    (re.compile(r"/gen/gw\d+/"), "/gen/gwN/"),
    (re.compile(r"\b(fd|sockfd|socket)([= ])-?\d+"), r"\1\2N"),
    (re.compile(r"\b\d+(\.\d+)? ?(us|µs|ms)\b"), r"N\2"),
    (re.compile(r"\btinternal=\d+"), "tinternal=N"),
    (re.compile(r"\b0x[0-9a-f]{6,}\b"), "0xP"),
    (re.compile(r"\b(date|last-modified|etag|expires|age): .*$", re.IGNORECASE),
     r"\1: X"),
]
# Lines left out whole, as the expected sequences of the Rust trace tests
# leave them out (https_trace.rs, h3_trace.rs, multi_trace.rs): the multi's
# pollsets and waits, the progress times, and the timers' expiries.
DROPS = ["] pollset[", "] multi_wait(", "[PGRS-", "expires in",
         "gives multi timeout"]
# A line of a component's trace: what makes a file a trace.
COMPONENT = re.compile(r"(^|\] )\[[A-Z][A-Z0-9/_-]+\] ")


def normalize(raw):
    """Return the lines of a kept file as written, the stamps removed."""
    text = raw.decode("utf-8", "replace").replace("\r\n", "\n")
    text = GLUED.sub("\n", text.replace("\r", "\n"))
    out = []
    for line in text.split("\n"):
        line = STAMP.sub("", line).rstrip()
        if line and not PROGRESS.match(line):
            out.append(line)
    return out


def mask(line):
    """Return the line with what varies replaced, or None to drop it."""
    if any(d in line for d in DROPS):
        return None
    for pattern, repl in SUBS:
        line = pattern.sub(repl, line)
    return line


def shape(line):
    """Return what a line says, its numbers aside."""
    return re.sub(r"\d+", "N", line)


@dataclasses.dataclass
class Entry:
    """An allowlist entry: lines one side traces and the other need not."""

    id: str
    side: str
    patterns: list
    strips: list
    cases: list
    why: str
    category: str | None
    hits: int = 0

    def applies(self, leg, case):
        return ((self.side == "both" or leg.startswith(self.side))
                and (not self.cases
                     or any(fnmatch.fnmatchcase(case, c) for c in self.cases)))

    def matches(self, line):
        return any(p.search(line) for p in self.patterns)

    def stripped(self, line):
        """Return the line with what the entry strips from it removed."""
        for p in self.strips:
            line = p.sub("", line)
        return line


def divergence_sections():
    text = (ROOT / "DIVERGENCE.md").read_text()
    return set(re.findall(r"^#+ (.+?)\s*$", text, re.MULTILINE))


def debugf_patterns():
    """
    Return a pattern for each line a `DEBUGF(infof(...))` of the C library
    traces, from its format string: the lines only a debug build traces.
    """
    pats = []
    for path in sorted((ROOT / "lib").rglob("*.[ch]")):
        text = path.read_text(errors="replace")
        for m in re.finditer(r"DEBUGF\(\s*infof\(\s*\w+\s*,\s*((?:\"(?:[^\"\\]|"
                             r"\\.)*\"\s*(?:\w+\s*)?)+)", text):
            parts = re.findall(r"\"((?:[^\"\\]|\\.)*)\"|(\b[A-Z_]+\b)",
                               m.group(1))
            fmt = "".join(lit or "%d" for lit, _ in parts)
            fmt = bytes(fmt, "utf-8").decode("unicode_escape")
            pieces = re.split(r"%[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?"
                              r"(?:hh|h|ll|l|z|j|t|L)?[diouxXcspfg%]", fmt)
            body = ".*?".join(re.escape(p) for p in pieces)
            if len(body) > 8:
                pats.append(re.compile(r"^(\* )?(" + IDS + r")?" + body))
    check(len(pats) > 50, f"found {len(pats)} DEBUGF lines in lib/, expected"
          " more than 50")
    return pats


def load_allowlist(path=ALLOW, allow=()):
    """Return the allowlist's entries to apply, each checked, and categories."""
    data = json.loads(path.read_text())
    sections = divergence_sections()
    categories = data["categories"]
    for cat in allow:
        check(cat in categories, f"no category {cat} in {path}")
        categories[cat] = {**categories[cat], "allowed": True,
                           "why": categories[cat]["why"] + " (allowed by"
                           " --allow for this run)"}
    entries = []
    for e in data["entries"]:
        check(e["side"] in ("c", "rust", "both"),
              f"allowlist entry {e['id']}: side {e['side']}")
        div, pending = e.get("divergence"), e.get("owner-pending")
        check((div is None) != (pending is None),
              f"allowlist entry {e['id']} names neither a DIVERGENCE.md "
              "section nor owner-pending, or both")
        check(div is None or div in sections,
              f"allowlist entry {e['id']}: DIVERGENCE.md has no section "
              f"'{div}'")
        cat = e.get("category")
        check(cat is None or cat in categories,
              f"allowlist entry {e['id']}: no category {cat}")
        pats = [re.compile(p) for p in e.get("match", [])]
        strips = [re.compile(p) for p in e.get("strip", [])]
        if cat is not None and not categories[cat]["allowed"]:
            continue
        if e.get("generate") == "c-debugf":
            pats += debugf_patterns()
        check(pats or strips, f"allowlist entry {e['id']} matches nothing")
        entries.append(Entry(e["id"], e["side"], pats, strips,
                             e.get("cases", []),
                             div or f"owner-pending: {pending}", cat))
    return entries, categories


def c_tree(c_build, dst):
    """Lay out `dst` as a tree of the C build, its own log and state."""
    if dst.exists():
        shutil.rmtree(dst)
    score.overlay(c_build, c_build, dst,
                  {"baseline", "pytest-venv", "tests/log", "tests/.cache",
                   "tests/second-hsts.txt"})
    for lib in (c_build / "lib").iterdir():
        if re.match(r"^libcurl.*\.so", lib.name):
            (dst / "lib" / lib.name).symlink_to(lib)
    return {**os.environ, **baseline.REFERENCE.suite_env,
            "LD_LIBRARY_PATH": str(dst / "lib")}


def rust_tree(c_build, dst):
    """Lay out `dst` as score.py lays out build/rust, over `c_build`."""
    oracle = dataclasses.replace(baseline.REFERENCE, build=c_build)
    leg = dataclasses.replace(score.RUST, oracle=oracle, build=dst)
    score.assemble(leg, "rust", "rust")
    score.check_loading(leg, "rust")
    return score.environment(leg)


def run_runtests(tree, env, tests, dest):
    """Run `tests` in `tree`, keeping each one's trace under `dest`."""
    keep = dest / "runtests"
    keep.mkdir(parents=True)
    hook = dest / "keep.pl"
    hook.write_text(KEEP_PL)
    env = {**env, "CURL_DEBUG": "all", "TRACES_KEEP": str(keep)}
    with (dest / "runtests.log").open("w") as log:
        subprocess.run(["perl", str(ROOT / "tests/runtests.pl"),
                        *RUNTESTS_ARGS, "-L", str(hook), *map(str, tests)],
                       cwd=tree / "tests", env=env, stdout=log,
                       stderr=subprocess.STDOUT, check=False)
    log = (dest / "runtests.log").read_text(errors="replace")
    started = {int(n) for n in re.findall(r"^test (\d+) \[", log,
                                          re.MULTILINE)}
    kept = {int(p.name) for p in keep.iterdir()}
    m = re.search(r"^TESTFAIL: These test cases failed: (.*)$", log,
                  re.MULTILINE)
    return {"started": len(started),
            "not-started": sorted(set(tests) - started),
            "not-kept": sorted(started - kept),
            "failed": sorted(int(n) for n in m.group(1).split()) if m else []}


def run_pytest(tree, env, cases, dest, venv):
    """Run `cases` in `tree`, keeping each one's runs under `dest`."""
    keep = dest / "pytest"
    keep.mkdir(parents=True)
    (dest / "pytest-cases.json").write_text(json.dumps(sorted(cases)))
    env = {**env, "CURL_DEBUG": "all", "TRACES_KEEP": str(keep),
           "TRACES_CASES": str(dest / "pytest-cases.json"),
           "PYTHONPATH": str(MEASURE),
           "PATH": f"{venv / 'bin'}:{env.get('PATH', '')}"}
    with (dest / "pytest.log").open("w") as log:
        subprocess.run([str(venv / "bin/pytest"), *PYTEST_ARGS,
                        f"--junitxml={dest / 'pytest.xml'}",
                        str(ROOT / "tests/http")], cwd=tree / "tests",
                       env=env, stdout=log, stderr=subprocess.STDOUT,
                       check=False)
    # As suite.run: the harness leaves its vsftpd daemons running.
    subprocess.run(["pkill", "-f", f"^\\S*vsftpd {ROOT}/tests/http/gen/"],
                   check=False, capture_output=True)
    ran = {}
    if (dest / "pytest.xml").exists():
        ran = suite.parse_pytest(dest / "pytest.xml",
                                 (dest / "pytest.log").read_text(),
                                 json.loads((common.INVENTORY / "tests.json")
                                            .read_text())["data"]["pytest"]
                                 ["files"])[0]
    kept = {(p / "case").read_text().strip() for p in keep.iterdir()}
    return {"started": len(ran),
            "not-started": sorted(set(cases) - set(ran)),
            "not-kept": sorted(set(ran) - kept),
            "failed": sorted(c for c, r in ran.items()
                             if r["outcome"] != "passed")}


def kept_files(leg_dir):
    """
    {(suite, case): {file: path}} of what a leg kept. A pytest case's
    call-phase runs are numbered again in order, its other phases' left out.
    """
    out = {}
    rt = leg_dir / "runtests"
    if rt.is_dir():
        for d in rt.iterdir():
            out[("runtests", d.name)] = {
                re.sub(r"\d+$", "", f.name): f for f in d.iterdir()
                if not f.name.endswith((".m", ".diff"))}
    py = leg_dir / "pytest"
    if py.is_dir():
        for d in py.iterdir():
            case = (d / "case").read_text().strip()
            runs = sorted(f for f in d.glob("*.call.*.err"))
            out[("pytest", case)] = {
                f"{i + 1:03d}.{f.name.split('.', 2)[2]}": f
                for i, f in enumerate(runs)}
    return out


def masked(raw, leg, case, entries):
    """Return the masked lines of `raw`, less those the allowlist names."""
    out = []
    for line in normalize(raw):
        line = mask(line)
        if line is None:
            continue
        dropped = False
        for e in entries:
            if not e.applies(leg, case):
                continue
            if e.matches(line):
                e.hits += 1
                dropped = True
                break
            cut = e.stripped(line)
            if cut != line:
                e.hits += 1
                line = cut
        if not dropped:
            out.append(line)
    return out


def differences(c, again, rust):
    """
    Return the differences between the C lines and the Rust lines of a
    file, and whether the C runs agreed on it. If they did, the lines are
    compared in order; else by shape, against either C run's.
    """
    if again is None or c == again:
        if c == rust:
            return [], True
        return [d for d in difflib.unified_diff(c, rust, "c", "rust",
                                                lineterm="", n=0)
                if d[:1] in "+-" and d[:3] not in ("---", "+++")], True
    cs = {shape(line) for line in c} | {shape(line) for line in again}
    both = {shape(line) for line in c} & {shape(line) for line in again}
    rs = {shape(line) for line in rust}
    return ([f"-{s}" for s in sorted(both - rs)]
            + [f"+{s}" for s in sorted(rs - cs)]), False


def read(path):
    return path.read_bytes() if path is not None else b""


def compare(entries, out=OUT, only=None, against="rust"):
    """
    Compare the stored legs; return the report. With `against` c-again,
    the C runs are compared with each other, as if the second were Rust's.
    """
    if against == "rust":
        legs = {leg: kept_files(out / leg) for leg in LEGS
                if (out / leg).is_dir()}
    else:
        legs = {"c": kept_files(out / "c"), "rust": kept_files(out / against)}
    check("c" in legs and "rust" in legs, f"no stored c and rust legs in "
          f"{out}")
    keys = sorted(set(legs["c"]) | set(legs["rust"]))
    if only:
        keys = [k for k in keys if wanted(k, only)]
    cases = {}
    stable_ex = unstable_ex = None
    for key in keys:
        suite_, case = key
        files = {leg: legs[leg].get(key, {}) for leg in legs}
        names = sorted(set(files["c"]) | set(files["rust"]))
        report = {"files": {}, "traced": {}, "unstable": []}
        for leg in ("c", "rust"):
            report["traced"][leg] = any(
                COMPONENT.search(line) for n in names
                for line in normalize(read(files[leg].get(n))))
        for name in names:
            lines = {}
            for leg in legs:
                if leg == "c-again" and name not in files[leg]:
                    lines[leg] = None
                    continue
                path = files[leg].get(name)
                lines[leg] = masked(read(path), leg, case, entries)
                if path is not None:
                    path.with_name(path.name + ".m").write_text(
                        "".join(f"{line}\n" for line in lines[leg]))
            if name not in files["c"] or name not in files["rust"]:
                side = "c" if name in files["c"] else "rust"
                report["files"][name] = {"only-on": side, "stable": True,
                                         "diff": []}
                continue
            diff, stable = differences(lines["c"], lines.get("c-again"),
                                       lines["rust"])
            if not stable:
                report["unstable"].append(name)
            if diff:
                report["files"][name] = {"stable": stable, "diff": diff}
                with files["rust"][name].with_name(
                        files["rust"][name].name + ".diff").open("w") as f:
                    f.writelines(difflib.unified_diff(
                        [f"{line}\n" for line in lines["c"]],
                        [f"{line}\n" for line in lines["rust"]],
                        "c", "rust", n=3))
            elif len(lines["c"]) >= 10:
                ex = (key, name, files)
                if stable and stable_ex is None:
                    stable_ex = ex
                if not stable and unstable_ex is None:
                    unstable_ex = ex
        cases[f"{suite_}:{case}"] = report
    return cases, (stable_ex, unstable_ex)


def wanted(key, only):
    case = key[1]
    return any(case == o or fnmatch.fnmatchcase(case, o) for o in only)


def control(example, entries):
    """
    Change one line of a Rust file that compared equal, before masking,
    and return what the comparison then reports of it.
    """
    (suite_, case), name, files = example
    raw = normalize(read(files["rust"][name]))
    at = next(i for i in range(len(raw) // 2, len(raw))
              if COMPONENT.search(raw[i]) and mask(raw[i]) is not None)
    planted = raw[:at] + [raw[at].replace("] [", "] [PLANTED", 1)] + raw[at + 1:]
    lines = {leg: masked(read(files[leg].get(name)), leg, case, entries)
             for leg in files if name in files[leg]}
    lines["rust"] = masked("\n".join(planted).encode(), "rust", case, entries)
    diff, stable = differences(lines["c"], lines.get("c-again"),
                               lines["rust"])
    return {"case": f"{suite_}:{case}", "file": name, "line": raw[at],
            "stable": stable, "caught": any("PLANTED" in d for d in diff),
            "diff": diff}


def summarize(cases, entries, categories, controls, runs, started, finished):
    """Write report.json and report.txt; return the number failing."""
    shapes = collections.defaultdict(lambda: {"cases": [], "example": None})
    differing = {}
    for case, r in cases.items():
        diff = [d for f in r["files"].values() for d in f["diff"]]
        only = [n for n, f in r["files"].items() if "only-on" in f]
        if diff or only:
            differing[case] = r
        seen = set()
        for name, f in r["files"].items():
            sign = "-" if f.get("only-on") == "c" else "+"
            for d in f["diff"] or [f"{sign}<file {name}>"]:
                s = d[0] + shape(d[1:])[:160]
                if s not in seen:
                    seen.add(s)
                    shapes[s]["cases"].append(case)
                    shapes[s]["example"] = shapes[s]["example"] or d
    untraced = sorted(c for c, r in cases.items()
                      if not (r["traced"]["c"] and r["traced"]["rust"]))
    unstable = [c for c, r in cases.items() if r["unstable"]]
    report = {
        "started": started, "finished": finished,
        "c-commit": common.c_commit(), "runs": runs,
        "categories": categories,
        "cases": len(cases), "differing": len(differing),
        "untraced": untraced, "unstable-on-c": sorted(set(unstable)),
        "controls": controls,
        "allowlist": {e.id: {"hits": e.hits, "rests-on": e.why}
                      for e in entries},
        "shapes": {s: {"count": len(v["cases"]), "cases": v["cases"],
                       "example": v["example"]}
                   for s, v in sorted(shapes.items(),
                                      key=lambda kv: -len(kv[1]["cases"]))},
        "differences": differing,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "report.json").write_text(json.dumps(report, indent=1) + "\n")
    lines = [(f"{len(cases)} cases compared, {len(differing)} differ, "
              f"{len(shapes)} shapes; {len(untraced)} not traced on both "
              f"legs; {len(set(unstable))} with a file the C runs disagree "
              "on")]
    for cat, v in categories.items():
        lines.append(f"category {cat}: {'allowed' if v['allowed'] else 'compared'}"
                     f" ({v['why']})")
    lines.extend(f"positive control "
                 f"({'in order' if c['stable'] else 'by shape'}): "
                 f"{c['case']} {c['file']}: "
                 f"{'caught' if c['caught'] else 'MISSED'}" for c in controls)
    lines.extend(f"allowlist {e.id}: {e.hits} lines ({e.why})"
                 for e in entries)
    for s, v in report["shapes"].items():
        lines.extend((f"{v['count']:5d}  {s}",
                      f"       e.g. {v['cases'][0]}"))
    (OUT / "report.txt").write_text("\n".join(lines) + "\n")
    print("\n".join(lines[:8 + len(entries)]))
    print(f"shapes: {len(shapes)}, the first 30:")
    print("\n".join(lines[8 + len(entries):8 + len(entries) + 60]))
    return len(differing)


def selection(score_path, only):
    """Return the runtests numbers and pytest cases passing on both legs."""
    s = json.loads(score_path.read_text())
    check(s["c-commit"] == common.c_commit(),
          f"{score_path} is for C commit {s['c-commit'][:12]}, the tree is at "
          f"{common.c_commit()[:12]}")
    tests = s["runtests"].get("passes", [])
    cases = s["pytest"].get("passes", [])
    if only:
        tests = [t for t in tests if wanted(("runtests", str(t)), only)]
        cases = [c for c in cases if wanted(("pytest", c), only)]
    return tests, cases, s["rust-commit"]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--c-build", type=pathlib.Path,
                    default=baseline.REFERENCE.build,
                    help="the C build to run and lay the Rust leg over")
    ap.add_argument("--score", type=pathlib.Path,
                    default=score.RUST.results / "score.json",
                    help="the score whose passes are compared")
    ap.add_argument("--compare", action="store_true",
                    help="compare the stored runs, running nothing")
    ap.add_argument("--legs", nargs="+", choices=LEGS, default=list(LEGS))
    ap.add_argument("--suite", choices=["runtests", "pytest", "both"],
                    default="both")
    ap.add_argument("--against", choices=["rust", "c-again"], default="rust",
                    help="the leg the C one is compared with")
    ap.add_argument("--allow", action="append", default=[],
                    metavar="CATEGORY",
                    help="apply a category's entries for this run")
    ap.add_argument("--cases", nargs="+",
                    help="test numbers or pytest cases (globs) only")
    args = ap.parse_args()
    entries, categories = load_allowlist(allow=args.allow)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    runs = {}
    if not args.compare:
        tests, cases, rust_commit = selection(args.score, args.cases)
        venv = args.c_build / "pytest-venv"
        check((venv / "bin/pytest").exists(), f"no pytest in {venv}")
        for leg in args.legs:
            dest = OUT / leg
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(parents=True)
            tree = OUT / f"tree-{'rust' if leg == 'rust' else 'c'}"
            env = (rust_tree(args.c_build, tree) if leg == "rust"
                   else c_tree(args.c_build, tree))
            t0 = time.monotonic()
            runs[leg] = {"score-rust-commit": rust_commit}
            if args.suite in ("runtests", "both"):
                runs[leg]["runtests"] = run_runtests(tree, env, tests, dest)
            if args.suite in ("pytest", "both"):
                runs[leg]["pytest"] = run_pytest(tree, env, cases, dest, venv)
            runs[leg]["seconds"] = round(time.monotonic() - t0)
            print(f"{leg}: {json.dumps(runs[leg])[:400]}", flush=True)
        (OUT / "runs.json").write_text(json.dumps(runs, indent=1) + "\n")
    elif (OUT / "runs.json").exists():
        runs = json.loads((OUT / "runs.json").read_text())
    cases, examples = compare(entries, only=args.cases,
                              against=args.against)
    controls = [control(ex, entries) for ex in examples if ex is not None]
    full = not args.cases and (args.compare or args.suite == "both")
    unused = [e.id for e in entries if e.hits == 0] if full else []
    finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    failing = summarize(cases, entries, categories, controls, runs, started,
                        finished)
    check(controls and all(c["caught"] for c in controls),
          f"a positive control was not caught: {controls}")
    check(not unused, f"allowlist entries matched nothing: {unused}")
    sys.exit(1 if failing else 0)


if __name__ == "__main__":
    main()
