#!/usr/bin/env python3
"""
Compare what the C build and the Rust build trace, case by case.

Runs every runtests.pl case and every tests/http pytest case that passes on
both the C build and the Rust build (the score's `passes`, read from
build/rust/score/score.json) with `CURL_DEBUG=all`, which a debug build of
either library takes as `--trace-config all` for every handle it makes,
the multi's internal handle among them. It keeps what each case traced:
for runtests.pl the tool's `--trace-ascii` file and the case's standard
error (a hook runtests.pl loads with `-L` copies them as the runner
answers, before its next case clears its log directory); for pytest the
standard error of every program a case runs (`traces_pytest.py`, a plugin
loaded with `-p`).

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
DIVERGENCE.md section it rests on, the category whose ruling it applies,
or is `owner-pending` with its reason; an entry whose section is gone, or
which matched nothing in a full run, fails too; one that names an SSH
library applies with that `--ssh` alone. An entry of a category the
allowlist switches off is not applied. The `debug-build` category, the
lines only a debug build traces, is on: they are not contract.

As a positive control every comparison is run again with one line of a
Rust trace changed before masking, once through each of the two paths
above, and must report it.

  traces.py                     run the three legs, then compare
  traces.py --compare           compare the stored runs again
  traces.py --cases 1 1500 'test_01_basic::*'   a few cases only
  traces.py --ssh libssh        the SCP and SFTP cases, both over libssh
  traces.py --ssh libssh2       the same, both over libssh2

The reference C build speaks SSH through libssh2 and the default Rust
build through libssh, so a run without `--ssh` compares two libraries in
its SCP and SFTP cases. `--ssh` runs those cases alone, over the C build
and the Rust build of one library, as score.py's flag of that name pairs
them, and takes the passes from that flag's score.

Results go to build/traces/report.json and report.txt (`--out` names
another directory; `--ssh` adds the library's name to the default one); beside each kept file that differs, its masked lines
(`.m`, the volatile shapes in `.v`, the data it dumps in `.d`) and a
unified diff of the lines (`.diff`).
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import fnmatch
import json
import multiprocessing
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
# The Rust build and the C build of each SSH library (`--ssh`).
SSH = {"libssh": score.LIBSSH, "libssh2": score.LIBSSH2}
SSH_SERVERS = {"scp", "sftp"}
SSH_PYTEST = ("test_50_scp::*", "test_51_sftp::*")
RUNTESTS_ARGS = ["-a", "-n", "-j8"]
PYTEST_ARGS = ["-n", "auto", "-p", "no:cacheprovider", "-p", "traces_pytest"]
# The differences kept of each file, and the processes comparing.
DIFF_LINES = 400
WORKERS = min(16, os.cpu_count() or 1)
# The allowlist's entries, as the comparing processes inherit them.
_ENTRIES = []
_AGAINST = ["rust"]

# Loaded by runtests.pl with -L: copies a case's trace and standard error
# each time its runner answers (`runnerar`), as every path a ran case takes
# passes there, while the runner clears its log directory at the start of
# its next case. The case is the one whose definition the directory holds.
KEEP_PL = r"""
use strict;
use warnings;
use File::Copy qw(copy);
no warnings 'redefine';
my $answer = \&main::runnerar;
*main::runnerar = sub {
    my @got = $answer->(@_);
    my $logdir = main::getrunnerlogdir($_[0]);
    opendir(my $dh, $logdir) or return @got;
    my @defs = grep { /^test\d+$/ } readdir($dh);
    closedir($dh);
    for my $def (@defs) {
        my ($testnum) = $def =~ /(\d+)/;
        my $dest = "$ENV{TRACES_KEEP}/$testnum";
        mkdir $dest unless -d $dest;
        for my $f ("trace$testnum", "stderr$testnum") {
            if(-e "$logdir/$f") {
                copy("$logdir/$f", "$dest/$f") or die "copy $logdir/$f: $!";
            }
        }
    }
    return wantarray ? @got : $got[0];
};
1;
"""

# `--trace-time`'s stamp, at the start of each line.
STAMP = re.compile(r"^\d\d:\d\d:\d\d\.\d{6} ")
# A trace line with its transfer and connection ids: `* [0-1] `.
IDS = r"\[[\dx]+-[\dx]+\] "
# The progress meter, which C and the tool write to standard error between
# trace lines, glued to the next one, or to a warning of the tool's, by its
# carriage returns.
GLUED = re.compile(r"(?<=\d)(?=\* " + IDS + "|Warning: )")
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
    (re.compile(r"\(\|\|\|\d+\|\)"), "(|||PORT|)"),
    (re.compile(r"\((\d+,){5}\d+\)"), "(ADDR,PORT)"),
    (re.compile(r"\blog/\d+(?=/|')"), "log/N"),
    (re.compile(r"\b_\d+\._https\b"), "_PORT._https"),
    # The leg's own tree, wherever --out puts it: runtests 1467 names a
    # socket's path under it.
    (re.compile(r"/tree-[cr]\b"), "/tree-L"),
    (re.compile(r"(Using client id )'[^']*'"), r"\1'ID'"),
    (re.compile(re.escape(str(ROOT)) + "/"), "ROOT/"),
    (re.compile(r"/gen/gw\d+(?=/|')"), "/gen/gwN"),
    # The host key the SSH server is given on each run.
    (re.compile(r"\b(SSH:? (?:MD5|SHA256) (?:fingerprint|public key):?) .*$"), r"\1 X"),
    (re.compile(r"\b(SSH: host check \d+, key): .*$"), r"\1: X"),
    (re.compile(r"(mismatch (?:MD5|SHA256) fingerprint\. Remote) \S+"), r"\1 X"),
    (re.compile(r"\b(fd|sockfd|socket)([= ])-?\d+"), r"\1\2N"),
    (re.compile(r"\b\d+(\.\d+)? ?(us|µs|ms)\b"), r"N\2"),
    (re.compile(r"\btinternal=\d+"), "tinternal=N"),
    # The length of a path under the pytest worker's own directory.
    (re.compile(r":CA-\d+:"), ":CA-N:"),
    (re.compile(r"\b0x[0-9a-f]{6,}\b"), "0xP"),
    (re.compile(r"\(0x[0-9a-f]+\)"), "(0xN)"),
    # A header's size, which its port digits change; its bytes follow.
    (re.compile(r"^((<=|=>) (Recv|Send) header), \d+ bytes"), r"\1, N bytes"),
    (re.compile(r"\b(date|last-modified|etag|expires|age): .*$", re.IGNORECASE),
     r"\1: X"),
]
# Lines left out whole, as the expected sequences of the Rust trace tests
# leave them out (https_trace.rs, h3_trace.rs, multi_trace.rs): the multi's
# pollsets and waits, the progress times, and the timers' expiries.
DROPS = ["] pollset[", "] multi_wait(", "[PGRS-", "expires in",
         "gives multi timeout"]
# Lines whose number, sizes and order follow when the bytes of a transfer
# arrive or leave, which differs from run to run on either leg: the reads
# and writes of each filter and of the client writers, the HTTP/2 and
# HTTP/3 ingress and egress, and the data the trace dumps. They are
# compared by shape only, as a set (`~` in a difference).
VOLATILE = [
    "] recv(len=", "] send(len=", "] ossl_bio_cf_in_read(",
    "] ossl_bio_cf_out_write(", "] ossl_recv(", "] ossl_send(",
    "] adjust_pollset", "] xfer_write_resp(", "] client_write(",
    "] download_write ", "] [OUT] wrote ", "] cf_recv(", "] cf_send(",
    "] cf_body_send(", "] ingress:", "] egress", "] vquic_", "] [DATA]",
    "FRAME[DATA", "FRAME[WINDOW_UPDATE", " bytes data]",
]
# The header of the data a `--trace-ascii` file dumps, and its lines. The
# lines break where a read or write ended, so the data of each direction
# is joined and compared whole, in order (`@` in a difference); the TLS
# records' (`SSL data`) is left out, as it differs on every run.
DATA = re.compile(r"^(<=|=>) (Recv|Send) (SSL )?data, ")
DUMP = re.compile(r"^[0-9a-f]{4,}: ")
# What varies in that data, replaced once it is joined, as a line may break
# within any of it: ports, the dates a server stamps, and the random
# boundaries of a multipart body.
DATA_SUBS = [
    (re.compile(r"\b((?:\d{1,3}\.){3}\d{1,3}|localhost|\]):\d{2,5}\b"), r"\1:PORT"),
    (re.compile(r"\b[A-Z][a-z]{2}, \d\d [A-Z][a-z]{2} \d{4} \d\d:\d\d:\d\d GMT"),
     "DATE"),
    (re.compile(r"(-{24})[A-Za-z0-9]{22}"), r"\1BOUNDARY"),
    # SSH over a proxy's TLS, sealed after its greeting.
    (re.compile(r"\bSSH-2\.0-.*", re.DOTALL), "SSH"),
]
# A line of a component's trace: what makes a file a trace.
COMPONENT = re.compile(r"(^|\] )\[[A-Z][A-Z0-9/_-]+\] ")


def normalize(blines):
    """
    Yield the lines of a kept file, given as lines of bytes, as written:
    the stamps removed, the progress meter left out.
    """
    for bline in blines:
        text = bline.decode("utf-8", "replace").replace("\r", "\n")
        for line in GLUED.sub("\n", text).split("\n"):
            line = STAMP.sub("", line)
            # A dump's line may break after a space, which is data.
            if not DUMP.match(line):
                line = line.rstrip()
            if line and not PROGRESS.match(line):
                yield line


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
    # Lines dropped only right after one this entry dropped.
    follows: list = dataclasses.field(default_factory=list)
    # Lines a transfer traces again and again, kept only as they change.
    once: list = dataclasses.field(default_factory=list)
    # C's dumps end at a piece's first zero byte (`cut_as`).
    cut_dumps: bool = False
    hits: int = 0

    def applies(self, leg, case):
        return ((self.side == "both" or leg.startswith(self.side))
                and (not self.cases
                     or any(fnmatch.fnmatchcase(case, c) for c in self.cases)))

    def matches(self, line):
        return any(p.search(line) for p in self.patterns)

    def stripped(self, line):
        """Return the line with what the entry replaces in it replaced."""
        for p, repl in self.strips:
            line = p.sub(repl, line)
        return line


# The header of any piece a trace dumps, but the TLS records', whose bytes
# are not compared.
PIECE = re.compile(r"^((?:<=|=>) (?:Recv|Send) (?!SSL )[^,]+), \d+ bytes ")
# A line of a `--trace` file's dump: its bytes in hex, then as text.
HEX = re.compile(r"^[0-9a-f]{4,}: (?=.{48})((?:[0-9a-f]{2} ){1,16}) *")


def pieces(lines):
    """
    Return the pieces dumped in `lines`, each as where its dump starts and
    ends, by what they are and the ids they start with, in order.
    """
    found, i = collections.defaultdict(list), 0
    while i < len(lines):
        m = PIECE.match(lines[i])
        i += 1
        if not m:
            continue
        start = i
        while i < len(lines) and DUMP.match(lines[i]):
            i += 1
        # Without the space after them, which a piece cut there ends in.
        ids = re.search(IDS[:-1], lines[start]) if i > start else None
        found[m[1], ids and ids[0]].append((start, i))
    return found


# A byte 00 in a hex dump, and as a text one shows it; and the most data
# of one transfer looked through for where C cut it, and the most places
# one of its pieces may fit in.
ZERO = ("\0", ".")
CUT_MOST = 1 << 20
CUT_PLACES = 1 << 10


def content(dump):
    """Return what the lines of a dump show of its data, the ids aside."""
    if all(HEX.match(line) for line in dump):
        shown = b"".join(bytes.fromhex(HEX.match(line)[1]) for line in dump)
        return re.sub(rb"^" + IDS.encode(), b"", shown).decode("latin-1")
    return re.sub("^" + IDS, "", "".join(line.split(": ", 1)[1]
                                          for line in dump))


def cuts(shown, whole):
    """
    Whether the pieces `shown` are the data `whole` but for what follows a
    zero byte in some of them, each cut there. What follows a piece in
    `whole` is the next one, or, where it was cut, a zero byte, which a text
    dump has a dot for. The dot being any byte that is not shown, a short
    piece may fit in several places: each is followed.
    """
    if len(whole) > CUT_MOST:
        return False
    ends = {0}
    for piece in shown:
        starts = {at for at in ends if whole.startswith(piece, at)}
        cut = min((at for at in ends if whole[at:at + 1] in ZERO),
                  default=len(whole))
        at = whole.find(piece, cut + 1)
        while cut < len(whole) and at >= 0 and len(starts) <= CUT_PLACES:
            starts.add(at)
            at = whole.find(piece, at + 1)
        ends = {at + len(piece) for at in starts}
        if len(ends) > CUT_PLACES:
            return False
    return any(at == len(whole) or whole[at] in ZERO for at in ends)


def cut_as(c, rust):
    """
    Return the lines `rust` with the data it dumps one way cut as C's is,
    where C's shows the same data but for pieces cut at a zero byte, and how
    many times it is. The data is compared as one, as either side may read
    it in other pieces. Data that differs in any other way is left as it is.
    """
    of_c, out, n = pieces(c), list(rust), 0
    swaps = []
    for key, spans in pieces(rust).items():
        theirs = of_c.get(key, [])
        dumps = [c[i:j] for i, j in theirs]
        ours = [rust[i:j] for i, j in spans]
        if not dumps or ours == dumps:
            continue
        shown = [content(d) for d in dumps]
        if len(dumps) == len(ours) and all(
                a == content(b) or cuts([a], content(b))
                for a, b in zip(shown, ours)):
            # Read in the same pieces: each is cut where it stands.
            n += 1
            swaps += [(*span, dump) for span, dump in zip(spans, dumps)]
            continue
        whole = "".join(content(d) for d in ours)
        if "".join(shown) == whole or not cuts(shown, whole):
            continue
        n += 1
        # C's pieces, the headers after the first one's with them.
        i, j = theirs[0]
        swaps.append((*spans[0], [*c[i:j], *(line for a, b in theirs[1:]
                                             for line in c[a - 1:b])]))
        swaps += [(i, j, []) for i, j in spans[1:]]
    for i, j, cut in sorted(swaps, reverse=True):
        out[i:j] = cut
    return out, n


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
        for m in re.finditer(r"DEBUGF\(\s*infof\(\s*[\w>-]+\s*,\s*((?:\"(?:[^\"\\]|"
                             r"\\.)*\"\s*(?:\w+\s*)?)+)", text):
            parts = re.findall(r"\"((?:[^\"\\]|\\.)*)\"|(\b[A-Z_]+\b)",
                               m.group(1))
            # A macro is the conversion alone (`"%" FMT_OFF_T`) or whole.
            fmt = ""
            for lit, macro in parts:
                fmt += lit if not macro else "d" if fmt.endswith("%") else "%d"
            fmt = bytes(fmt, "utf-8").decode("unicode_escape")
            pieces = re.split(r"%[-+ #0]*(?:\d+|\*)?(?:\.(?:\d+|\*))?"
                              r"(?:hh|h|ll|l|z|j|t|L)?[diouxXcspfg%]", fmt)
            body = ".*?".join(re.escape(p) for p in pieces)
            if len(body) > 8:
                # The tool's `--trace-ids` puts the ids before the `* ` too.
                pats.append(re.compile(r"^(" + IDS + r")?(\* )?(" + IDS
                                       + r")?" + body))
    check(len(pats) > 50, f"found {len(pats)} DEBUGF lines in lib/, expected"
          " more than 50")
    return pats


def load_allowlist(path=ALLOW, allow=(), ssh=None):
    """
    Return the allowlist's entries to apply, each checked, and categories.
    An entry of one SSH library's applies to a run over it alone (`ssh`).
    """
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
        cat = e.get("category")
        check((div is not None) + (pending is not None) + (cat is not None)
              == 1,
              f"allowlist entry {e['id']} names not exactly one of a "
              "DIVERGENCE.md section, owner-pending and a category")
        check(div is None or div in sections,
              f"allowlist entry {e['id']}: DIVERGENCE.md has no section "
              f"'{div}'")
        check(cat is None or cat in categories,
              f"allowlist entry {e['id']}: no category {cat}")
        pats = [re.compile(p) for p in e.get("match", [])]
        strips = ([(re.compile(p), "") for p in e.get("strip", [])]
                  + [(re.compile(p), r) for p, r in e.get("replace", [])])
        only = e.get("ssh")
        check(only is None or only in SSH,
              f"allowlist entry {e['id']}: no SSH library {only}")
        if cat is not None and not categories[cat]["allowed"]:
            continue
        if only not in (None, ssh):
            continue
        if e.get("generate") == "c-debugf":
            pats += debugf_patterns()
        follows = [re.compile(p) for p in e.get("follows", [])]
        once = [re.compile(p) for p in e.get("once", [])]
        cut = e.get("cut-dumps", False)
        check(pats or strips or once or cut,
              f"allowlist entry {e['id']} matches nothing")
        entries.append(Entry(e["id"], e["side"], pats, strips,
                             e.get("cases", []),
                             div or (pending and f"owner-pending: {pending}")
                             or categories[cat]["why"], cat,
                             follows, once, cut))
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


def rust_tree(c_build, dst, of=score.RUST):
    """Lay out `dst` as score.py lays out the leg `of`, over `c_build`."""
    oracle = dataclasses.replace(of.oracle, build=c_build)
    leg = dataclasses.replace(of, oracle=oracle, build=dst)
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
    # Traced, the report holds hundreds of megabytes of the cases'
    # output: only their outcomes are kept.
    report = dest / "pytest.xml"
    check(report.exists() and report.stat().st_size > 0,
          f"pytest wrote no report; see {dest / 'pytest.log'}")
    ran = suite.parse_pytest(report, (dest / "pytest.log").read_text(),
                             json.loads((common.INVENTORY / "tests.json")
                                        .read_text())["data"]["pytest"]
                             ["files"])[0]
    report.unlink()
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
                if re.fullmatch(r"(trace|stderr)\d+", f.name)}
    py = leg_dir / "pytest"
    if py.is_dir():
        for d in py.iterdir():
            case = (d / "case").read_text().strip()
            runs = sorted(f for f in d.glob("*.call.*.err"))
            out[("pytest", case)] = {
                f"{i + 1:03d}.{f.name.split('.', 2)[2]}": f
                for i, f in enumerate(runs)}
    return out


def masked(lines, leg, case, entries, hits):
    """
    Yield the masked lines, less those the allowlist names, counting in
    `hits` each line an entry dropped or cut.
    """
    last, said, in_data = None, {}, False
    for line in lines:
        in_data = bool(DATA.match(line) or in_data and DUMP.match(line))
        # Data is masked once it is joined (`DATA_SUBS`).
        if not (in_data and DUMP.match(line)):
            line = mask(line)
        if line is None:
            continue
        dropped = False
        for e in entries:
            if not e.applies(leg, case):
                continue
            again = False
            if any(p.search(line) for p in e.once):
                ids = re.search(IDS, line)
                key = (e.id, ids and ids[0])
                again = said.get(key) == line
                said[key] = line
            if (again or e.matches(line)
                    or last is e and any(p.search(line) for p in e.follows)):
                hits[e.id] += 1
                dropped, last = True, e
                break
            cut = e.stripped(line)
            if cut != line:
                hits[e.id] += 1
                line = cut
        if not dropped:
            last = None
            yield line


def lines_of(kept, leg, case, entries, hits, planted=None):
    """
    Return the lines of the file `leg` kept, of `kept`'s; the Rust one's
    (`planted`, if given), dumped pieces cut where an entry has C's cut.
    """
    def read(name):
        with kept[name].open("rb") as f:
            yield from normalize(f)

    lines = planted if planted is not None else read(leg)
    if leg == "rust" and "c" in kept:
        for e in entries:
            if e.cut_dumps and e.applies(_AGAINST[0], case):
                lines, n = cut_as(list(read("c")), list(lines))
                hits[e.id] += n
    return lines


def write_masked(lines, dst, leg, case, entries, hits):
    """
    Write the masked ones of a kept file's `lines` to `dst`, but the volatile ones,
    whose shapes go to `dst`.v; return whether it holds a component's trace
    line, and how many lines it wrote.
    """
    traced, n, volatile = False, 0, set()
    streams, dump, stream, first = {}, False, None, False
    with dst.open("w") as out:
        def seen():
            nonlocal traced
            for line in lines:
                traced = traced or bool(COMPONENT.search(line))
                yield line
        for line in masked(seen(), leg, case, entries, hits):
            n += 1
            if DATA.match(line):
                dump, first = True, True
                stream = (None if "SSL data" in line else streams.setdefault(
                    line.split(",", 1)[0], []))
                volatile.add(shape(line))
            elif dump and DUMP.match(line):
                if stream is not None:
                    # With the ids on, C puts them before each piece.
                    m = HEX.match(line)
                    piece = (bytes.fromhex(m[1]).decode("latin-1")
                             .encode("unicode_escape").decode()
                             if m else line.split(": ", 1)[1])
                    stream.append(re.sub("^" + IDS, "", piece) if first
                                  else piece)
                first = False
            elif any(v in line for v in VOLATILE):
                dump = False
                volatile.add(shape(line))
            else:
                dump = False
                out.write(line + "\n")
    vol(dst).write_text("".join(f"{v}\n" for v in sorted(volatile)))
    with data(dst).open("w") as out:
        for direction, parts in sorted(streams.items()):
            joined = "".join(parts)
            for pattern, repl in DATA_SUBS:
                joined = pattern.sub(repl, joined)
            out.write(f"{direction}\n")
            out.writelines(f"{joined[i:i + 64]}\n"
                           for i in range(0, len(joined), 64))
    return traced, n


def vol(path):
    return path.with_name(path.name[:-2] + ".v")


def data(path):
    return path.with_name(path.name[:-2] + ".d")


def same(a, b):
    return subprocess.run(["cmp", "-s", str(a), str(b)],
                          check=False).returncode == 0


def shapes(path):
    with path.open() as f:
        return {shape(line.rstrip("\n")) for line in f}


def by_shape(c, again, rust, mark=""):
    """
    Return the shapes the C runs both have that the Rust one lacks, and
    those the Rust one has that neither C run has.
    """
    c_s, again_s, rust_s = shapes(c), shapes(again), shapes(rust)
    return ([f"-{mark}{s}" for s in sorted((c_s & again_s) - rust_s)]
            + [f"+{mark}{s}" for s in sorted(rust_s - c_s - again_s)])


def differences(c, again, rust):
    """
    Return the differences between the masked C file and the masked Rust
    file (at most DIFF_LINES of them), and whether the C runs agreed on it.
    Its lines, and the data it dumps, are compared in order where the C
    runs agreed on them, else by shape, against either C run's; its
    volatile lines by shape either way.
    """
    again = again or c
    found, stable = [], True
    for kind, mark in ((pathlib.Path, ""), (data, "@")):
        a, b, r = kind(c), kind(again), kind(rust)
        if not same(a, b):
            stable = False
            found += by_shape(a, b, r, mark)
        elif not same(a, r):
            out = subprocess.run(["diff", "-U0", "--speed-large-files",
                                  str(a), str(r)], check=False,
                                 capture_output=True, text=True,
                                 errors="replace").stdout
            found += [f"{d[0]}{mark}{d[1:]}" for d in out.splitlines()
                      if d[:1] in "+-" and d[:3] not in ("---", "+++")]
    found += by_shape(vol(c), vol(again), vol(rust), "~")
    return found[:DIFF_LINES], stable


def compare_case(job):
    """
    Compare one case's kept files; return its report, the allowlist's hits
    and the files that compared equal, for the positive control. The masked
    files are left beside the kept ones only where they differ.
    """
    (suite_, case), files = job
    entries = _ENTRIES
    names_as = {"rust": _AGAINST[0]}
    hits = collections.Counter()
    names = sorted(set(files["c"]) | set(files["rust"]))
    report = {"files": {}, "traced": {"c": False, "rust": False},
              "unstable": []}
    equal = []
    for name in names:
        m = {}
        for leg, kept in files.items():
            if name in kept:
                m[leg] = kept[name].with_name(kept[name].name + ".m")
                named = {to: k[name] for to, k in files.items() if name in k}
                traced, n = write_masked(
                    lines_of(named, leg, case, entries, hits), m[leg],
                    names_as.get(leg, leg), case, entries, hits)
                if leg in report["traced"]:
                    report["traced"][leg] |= traced
        diff_path = files[next(iter(m))][name]
        diff_path.with_name(diff_path.name + ".diff").unlink(missing_ok=True)
        if "c" not in m or "rust" not in m:
            side = "c" if "c" in m else "rust"
            report["files"][name] = {"only-on": side, "stable": True,
                                     "diff": []}
            continue
        diff, stable = differences(m["c"], m.get("c-again"), m["rust"])
        if not stable:
            report["unstable"].append(name)
        if diff:
            report["files"][name] = {"stable": stable, "diff": diff}
            with diff_path.with_name(diff_path.name + ".diff").open("w") as f:
                subprocess.run(["diff", "-U3", "--speed-large-files",
                                "--label", "c", "--label", "rust",
                                str(m["c"]), str(m["rust"])], stdout=f,
                               check=False)
        else:
            if n >= 10 and files["rust"][name].stat().st_size < 2 << 20:
                equal.append((name, stable))
            for path in m.values():
                path.unlink()
                vol(path).unlink()
                data(path).unlink()
    return f"{suite_}:{case}", report, hits, equal


def compare(entries, out, only=None, against="rust"):
    """
    Compare the stored legs; return the report and, for the positive
    controls, a file compared in order and one by shape that agreed. With
    `against` a C leg, the C runs are compared with each other, that one as
    if it were Rust's: with c-third, as the Rust leg is, measuring what the
    comparison reports where nothing differs but the run.
    """
    legs = {"c": kept_files(out / "c"), "rust": kept_files(out / against)}
    if against != "c-again" and (out / "c-again").is_dir():
        legs["c-again"] = kept_files(out / "c-again")
    check("c" in legs and "rust" in legs, f"no stored c and rust legs in "
          f"{out}")
    keys = sorted(set(legs["c"]) | set(legs["rust"]))
    if only:
        keys = [k for k in keys if wanted(k, only)]
    jobs = [(key, {leg: legs[leg].get(key, {}) for leg in legs})
            for key in keys]
    # The largest first, so that no worker is left with one at the end.
    jobs.sort(key=lambda j: -sum(p.stat().st_size for kept in j[1].values()
                                 for p in kept.values()))
    cases, examples = {}, {}
    # The workers, forked, read the entries from here.
    _ENTRIES[:] = entries
    _AGAINST[:] = [against]
    with multiprocessing.get_context("fork").Pool(WORKERS) as pool:
        for case, report, hits, equal in pool.imap_unordered(compare_case,
                                                             jobs):
            cases[case] = report
            for e in entries:
                e.hits += hits[e.id]
            for name, stable in equal:
                examples.setdefault(stable, (case, name))
    files = {case: {leg: legs[leg].get(key, {}) for leg in legs}
             for key in keys for case in [f"{key[0]}:{key[1]}"]}
    return dict(sorted(cases.items())), [
        (case, name, files[case]) for case, name in examples.values()]


def wanted(key, only):
    case = key[1]
    return any(case == o or fnmatch.fnmatchcase(case, o) for o in only)


def control(example, entries, scratch):
    """
    Change one line of a Rust file that compared equal, before masking,
    and return what the comparison then reports of it. None if its second
    half has no line to change.
    """
    case, name, files = example
    with files["rust"][name].open("rb") as f:
        raw = list(normalize(f))
    at = next((i for i in range(len(raw) // 2, len(raw))
               if COMPONENT.search(raw[i])
               and list(masked([raw[i]], "rust", case.split(":", 1)[1],
                               entries, collections.Counter()))
               and not any(v in raw[i] for v in VOLATILE)), None)
    if at is None:
        return None
    planted = [*raw[:at], raw[at].replace("] [", "] [PLANTED", 1),
               *raw[at + 1:]]
    hits = collections.Counter()
    m = {}
    kept = {leg: k[name] for leg, k in files.items() if name in k}
    named = case.split(":", 1)[1]
    for leg in kept:
        m[leg] = scratch / f"{leg}.m"
        lines = lines_of(kept, leg, named, entries, hits,
                         planted if leg == "rust" else None)
        write_masked(lines, m[leg], _AGAINST[0] if leg == "rust" else leg,
                     named, entries, hits)
    diff, stable = differences(m["c"], m.get("c-again"), m["rust"])
    return {"case": case, "file": name, "line": raw[at], "stable": stable,
            "caught": any("PLANTED" in d for d in diff), "diff": diff}


def summarize(out, cases, entries, categories, controls, runs, started,
              finished):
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
    out.mkdir(parents=True, exist_ok=True)
    (out / "report.json").write_text(json.dumps(report, indent=1) + "\n")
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
    (out / "report.txt").write_text("\n".join(lines) + "\n")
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


def ssh_cases():
    """The runtests numbers of the cases served over SSH, and pytest globs."""
    tests = json.loads((common.INVENTORY / "tests.json").read_text())["data"]
    found = [str(t["number"]) for t in tests["tests"]
             if SSH_SERVERS & set(t["servers"])]
    check(len(found) > 50, f"found {len(found)} SSH cases, expected more "
          "than 50")
    return [*found, *SSH_PYTEST]


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--c-build", type=pathlib.Path,
                    help="the C build to run and lay the Rust leg over")
    ap.add_argument("--score", type=pathlib.Path,
                    help="the score whose passes are compared")
    ap.add_argument("--out", type=pathlib.Path,
                    help="where the runs are kept and compared")
    ap.add_argument("--compare", action="store_true",
                    help="compare the stored runs, running nothing")
    ap.add_argument("--legs", nargs="+", choices=[*LEGS, "c-third"],
                    default=list(LEGS))
    ap.add_argument("--suite", choices=["runtests", "pytest", "both"],
                    default="both")
    ap.add_argument("--against", choices=["rust", "c-again", "c-third"],
                    default="rust",
                    help="the leg the C one is compared with")
    ap.add_argument("--allow", action="append", default=[],
                    metavar="CATEGORY",
                    help="apply a category's entries for this run")
    ap.add_argument("--cases", nargs="+",
                    help="test numbers or pytest cases (globs) only")
    ap.add_argument("--ssh", choices=sorted(SSH),
                    help="the SCP and SFTP cases only, both builds over "
                    "this library")
    args = ap.parse_args()
    leg_of = SSH.get(args.ssh, score.RUST)
    args.c_build = args.c_build or leg_of.oracle.build
    args.score = args.score or leg_of.results / "score.json"
    args.out = args.out or (OUT.with_name(f"{OUT.name}-{args.ssh}")
                            if args.ssh else OUT)
    if args.ssh and not args.cases:
        args.cases = ssh_cases()
    entries, categories = load_allowlist(allow=args.allow, ssh=args.ssh)
    started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    runs = {}
    if (args.out / "runs.json").exists():
        runs = json.loads((args.out / "runs.json").read_text())
    if not args.compare:
        tests, cases, rust_commit = selection(args.score, args.cases)
        # suite.py's, which every build's suites run in.
        venv = suite.VENV
        check((venv / "bin/pytest").exists(), f"no pytest in {venv}")
        for leg in args.legs:
            dest = args.out / leg
            if dest.exists():
                shutil.rmtree(dest)
            dest.mkdir(parents=True)
            # Of one length: a path traced may be cut at a fixed length.
            tree = args.out / f"tree-{'r' if leg == 'rust' else 'c'}"
            env = (rust_tree(args.c_build, tree, leg_of) if leg == "rust"
                   else c_tree(args.c_build, tree))
            t0 = time.monotonic()
            runs[leg] = {"score-rust-commit": rust_commit}
            if args.suite in ("runtests", "both"):
                runs[leg]["runtests"] = run_runtests(tree, env, tests, dest)
            if args.suite in ("pytest", "both"):
                runs[leg]["pytest"] = run_pytest(tree, env, cases, dest, venv)
            runs[leg]["seconds"] = round(time.monotonic() - t0)
            print(f"{leg}: {json.dumps(runs[leg])[:400]}", flush=True)
            # Kept leg by leg, so that a leg that fails loses only itself.
            (args.out / "runs.json").write_text(json.dumps(runs, indent=1)
                                                + "\n")
    cases, examples = compare(entries, args.out, only=args.cases,
                              against=args.against)
    scratch = args.out / "control"
    if scratch.exists():
        shutil.rmtree(scratch)
    scratch.mkdir(parents=True)
    _AGAINST[:] = [args.against]
    # Those with a line to change; `check` below wants one at least.
    controls = [c for ex in examples
                if (c := control(ex, entries, scratch)) is not None]
    full = not args.cases and (args.compare or args.suite == "both")
    unused = [e.id for e in entries if e.hits == 0] if full else []
    finished = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    failing = summarize(args.out, cases, entries, categories, controls,
                        runs, started, finished)
    check(controls and all(c["caught"] for c in controls),
          f"a positive control was not caught: {controls}")
    check(not unused, f"allowlist entries matched nothing: {unused}")
    sys.exit(1 if failing else 0)


if __name__ == "__main__":
    main()
