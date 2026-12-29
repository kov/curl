#!/usr/bin/env python3
"""
Score the Rust build against the C test suite.

Assembles build/rust as a build tree runtests.pl and pytest accept: the
test servers and test programs of the C build in build/c, with the Rust
library installed as lib/libcurl-d.so.4 and the Rust curl and curlinfo in
src/. Runs both suites through suite.py and compares every result with the
C baseline in inventory/baseline.json. Results go to build/rust/score/.

runtests.pl always enables the `unittest` gate, but the tests behind it
run the C unit-test programs, which test C internals whatever library is
installed. They are linked in only with the C library, and are scored on
their own, never as passes: their Rust ports are checked separately.

Other components can be swapped in to arm the harness:

  --lib c     the C library itself, so the score must equal the baseline
  --lib stub  a library whose every export aborts, so nothing may pass
  --tool c    the C tool, loading whichever library is chosen

`--threaded` scores the build that stands in for a distribution's
library, with the threaded resolver, against the second C oracle
(baseline.py --threaded): build/c-threaded's programs, compared with
inventory/baseline-threaded.json, laid out in build/rust-threaded.

`--libssh` scores the same build as the default leg against the third C
oracle (baseline.py --libssh), whose SSH library is the one the rewrite
binds: build/c-libssh's programs, compared with
inventory/baseline-libssh.json, laid out in build/rust-libssh. Its SCP and
SFTP results are the ones that count; the default leg's C reference
speaks SSH through libssh2.

`--libssh2` scores the build with libssh2 in place of libssh, as the
reference C build has it, against that build (build/c and
inventory/baseline.json), laid out in build/rust-libssh2. Its SCP and SFTP
results are the ones libssh2's binding is held to; the rest is the
default leg's.

`--gnutls` scores the build with GnuTLS in place of OpenSSL, and libssh2
as the oracle has it, against the C build with GnuTLS (baseline.py
--gnutls): build/c-gnutls's programs, compared with
inventory/baseline-gnutls.json, laid out in build/rust-gnutls.

`--mbedtls` does the same with mbedTLS, against the C build with it
(baseline.py --mbedtls): build/c-mbedtls and
inventory/baseline-mbedtls.json, laid out in build/rust-mbedtls.

`--wolfssl` does the same with wolfSSL, against the C build with it
(baseline.py --wolfssl): build/c-wolfssl and
inventory/baseline-wolfssl.json, laid out in build/rust-wolfssl.

`--gnugss` scores the build with GNU GSS in place of MIT krb5, and libssh2
as the oracle has it, against the C build with GNU GSS (baseline.py
--gnugss): build/c-gnugss and inventory/baseline-gnugss.json, laid out in
build/rust-gnugss. Its Negotiate and Kerberos results are the ones GNU
GSS's binding is held to.

`--awslc` and `--boringssl` score the OpenSSL backend built over AWS-LC
and over BoringSSL, with libssh2 as the oracle has it, against the C build
over the same fork (baseline.py --awslc, --boringssl): build/c-awslc and
build/c-boringssl, inventory/baseline-{awslc,boringssl}.json, laid out in
build/rust-awslc and build/rust-boringssl.

`--rustls` does the same with Rustls, against the C build with it over
rustls-ffi (baseline.py --rustls): build/c-rustls and
inventory/baseline-rustls.json, laid out in build/rust-rustls.

`--quiche` scores the OpenSSL backend over the BoringSSL quiche's build
makes, with HTTP/3 from quiche in place of ngtcp2, and libssh2 as the
oracle has it, against the C build with quiche (baseline.py --quiche):
build/c-quiche and inventory/baseline-quiche.json, laid out in
build/rust-quiche. The library and the tool must link that BoringSSL
once, statically, and load no libquiche.

`--report` re-reads the stored results without running anything.
"""

import argparse
import json
import os
import pathlib
import re
import shutil
import struct
import subprocess
import sys
from dataclasses import dataclass

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "gen"))
import baseline
import common
import suite
from common import ROOT, check

SONAME = "libcurl-d.so.4"
# Overlay entries of build/c that are not linked into build/rust: replaced
# by the Rust build, written by a run, or belonging to the C leg only.
NOT_LINKED = {"baseline", "pytest-venv", "src/curl", "src/curlinfo",
              "tests/libtest/libtests",
              "tests/log", "tests/.cache", "tests/second-hsts.txt"}
UNIT_PROGRAMS = {"tests/unit", "tests/tunit"}
UNIT_RUNNERS = {"unit", "tunit"}
# The class of a test in suite.KNOWN that fails, and C's passes.
KNOWN = "known differences"
# Directories rebuilt entry by entry rather than linked whole.
DESCEND = {"src", "lib", "tests", "tests/libtest"}


@dataclass(frozen=True)
class Leg:
    """A Rust build, the C oracle it is scored against, and where it runs."""
    oracle: baseline.Oracle
    build: pathlib.Path
    # Its own target directory, so neither build undoes the other's.
    target: pathlib.Path
    features: tuple
    # Built without the crates' default features, `features` naming all.
    no_default: bool = False
    # The environment its cargo build runs with, besides the process's.
    env: tuple = ()

    @property
    def results(self):
        return self.build / "score"

    @property
    def cargo_out(self):
        return self.target / "debug"


DEBUG_HOOKS = ("curl-sys-abi/debug-hooks", "curl-tool/debug-hooks")
RUST = Leg(baseline.REFERENCE, ROOT / "build" / "rust",
           ROOT / "build" / "target", DEBUG_HOOKS)
THREADED = Leg(baseline.THREADED, ROOT / "build" / "rust-threaded",
               ROOT / "build" / "target-threaded",
               DEBUG_HOOKS + ("curl-sys-abi/threaded-resolver",
                              "curl-tool/threaded-resolver"))
# The default leg's build, against the C build with libssh.
LIBSSH = Leg(baseline.LIBSSH, ROOT / "build" / "rust-libssh",
             ROOT / "build" / "target", DEBUG_HOOKS)
# libssh2 in place of libssh, against the reference build, which has it.
LIBSSH2 = Leg(baseline.REFERENCE, ROOT / "build" / "rust-libssh2",
              ROOT / "build" / "target-libssh2",
              DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                  for crate in ("curl-sys-abi", "curl-tool")
                                  for feature in ("c-ares", "openssl",
                                                  "libssh2")),
              no_default=True)
# GnuTLS in place of OpenSSL, and libssh2 and c-ares as the C build with
# GnuTLS has them, against that build.
GNUTLS = Leg(baseline.GNUTLS, ROOT / "build" / "rust-gnutls",
             ROOT / "build" / "target-gnutls",
             DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                 for crate in ("curl-sys-abi", "curl-tool")
                                 for feature in ("c-ares", "gnutls",
                                                 "libssh2")),
             no_default=True)
# mbedTLS in place of OpenSSL, likewise.
MBEDTLS = Leg(baseline.MBEDTLS, ROOT / "build" / "rust-mbedtls",
              ROOT / "build" / "target-mbedtls",
              DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                  for crate in ("curl-sys-abi", "curl-tool")
                                  for feature in ("c-ares", "mbedtls",
                                                  "libssh2")),
              no_default=True)
# wolfSSL in place of OpenSSL, likewise.
WOLFSSL = Leg(baseline.WOLFSSL, ROOT / "build" / "rust-wolfssl",
              ROOT / "build" / "target-wolfssl",
              DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                  for crate in ("curl-sys-abi", "curl-tool")
                                  for feature in ("c-ares", "wolfssl",
                                                  "libssh2")),
              no_default=True)
# GNU GSS in place of MIT krb5, the rest as the reference build, against
# the C build with it.
GNUGSS = Leg(baseline.GNUGSS, ROOT / "build" / "rust-gnugss",
             ROOT / "build" / "target-gnugss",
             DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                 for crate in ("curl-sys-abi", "curl-tool")
                                 for feature in ("c-ares", "openssl",
                                                 "libssh2", "gnu-gss")),
             no_default=True)
# Rustls in place of OpenSSL, likewise.
RUSTLS = Leg(baseline.RUSTLS, ROOT / "build" / "rust-rustls",
             ROOT / "build" / "target-rustls",
             DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                 for crate in ("curl-sys-abi", "curl-tool")
                                 for feature in ("c-ares", "rustls",
                                                 "libssh2")),
             no_default=True)


def fork_leg(oracle):
    """
    Return the OpenSSL backend over the oracle's OpenSSL fork, linked statically
    from where deps.py built it (openssl-sys's `OPENSSL_DIR`), with the
    ngtcp2 built for it, and libssh2 and c-ares as that C build has them.
    """
    fork = oracle.fork
    return Leg(oracle, ROOT / "build" / f"rust-{fork}",
               ROOT / "build" / f"target-{fork}",
               DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                   for crate in ("curl-sys-abi", "curl-tool")
                                   for feature in ("c-ares", "openssl",
                                                   "libssh2")),
               no_default=True,
               env=(("OPENSSL_DIR", str(baseline.deps.fork_dir(fork))),
                    ("OPENSSL_STATIC", "1"),
                    ("CURL_NGTCP2_DIR",
                     str(baseline.deps.fork_ngtcp2_dir(fork)))))


# quiche over the OpenSSL backend's BoringSSL, the one quiche's build
# makes, linked statically.
QUICHE = Leg(baseline.QUICHE, ROOT / "build" / "rust-quiche",
             ROOT / "build" / "target-quiche",
             DEBUG_HOOKS + tuple(f"{crate}/{feature}"
                                 for crate in ("curl-sys-abi", "curl-tool")
                                 for feature in ("c-ares", "quiche",
                                                 "libssh2")),
             no_default=True,
             env=(("OPENSSL_DIR", str(baseline.deps.quiche_boringssl())),
                  ("OPENSSL_STATIC", "1")))


AWSLC = fork_leg(baseline.AWSLC)
BORINGSSL = fork_leg(baseline.BORINGSSL)
def git(*args):
    return subprocess.run(["git", "-C", str(ROOT), *args], check=True,
                          capture_output=True, text=True).stdout.strip()


def overlay(root, src, dst, skip):
    """Link every entry of `src`, under `root`, into `dst`, but `skip`."""
    dst.mkdir(parents=True)
    for entry in sorted(src.iterdir()):
        rel = str(entry.relative_to(root))
        if rel in skip or re.match(r"^lib/libcurl.*\.(so|dylib)", rel):
            continue
        if rel in DESCEND:
            overlay(root, entry, dst / entry.name, skip)
        else:
            (dst / entry.name).symlink_to(entry)


def build_stub(leg):
    """Build a library exporting the C build's symbols, each aborting."""
    lib = json.loads((common.INVENTORY / f"{leg.oracle.inventory}.json")
                     .read_text())
    symbols = lib["data"]["library"]["symbols"]
    check("curl_easy_init" in symbols, "baseline has no curl_easy_init")
    stub = leg.build / "stub"
    stub.mkdir()
    (stub / "stub.c").write_text(
        "#include <stdlib.h>\n" + "".join(
            f"void {s}(void);\nvoid {s}(void) {{ abort(); }}\n"
            for s in symbols))
    out = stub / SONAME
    subprocess.run(["cc", "-shared", "-fPIC", f"-Wl,-soname,{SONAME}",
                    "-o", str(out), str(stub / "stub.c")], check=True)
    return out


def assemble(leg, lib, tool):
    """Build the Rust crates and lay out the leg's build tree."""
    cargo = subprocess.run(
        ["cargo", "build", "-p", "curl-sys-abi", "-p", "curl-tool",
         "--target-dir", str(leg.target), "--features",
         ",".join(leg.features),
         *(["--no-default-features"] if leg.no_default else [])],
        cwd=ROOT, check=False, env={**os.environ, **dict(leg.env)})
    check(cargo.returncode == 0, "cargo build failed")
    c_build = leg.oracle.build
    if leg.build.exists():
        shutil.rmtree(leg.build)
    overlay(c_build, c_build, leg.build,
            NOT_LINKED if lib == "c" else NOT_LINKED | UNIT_PROGRAMS)
    library = {"rust": leg.cargo_out / "libcurl.so",
               "c": next(c_build.glob("lib/libcurl-d.so.*.*.*")),
               "stub": None}[lib] or build_stub(leg)
    shutil.copy2(library, leg.build / "lib" / SONAME)
    # The C programs find the leg's library whatever their environment:
    # pytest runs a client with only the variables a test names, so the
    # C build's lib in their RUNPATH would load the C library.
    libtests = leg.build / "tests/libtest/libtests"
    shutil.copy2(c_build / "tests/libtest/libtests", libtests)
    own_runpath(libtests, c_build / "lib", "$ORIGIN/../../lib")
    tools = {"rust": leg.cargo_out, "c": c_build / "src"}[tool]
    # curlinfo reports the build's features, which runtests runs tests
    # for: always ours, as every arm has a Rust part under test and a
    # test of a feature it lacks says nothing of the C part.
    for name, built in (("curl", tools), ("curlinfo", leg.cargo_out)):
        shutil.copy2(built / name, leg.build / "src" / name)
        # C's curlinfo links no libcurl, so has no RUNPATH to it.
        if tool == "c" and needs_libcurl(leg.build / "src" / name):
            own_runpath(leg.build / "src" / name, c_build / "lib",
                        "$ORIGIN/../lib")


def own_runpath(binary, c_lib, ours):
    """
    Point `binary`'s RUNPATH entry `c_lib` at `ours` instead, in place.

    The new string is no longer than the old, so it is written over it in
    the dynamic string table and padded with NULs.
    """
    data = bytearray(binary.read_bytes())
    check(data[:4] == b"\x7fELF" and data[4] == 2 and data[5] == 1,
          f"{binary} is not a little-endian ELF64 file")
    shoff, = struct.unpack_from("<Q", data, 0x28)
    shentsize, shnum = struct.unpack_from("<HH", data, 0x3A)

    def section(i):
        # sh_type, sh_offset, sh_size, sh_link
        base = shoff + i * shentsize
        kind, = struct.unpack_from("<I", data, base + 4)
        offset, size = struct.unpack_from("<QQ", data, base + 24)
        link, = struct.unpack_from("<I", data, base + 40)
        return kind, offset, size, link

    dynamic = [section(i) for i in range(shnum) if section(i)[0] == 6]
    check(len(dynamic) == 1, f"{binary} has no dynamic section")
    _, offset, size, link = dynamic[0]
    strtab = section(link)[1]
    found = 0
    for at in range(offset, offset + size, 16):
        tag, value = struct.unpack_from("<qQ", data, at)
        if tag not in (15, 29):  # DT_RPATH, DT_RUNPATH
            continue
        start = strtab + value
        end = data.index(0, start)
        old = data[start:end].decode()
        new = ":".join(ours if part == str(c_lib) else part
                       for part in old.split(":"))
        check(new != old, f"{binary}'s RUNPATH {old} names no {c_lib}")
        check(len(new) <= len(old), f"{new} is longer than {old}")
        data[start:end] = new.encode().ljust(end - start, b"\0")
        found += 1
    check(found == 1, f"{binary} has {found} RUNPATH entries, not 1")
    binary.write_bytes(data)


def environment(leg):
    """Return the environment the suites run with in the leg's tree."""
    return {**os.environ, **leg.oracle.suite_env,
            "LD_LIBRARY_PATH": str(leg.build / "lib")}


def needs_libcurl(binary):
    """Whether `binary` names SONAME among the libraries it needs."""
    needed = subprocess.run(["readelf", "-d", str(binary)], check=True,
                            capture_output=True, text=True).stdout
    return f"[{SONAME}]" in needed


def resolved_libcurl(binary, env):
    """Return the file `binary` loads for SONAME under `env`, or None."""
    if not needs_libcurl(binary):
        return None
    ldd = subprocess.run(["ldd", str(binary)], env=env, check=True,
                         capture_output=True, text=True).stdout
    m = re.search(rf"^\s*{re.escape(SONAME)} => (\S+)", ldd, re.MULTILINE)
    check(m is not None, f"ldd does not resolve {SONAME} for {binary}")
    return pathlib.Path(m.group(1)).resolve()


def check_loading(leg, tool):
    """
    Fail unless the library in the leg has libcurl's soname, and the test
    programs and tool load it.

    The C test programs carry a RUNPATH to the C build's lib, which the
    leg's copies have pointed at the leg's own: pytest runs a client with
    only the variables a test names, so they must load the leg's library
    without the environment too. As a positive control, the C build's own
    libtests without it must find the C library.
    """
    ours = (leg.build / "lib" / SONAME).resolve()
    # The library names itself as the programs ask for it: a soname a
    # dependency's build gave it (quiche's `libquiche.so.0`) would have a
    # program linked against it ask for that library instead.
    named = subprocess.run(["readelf", "-d", str(ours)], check=True,
                           capture_output=True, text=True).stdout
    m = re.search(r"Library soname: \[(.*?)\]", named)
    check(m is not None and m.group(1) == SONAME,
          f"{ours} has the soname {m and m.group(1)}, not {SONAME}")
    libtests = leg.build / "tests/libtest/libtests"
    bare = {k: v for k, v in os.environ.items() if k != "LD_LIBRARY_PATH"}
    for env in (environment(leg), bare):
        check(resolved_libcurl(libtests, env) == ours,
              f"{libtests} does not load {ours}")
    c_lib = resolved_libcurl(leg.oracle.build / "tests/libtest/libtests",
                             bare)
    check(c_lib is not None and c_lib.is_relative_to(leg.oracle.build),
          f"the C build's libtests loads {c_lib}, not "
          f"{leg.oracle.build}'s")
    curl = resolved_libcurl(leg.build / "src/curl", environment(leg))
    if tool == "c":
        check(curl == ours, f"src/curl loads {curl}, not {ours}")
        curl = resolved_libcurl(leg.build / "src/curl", bare)
        check(curl == ours, f"src/curl without the environment loads "
              f"{curl}, not {ours}")
    else:
        check(curl is None, f"the Rust tool loads {curl}")
    if leg is QUICHE:
        check_one_boringssl(leg)


def check_one_boringssl(leg):
    """
    Fail unless the library and the tool each hold one BoringSSL, linked
    in, and do not load quiche's library. (The system's OpenSSL is loaded
    for libssh2 and libldap, as in the C build; neither is asked for TLS.)

    A second copy (the `boring` crate's) would leave quiche and the
    OpenSSL backend each calling its own; as a positive control, the
    library must define BoringSSL's own `SSL_CTX_new` and `CRYPTO_BUFFER_new`.
    """
    for binary in (leg.build / "lib" / SONAME, leg.build / "src/curl"):
        binary = binary.resolve()
        syms = subprocess.run(["nm", "--defined-only", str(binary)],
                              check=True, capture_output=True,
                              text=True).stdout.split()
        for sym in ("SSL_CTX_new", "CRYPTO_BUFFER_new", "quiche_version"):
            n = syms.count(sym)
            check(n == 1, f"{binary} defines {sym} {n} times, not once")
        ldd = subprocess.run(["ldd", str(binary)], check=True,
                             capture_output=True, text=True).stdout
        check("libquiche" not in ldd, f"{binary} loads libquiche")


def tree_check(test):
    """
    Whether a test checks the C tree rather than the build.

    Such perl-script tests read sources and built docs; they pass or fail
    whatever library and tool are installed.
    """
    return (test["runner"] == "perl-script"
            and "%CURL" not in (test.get("command") or ""))


def check_replacements():
    """Each test replaced by a Rust test names one that exists."""
    for n, (path, func) in suite.REPLACED.items():
        source = ROOT / path
        check(source.exists() and f"fn {func}(" in source.read_text(),
              f"test {n} is replaced by {path}::{func}, which does not exist")


def check_known():
    """Each known difference is in the section of DIVERGENCE.md it names."""
    text = "\n" + (ROOT / "DIVERGENCE.md").read_text()
    for test, title in suite.KNOWN.items():
        _, found, rest = text.partition(f"\n## {title}\n")
        name = str(test).rpartition("::")[2]
        check(found and re.search(rf"\b{name}\b", rest.partition("\n## ")[0]),
              f"test {name} is a known difference, which the section "
              f"\"{title}\" of DIVERGENCE.md does not name")


def compare(now, base, tests):
    """Classify each result against the baseline's."""
    check_replacements()
    check_known()
    classes = {}
    for n, b in base.items():
        r = now[n]["result"]
        if n in suite.REPLACED:
            cls = f"replaced by a Rust test, {r}"
        elif tests[n]["runner"] in UNIT_RUNNERS:
            cls = f"C unit program, {r}"
        elif tree_check(tests[n]):
            cls = f"C tree check, {r}"
        elif n in suite.KNOWN and (b["result"], r) == ("ok", "failed"):
            cls = KNOWN
        elif b["result"] == "ok":
            cls = {"ok": "passes", "failed": "fails"}.get(r, "absent")
        elif r == "ok":
            cls = "newly passes"
        elif r == b["result"]:
            cls = f"{r} on both"
        else:
            # Run where C's was not, or skipped where C's failed: a
            # failure here must not read as C's skip.
            cls = f"{r}, {b['result']} on C"
        classes.setdefault(cls, []).append(n)
    return classes


def compare_pytest(now, base):
    classes = {}
    for case, b in base.items():
        r = now.get(case, {"outcome": "not collected"})["outcome"]
        if (case.partition("[")[0] in suite.KNOWN
                and (b["outcome"], r) == ("passed", "failed")):
            cls = KNOWN
        elif b["outcome"] == "passed":
            cls = {"passed": "passes", "skipped": "absent",
                   "not collected": "absent"}.get(r, "fails")
        elif r == "passed":
            cls = "newly passes"
        elif r == b["outcome"]:
            cls = f"{r} on both"
        else:
            cls = f"{r}, {b['outcome']} on C"
        classes.setdefault(cls, []).append(case)
    for case in sorted(set(now) - set(base)):
        classes.setdefault("not in baseline", []).append(case)
    return classes


def report(leg):
    meta = json.loads((leg.results / "run.json").read_text())
    check(meta["c-commit"] == common.c_commit(),
          f"results are for C commit {meta['c-commit'][:12]}, the tree is at "
          f"{common.c_commit()[:12]}")
    tests = json.loads((common.INVENTORY / "tests.json").read_text())["data"]
    base = json.loads((common.INVENTORY / f"{leg.oracle.inventory}.json")
                      .read_text())["data"]
    now, cases, _ = suite.results(leg.build, leg.results, tests)
    classes = compare(now, {int(n): r for n, r in base["results"].items()},
                      {t["number"]: t for t in tests["tests"]})
    pyclasses = compare_pytest(cases, base["pytest"]["cases"])
    score = {**meta, "runtests": {k: sorted(v) for k, v in classes.items()},
             "pytest": {k: sorted(v) for k, v in pyclasses.items()}}
    (leg.results / "score.json").write_text(json.dumps(score, indent=1) + "\n")

    print(f"lib={meta['lib']} tool={meta['tool']} at {meta['rust-commit']}")
    for name, cls in (("runtests.pl", classes), ("pytest", pyclasses)):
        base_ok = sum(len(cls.get(k, [])) for k in ("passes", "fails",
                                                    "absent", KNOWN))
        known = len(cls.get(KNOWN, []))
        print(f"{name}: {len(cls.get('passes', []))} of {base_ok} passing "
              "on the C build pass"
              + (f", {known} differ on purpose" if known else ""))
        for k in sorted(cls):
            items = sorted(cls[k])
            shown = " ".join(map(str, items[:20]))
            more = f" ... (+{len(items) - 20})" if len(items) > 20 else ""
            print(f"  {k}: {len(items)}: {shown}{more}")
    return classes, pyclasses


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[1])
    ap.add_argument("--lib", choices=["rust", "c", "stub"], default="rust")
    ap.add_argument("--tool", choices=["rust", "c"], default="rust")
    ap.add_argument("--threaded", action="store_true")
    ap.add_argument("--libssh", action="store_true")
    ap.add_argument("--libssh2", action="store_true")
    ap.add_argument("--gnutls", action="store_true")
    ap.add_argument("--mbedtls", action="store_true")
    ap.add_argument("--wolfssl", action="store_true")
    ap.add_argument("--gnugss", action="store_true")
    ap.add_argument("--awslc", action="store_true")
    ap.add_argument("--boringssl", action="store_true")
    ap.add_argument("--rustls", action="store_true")
    ap.add_argument("--quiche", action="store_true")
    ap.add_argument("--report", action="store_true")
    args = ap.parse_args()
    leg = (THREADED if args.threaded else LIBSSH if args.libssh
           else LIBSSH2 if args.libssh2 else GNUTLS if args.gnutls
           else MBEDTLS if args.mbedtls
           else WOLFSSL if args.wolfssl else GNUGSS if args.gnugss
           else AWSLC if args.awslc
           else BORINGSSL if args.boringssl
           else RUSTLS if args.rustls
           else QUICHE if args.quiche else RUST)
    if not args.report:
        commit = common.c_commit()
        c_build = leg.oracle.build
        run = json.loads((leg.oracle.results / "run.json").read_text())
        check(run["c-commit"] == commit,
              f"{c_build} was measured at {run['c-commit'][:12]}, the C "
              f"tree is at {commit[:12]}: rerun baseline.py "
              f"{leg.oracle.flag} --run first")
        assemble(leg, args.lib, args.tool)
        check_loading(leg, args.tool)
        dirty = git("status", "--porcelain", "--untracked-files=no", "--",
                    *common.rewrite_paths("inventory"))
        meta = suite.run(leg.build, leg.results, environment(leg))
        (leg.results / "run.json").write_text(json.dumps({
            "c-commit": commit,
            "rust-commit": git("rev-parse", "HEAD")[:12]
            + ("-dirty" if dirty else ""),
            "lib": args.lib, "tool": args.tool, **meta}, indent=1) + "\n")
    report(leg)


if __name__ == "__main__":
    main()
