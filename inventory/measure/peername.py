#!/usr/bin/env python3
"""
Check what each TLS backend decides of the peer's name, on both legs.

One table of certificates, all issued by one CA made for the run, is
served by `openssl s_server` (one per certificate, TCP), `nghttpx` (one per
certificate, QUIC) and a small HTTPS CONNECT proxy (for an origin's TLS
inside a proxy's). A probe over libcurl (peername.c) runs every case of
the table against each backend's C build and its Rust build, the same
probe loading either library: a case is a URL, the CA (a file, a blob,
or another CA), the settings of `CURLOPT_SSL_VERIFYPEER` and
`CURLOPT_SSL_VERIFYHOST` (or their proxy twins), a pinned key, HTTP/3
alone, or a second transfer on a fresh connection. Every leaf chains to
the CA passed unless the case says otherwise, so a refusal is the name's.

The sets of cases:

  direct   each certificate and host pair, the four verify settings
  proxy    the same pairs as an HTTPS proxy's name, its four settings
  h3       the same pairs over QUIC (not IPv6, which nghttpx does not
           answer on here), on the backends with HTTP/3
  extra    right and wrong name, by name and by address: an untrusted
           CA, a pin (right or not), a CA blob, the origin insecure and
           the proxy strict, a loose transfer then a strict one on a new
           connection, the same transfer twice; over QUIC too
  nested   five shapes of proxy and origin certificate, the sixteen
           combinations of the two pairs of settings
  cnzero   a common name holding a zero byte, the chain verified or not

A cell is a case on one backend: each transfer's result code, an option
the library refused (`setopt:pin=4`), and `+reused` where a transfer
traced that it resumed a session. The check fails when

  - a cell differs between the C and the Rust leg, unless the expected
    table records the two sides apart (`C|Rust`) and an `allow` line of
    kind `rc` names that cell with its reason;
  - the error messages of the two legs differ (ports and times masked),
    unless an `allow` line of kind `msg` names the cell;
  - a cell differs from the expected table, or has no row in it;
  - a run timed out, failed, or loaded another library than its leg's
    (the probe prints the path the kernel mapped).

As a positive control, the OpenSSL leg must accept `a.pn.test` with its
certificate and refuse it with `b.pn.test`'s on both legs, and every
comparison is run again with one Rust cell changed, which must be
reported.

The expected table is peername-expected.txt beside this script: a row per
case, a column per backend, `-` where a backend does not run the case;
then the `allow` lines, a reason each (a DIVERGENCE.md section, or
`owner-pending:` with what is pending).

  peername.py                       run every case, then check
  peername.py --sets direct,h3      some sets only
  peername.py --backends gnutls     some backends only
  peername.py --rust-lib gnutls=PATH  a Rust leg's library from elsewhere
  peername.py --cargo DIR           build each Rust leg's library from
                                    this tree into DIR first (score.py's
                                    features), and run those
  peername.py --check               check the stored run again
  peername.py --record              write the expected table from the
                                    stored run, keeping the allow lines

The C legs are the oracles' builds (build/c, build/c-<backend>), the Rust
legs score.py's layout of them (build/rust, build/rust-<backend>), so run
it after the score. `--build` names another build directory. Results go to
build/peername (`--out`): results.tsv, every probe's output, report.txt.
"""

from __future__ import annotations

import argparse
import base64
import concurrent.futures
import datetime
import fnmatch
import hashlib
import os
import pathlib
import re
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "gen"))
from common import ROOT, check

MEASURE = pathlib.Path(__file__).resolve().parent
EXPECTED = MEASURE / "peername-expected.txt"
PROBE = MEASURE / "peername.c"

# backend: (C build, Rust build, score.py's leg, runs HTTP/3)
BACKENDS = {
    "openssl": ("c", "rust", "RUST", True),
    "awslc": ("c-awslc", "rust-awslc", "AWSLC", True),
    "quiche": ("c-quiche", "rust-quiche", "QUICHE", True),
    "gnutls": ("c-gnutls", "rust-gnutls", "GNUTLS", True),
    "mbedtls": ("c-mbedtls", "rust-mbedtls", "MBEDTLS", False),
    "wolfssl": ("c-wolfssl", "rust-wolfssl", "WOLFSSL", True),
    "rustls": ("c-rustls", "rust-rustls", "RUSTLS", False),
}
SETS = ("direct", "proxy", "h3", "extra", "nested", "cnzero")
SONAME = "libcurl-d.so.4"


def dns_der(*names):
    """Return a subjectAltName of DNS names given as bytes, zero bytes and all."""
    body = b"".join(bytes([0x82, len(n)]) + n for n in names)
    return "DER:" + (bytes([0x30, len(body)]) + body).hex()


X = "/CN=x.invalid"
# name: (subject, subjectAltName)
CERTS = {
    "good": (X, "DNS:a.pn.test"),
    "wrong": (X, "DNS:b.pn.test"),
    "cnonly": ("/CN=a.pn.test", None),
    "cnsan": ("/CN=a.pn.test", "DNS:b.pn.test"),
    "cnip": ("/CN=a.pn.test", "IP:10.9.9.9"),
    "cnmail": ("/CN=a.pn.test", "email:x@pn.test"),
    "cn2last": ("/CN=b.pn.test/CN=a.pn.test", None),
    "cn2first": ("/CN=a.pn.test/CN=b.pn.test", None),
    "cnwild": ("/CN=*.pn.test", None),
    "wild": (X, "DNS:*.pn.test"),
    "wildtld": (X, "DNS:*.test"),
    "wildpart": (X, "DNS:a*.pn.test"),
    "wildmid": (X, "DNS:a.*.test"),
    "upper": (X, "DNS:A.PN.TEST"),
    "dotsan": (X, "DNS:a.pn.test."),
    "ip": (X, "IP:127.0.0.1"),
    "ipdns": (X, "DNS:127.0.0.1"),
    "ipcn": ("/CN=127.0.0.1", None),
    "ipwrong": (X, "IP:127.0.0.2"),
    "ipwild": (X, "DNS:*.0.0.1"),
    "ip6": (X, "IP:::1"),
    "idn": (X, "DNS:xn--bcher-kva.pn.test"),
    "idnu8": (X, dns_der("bücher.pn.test".encode())),
    "zero": (X, dns_der(b"a.pn.test\x00.b.pn.test")),
    "zerotail": (X, dns_der(b"a.pn.test\x00")),
}
# Common names openssl's -subj cannot carry, made with `cryptography`.
CN_ZERO = {
    "cnplain": "a.pn.test",
    "cnzero": "a.pn.test\x00.b.pn.test",
    "cnzerotail": "a.pn.test\x00",
}
A = ["a.pn.test", "a.pn.test."]
IDN = ["xn--bcher-kva.pn.test"]
# (certificate, URL host, names resolved to the server)
PAIRS = [
    ("good", "a.pn.test", A), ("good", "A.PN.TEST", A),
    ("good", "a.pn.test.", A), ("good", "b.pn.test", ["b.pn.test"]),
    ("wrong", "a.pn.test", A), ("cnonly", "a.pn.test", A),
    ("cnsan", "a.pn.test", A), ("cnip", "a.pn.test", A),
    ("cnmail", "a.pn.test", A), ("cn2last", "a.pn.test", A),
    ("cn2first", "a.pn.test", A), ("cnwild", "a.pn.test", A),
    ("wild", "a.pn.test", A), ("wild", "x.a.pn.test", ["x.a.pn.test"]),
    ("wild", "pn.test", ["pn.test"]), ("wild", "bücher.pn.test", IDN),
    ("wildtld", "pn.test", ["pn.test"]), ("wildtld", "a.pn.test", A),
    ("wildpart", "a.pn.test", A), ("wildpart", "ab.pn.test", ["ab.pn.test"]),
    ("wildmid", "a.pn.test", A), ("upper", "a.pn.test", A),
    ("dotsan", "a.pn.test", A), ("dotsan", "a.pn.test.", A),
    ("ip", "127.0.0.1", []), ("ip", "a.pn.test", A),
    ("ipdns", "127.0.0.1", []), ("ipcn", "127.0.0.1", []),
    ("ipwrong", "127.0.0.1", []), ("ipwild", "127.0.0.1", []),
    ("ip6", "[::1]", []),
    ("idn", "bücher.pn.test", IDN), ("idn", "xn--bcher-kva.pn.test", IDN),
    ("idnu8", "bücher.pn.test", IDN),
    ("zero", "a.pn.test", A), ("zerotail", "a.pn.test", A),
]
SETTINGS = [(1, 2), (1, 0), (0, 2), (0, 0)]
# The nested shapes: (label, proxy host, proxy cert, origin host, origin
# cert). The proxy's certificate names a.pn.test, the origin's b.pn.test.
SHAPES = [
    ("both-right", "a.pn.test", "good", "b.pn.test", "wrong"),
    ("origin-wrong-name", "a.pn.test", "good", "c.pn.test", "wrong"),
    ("proxy-wrong-name", "c.pn.test", "good", "b.pn.test", "wrong"),
    ("proxy-shows-origin-cert", "a.pn.test", "wrong", "b.pn.test", "wrong"),
    ("origin-shows-proxy-cert", "a.pn.test", "good", "b.pn.test", "good"),
]
# The positive control: (case, the OpenSSL leg's cell on both sides).
CONTROL = [("direct good a.pn.test vp=1 vh=2", "0"),
           ("direct wrong a.pn.test vp=1 vh=2", "60")]


def sh(*cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


def make_certs(certs):
    """Make the CA, another CA, one key and a leaf per name, and the pins."""
    certs.mkdir(parents=True)
    for ca in ("ca", "ca2"):
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
           "-keyout", certs / f"{ca}.key", "-out", certs / f"{ca}.pem",
           "-subj", f"/CN=peername {ca}",
           "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign")
    key = certs / "leaf.key"
    sh("openssl", "genrsa", "-out", key, "2048")
    for i, (name, (subject, san)) in enumerate(CERTS.items()):
        ext = ("basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n"
               "extendedKeyUsage=serverAuth\n")
        if san:
            ext += f"subjectAltName={san}\n"
        (certs / f"{name}.ext").write_text(ext)
        sh("openssl", "req", "-new", "-key", key, "-subj", subject,
           "-out", certs / f"{name}.csr")
        sh("openssl", "x509", "-req", "-in", certs / f"{name}.csr",
           "-CA", certs / "ca.pem", "-CAkey", certs / "ca.key",
           "-set_serial", str(1000 + i), "-days", "2",
           "-extfile", certs / f"{name}.ext", "-out", certs / f"{name}.pem")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.x509.oid import NameOID
    ca = x509.load_pem_x509_certificate((certs / "ca.pem").read_bytes())
    ca_key = serialization.load_pem_private_key((certs / "ca.key").read_bytes(), None)
    leaf = serialization.load_pem_private_key(key.read_bytes(), None)
    now = datetime.datetime.now(datetime.timezone.utc)
    for name, cn in CN_ZERO.items():
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn, _validate=False)])
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(ca.subject)
                .public_key(leaf.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1))
                .not_valid_after(now + datetime.timedelta(days=2))
                .add_extension(x509.BasicConstraints(False, None), False)
                .sign(ca_key, hashes.SHA256()))
        (certs / f"{name}.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    for pin, of in (("pin", key), ("pin-other", certs / "ca.key")):
        der = subprocess.run(["openssl", "pkey", "-in", of, "-pubout", "-outform", "der"],
                             check=True, capture_output=True).stdout
        digest = hashlib.sha256(der).digest()
        (certs / pin).write_text("sha256//" + base64.b64encode(digest).decode())


def free_port(kind, host):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, kind)
    s.bind((host, 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ConnectProxy:
    """
    An HTTPS proxy with one certificate that tunnels CONNECT to the
    port asked for on 127.0.0.1: an origin's TLS inside a proxy's."""

    def __init__(self, cert, key):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(cert, key)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self.accept, daemon=True).start()

    def accept(self):
        while True:
            try:
                raw, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self.handle, args=(raw,), daemon=True).start()

    @staticmethod
    def relay(a, b):
        try:
            while data := a.recv(65536):
                b.sendall(data)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def handle(self, raw):
        try:
            tls = self.ctx.wrap_socket(raw, server_side=True)
            head = b""
            while b"\r\n\r\n" not in head:
                data = tls.recv(4096)
                if not data:
                    return
                head += data
            m = re.match(rb"CONNECT \S+:(\d+) ", head)
            if not m:
                tls.sendall(b"HTTP/1.1 400 no\r\n\r\n")
                return
            up = socket.create_connection(("127.0.0.1", int(m.group(1))))
            tls.sendall(b"HTTP/1.1 200 ok\r\n\r\n")
            threading.Thread(target=self.relay, args=(up, tls), daemon=True).start()
            self.relay(tls, up)
        except (OSError, ssl.SSLError):
            pass
        finally:
            raw.close()


class Servers:
    """The servers of one run, each certificate's, stopped by pid."""

    def __init__(self, work, quic):
        self.procs = []
        self.tcp, self.udp, self.proxy = {}, {}, {}
        certs, logs = work / "certs", work / "logs"
        logs.mkdir(exist_ok=True)
        for name in [*CERTS, *CN_ZERO]:
            host = "::1" if name == "ip6" else "127.0.0.1"
            port = free_port(socket.SOCK_STREAM, host)
            self.tcp[name] = port
            accept = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            self.start(logs / f"s_server-{name}.log",
                       "openssl", "s_server", "-accept", accept,
                       "-cert", certs / f"{name}.pem", "-key", certs / "leaf.key",
                       "-www", "-naccept", "1000000")
            if quic and name in CERTS and name != "ip6":
                port = free_port(socket.SOCK_DGRAM, host)
                self.udp[name] = port
                self.start(logs / f"nghttpx-{name}.log",
                           "nghttpx", "-f", f"{host},{port};quic", "-b", "127.0.0.1,9",
                           "--no-quic-bpf", "--workers=1",
                           certs / "leaf.key", certs / f"{name}.pem")
        for name in ("good", "wrong"):
            self.proxy[name] = ConnectProxy(certs / f"{name}.pem", certs / "leaf.key")
        time.sleep(1.5)
        for p in self.procs:
            check(p.poll() is None, f"a server died: {p.args}")

    def start(self, log, *cmd):
        with open(log, "w") as out:
            self.procs.append(subprocess.Popen(
                [str(c) for c in cmd], stdin=subprocess.DEVNULL, stdout=out, stderr=out))

    def stop(self):
        for p in self.procs:
            p.kill()
        for p in self.procs:
            p.wait()
        for proxy in self.proxy.values():
            proxy.sock.close()


class Case:
    """One case: its set, its key in the table, the probe's arguments."""

    def __init__(self, set_, key, args, quic=False):
        self.set, self.key, self.args, self.quic = set_, key, args, quic


def cases(sets, servers, certs):
    ca, ca2 = f"ca={certs / 'ca.pem'}", f"ca={certs / 'ca2.pem'}"
    pca = f"pca={certs / 'ca.pem'}"
    out = []

    def resolve(names, port):
        return [f"resolve={n}:{port}:127.0.0.1" for n in names]

    for cert, host, names in PAIRS:
        tcp, udp = servers.tcp[cert], servers.udp.get(cert)
        for vp, vh in SETTINGS:
            setting = f"vp={vp} vh={vh}"
            key = f"{cert} {host} {setting}"
            if "direct" in sets:
                out.append(Case("direct", f"direct {key}", [
                    f"url=https://{host}:{tcp}/", ca, f"vp={vp}", f"vh={vh}",
                    *resolve(names, tcp)]))
            if "proxy" in sets:
                out.append(Case("proxy", f"proxy {key}", [
                    "url=http://origin.pn.test/", f"proxy=https://{host}:{tcp}", pca,
                    f"pvp={vp}", f"pvh={vh}", *resolve(names, tcp)]))
            if "h3" in sets and udp:
                out.append(Case("h3", f"h3 {key}", [
                    f"url=https://{host}:{udp}/", "h3=1", ca, f"vp={vp}", f"vh={vh}",
                    *resolve(names, udp)], quic=True))
    if "extra" in sets:
        pin = "pin=" + (certs / "pin").read_text()
        ppin = "ppin=" + (certs / "pin").read_text()
        other = "pin=" + (certs / "pin-other").read_text()
        blob, pblob = f"cablob={certs / 'ca.pem'}", f"pcablob={certs / 'ca.pem'}"
        for cert, host in (("good", "a.pn.test"), ("wrong", "a.pn.test"),
                           ("ip", "127.0.0.1"), ("ipwrong", "127.0.0.1")):
            tcp, udp = servers.tcp[cert], servers.udp[cert]
            res, qres = resolve(A, tcp), resolve(A, udp)
            url, qurl = f"url=https://{host}:{tcp}/", [f"url=https://{host}:{udp}/", "h3=1"]
            purl = ["url=http://origin.pn.test/", f"proxy=https://{host}:{tcp}"]
            for vp, vh in SETTINGS:
                v, pv = [f"vp={vp}", f"vh={vh}"], [f"pvp={vp}", f"pvh={vh}"]
                loose, nohost = ["vp=0", "vh=0"], ["vp=1", "vh=0"]
                again = ["--next", "fresh=1"]
                tcp_cases = {
                    "direct+untrustedca": [url, ca2, *v, *res],
                    "direct+pin": [url, ca, pin, *v, *res],
                    "direct+pin+untrustedca": [url, ca2, pin, *v, *res],
                    "direct+otherpin": [url, ca, other, *v, *res],
                    "direct+cablob": [url, blob, *v, *res],
                    "proxy+untrustedca": [*purl, f"pca={certs / 'ca2.pem'}", *pv, *res],
                    "proxy+pin": [*purl, pca, ppin, *pv, *res],
                    "proxy+cablob": [*purl, pblob, *pv, *res],
                    # The origin's settings must not loosen the proxy's.
                    "proxy+origin-insecure": [*purl, pca, *loose, *pv, *res],
                    # Loose first, then strict on a new connection: a
                    # session the first kept must not open the second.
                    "direct+resume-after-loose": [url, "v=1", ca, *loose, *res, *again, *v],
                    "direct+resume-after-nohost": [url, "v=1", ca, *nohost, *res, *again, *v],
                    "direct+early-after-loose":
                        [url, "v=1", ca, "early=1", *loose, *res, *again, *v],
                    # The same twice: the second may resume.
                    "direct+twice": [url, "v=1", ca, *v, *res, *again],
                    "direct+twice-early": [url, "v=1", "early=1", ca, *v, *res, *again],
                }
                quic_cases = {
                    "h3+twice": [*qurl, "v=1", "early=1", ca, *v, *qres, *again],
                    "h3+untrustedca": [*qurl, ca2, *v, *qres],
                    "h3+pin": [*qurl, ca, pin, *v, *qres],
                    "h3+resume-after-loose": [*qurl, "v=1", ca, *loose, *qres, *again, *v],
                    "h3+early-after-loose":
                        [*qurl, "v=1", ca, "early=1", *loose, *qres, *again, *v],
                }
                setting = f"vp={vp} vh={vh}"
                for path, args in tcp_cases.items():
                    out.append(Case("extra", f"{path} {cert} {host} {setting}", args))
                for path, args in quic_cases.items():
                    out.append(Case("extra", f"{path} {cert} {host} {setting}", args, quic=True))
    if "nested" in sets:
        both = [(1, 2), (0, 2), (1, 0), (0, 0)]
        for label, ph, pc, oh, oc in SHAPES:
            pp, op = servers.proxy[pc].port, servers.tcp[oc]
            for pvp, pvh in both:
                for vp, vh in both:
                    out.append(Case("nested", f"nested {label} {ph}>{oh} "
                                    f"pvp={pvp} pvh={pvh} vp={vp} vh={vh}", [
                                        f"url=https://{oh}:{op}/", f"proxy=https://{ph}:{pp}",
                                        ca, pca, f"vp={vp}", f"vh={vh}",
                                        f"pvp={pvp}", f"pvh={pvh}",
                                        *resolve([ph], pp), *resolve([oh], op)]))
    if "cnzero" in sets:
        out.extend(Case("cnzero", f"cnzero {cert} a.pn.test vp={vp} vh=2", [
            f"url=https://a.pn.test:{servers.tcp[cert]}/", ca, f"vp={vp}", "vh=2",
            *resolve(["a.pn.test"], servers.tcp[cert])])
            for cert in CN_ZERO for vp in (1, 0))
    return out


def libraries(args):
    """{backend: {"c": library, "rust": library}}, each a real path."""
    libs = {}
    given = dict(item.split("=", 1) for item in args.rust_lib)
    check(set(given) <= set(BACKENDS), f"--rust-lib names no backend: {sorted(given)}")
    for backend in args.backends:
        c_build, rust_build, leg, _ = BACKENDS[backend]
        rust = given.get(backend)
        if rust is None and args.cargo:
            rust = cargo_build(args.cargo, leg)
        if rust is None:
            rust = args.build / rust_build / "lib" / SONAME
        c = args.build / c_build / "lib" / SONAME
        for path in (c, pathlib.Path(rust)):
            check(path.exists(), f"no library at {path}")
        libs[backend] = {"c": c.resolve(), "rust": pathlib.Path(rust).resolve()}
    return libs


def cargo_build(target_root, leg_name):
    """Build curl-sys-abi from this tree as score.py builds the leg."""
    import score
    leg = getattr(score, leg_name)
    target = pathlib.Path(target_root) / leg.target.name
    features = [f for f in leg.features if f.startswith("curl-sys-abi/")]
    cmd = ["cargo", "build", "-p", "curl-sys-abi", "--target-dir", str(target),
           "--features", ",".join(features),
           *(["--no-default-features"] if leg.no_default else [])]
    print("building", leg_name, "into", target, flush=True)
    r = subprocess.run(cmd, check=False, cwd=ROOT, env={**os.environ, **dict(leg.env)})
    check(r.returncode == 0, f"cargo build failed for {leg_name}")
    return target / "debug" / "libcurl.so"


def build_probe(work, build):
    probe = work / "peername"
    sh("cc", "-o", probe, PROBE, f"-I{ROOT / 'include'}", f"-L{build / 'c' / 'lib'}",
       f"-l:{SONAME}")
    return probe


def leg_dir(work, name, library):
    """
    Return a directory holding the leg's library under the name the
    probe asks the loader for, whatever its own soname.
    """
    d = work / "lib" / name
    d.mkdir(parents=True, exist_ok=True)
    link = d / SONAME
    if link.is_symlink():
        link.unlink()
    link.symlink_to(library)
    return d


def masked(text):
    text = re.sub(r"after \d+ ms", "after N ms", text)
    return re.sub(r":\d{2,5}\b", ":PORT", text)


def run_case(probe, libdir, library, case, out):
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C.UTF-8",
           "LD_LIBRARY_PATH": f"{libdir}:{library.parent}"}
    try:
        r = subprocess.run([str(probe), *case.args], check=False, capture_output=True,
                           timeout=60, env=env)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", ""
    stdout = r.stdout.decode(errors="replace")
    stderr = r.stderr.decode(errors="replace")
    out.write(f"### {case.key}\n{stdout}{stderr}")
    lines = stdout.splitlines()
    mapped = [line[4:] for line in lines if line.startswith("MAP ")]
    if not mapped or pathlib.Path(mapped[0]).resolve() != library:
        return f"WRONGLIB {mapped[:1]}", ""
    if r.returncode:
        return f"EXIT {r.returncode}", ""
    setopts = [f"setopt:{m[1]}={m[2]}" for m in
               (re.match(r"SETOPT (\S+) rc=(\d+)", line) for line in lines) if m]
    # Each transfer's result code and message, which may run over lines.
    transfers = []
    for line in lines:
        m = re.match(r"T\d+ rc=(\d+) .*?msg=(.*)", line)
        if m:
            transfers.append([m[1], m[2]])
        elif transfers and not line.startswith(("MAP ", "SETOPT ")):
            transfers[-1][1] += "\n" + line
    rcs = ",".join(rc for rc, _ in transfers)
    if re.search(r"SSL reusing session", stderr):
        rcs += "+reused"
    msg = " | ".join(masked(m).replace("\n", "\\n") for _, m in transfers)
    return " ".join([*setopts, rcs]), msg


def run(args, work):
    if work.exists():
        shutil.rmtree(work)
    work.mkdir(parents=True)
    certs = work / "certs"
    make_certs(certs)
    libs = libraries(args)
    probe = build_probe(work, args.build)
    quic = "h3" in args.sets or "extra" in args.sets
    servers = Servers(work, quic)
    try:
        todo = cases(args.sets, servers, certs)
        if args.cases:
            todo = [c for c in todo if any(fnmatch.fnmatchcase(c.key, g) for g in args.cases)]
        check(todo, "no case selected")

        def leg(item):
            backend, side = item
            library = libs[backend][side]
            libdir = leg_dir(work, f"{side}-{backend}", library)
            rows = []
            with open(work / f"probe-{side}-{backend}.log", "w") as out:
                for case in todo:
                    if case.quic and not BACKENDS[backend][3]:
                        continue
                    cell, msg = run_case(probe, libdir, library, case, out)
                    rows.append((backend, side, case.key, cell, msg))
            return rows
        legs = [(b, s) for b in args.backends for s in ("c", "rust")]
        with concurrent.futures.ThreadPoolExecutor(len(legs)) as ex:
            results = [row for rows in ex.map(leg, legs) for row in rows]
    finally:
        servers.stop()
    with open(work / "results.tsv", "w") as f:
        f.writelines("\t".join(row) + "\n" for row in results)
    return results


def load_results(work):
    rows = []
    for line in (work / "results.tsv").read_text().splitlines():
        backend, side, key, cell, msg = line.split("\t")
        rows.append((backend, side, key, cell, msg))
    return rows


class Expected:
    """The expected table: cells by case and backend, and the allow lines."""

    def __init__(self, path):
        self.columns, self.cells, self.allows, self.head = [], {}, [], []
        if not path.exists():
            return
        for line in path.read_text().splitlines():
            if line.startswith("# case\t"):
                self.columns = line.split("\t")[1:]
                self.head.append(line)
            elif line.startswith("#") or not line.strip():
                if not self.cells and not self.allows:
                    self.head.append(line)
            elif line.startswith("allow\t"):
                _, kind, backend, glob, reason = line.split("\t")
                check(kind in ("rc", "msg"), f"an allow line of no kind: {line}")
                check(reason.strip(), f"an allow line without its reason: {line}")
                if reason.startswith("DIVERGENCE.md: "):
                    section = reason.removeprefix("DIVERGENCE.md: ")
                    check(section in (ROOT / "DIVERGENCE.md").read_text(),
                          f"an allow line resting on no DIVERGENCE.md section: {line}")
                else:
                    check(reason.startswith("owner-pending: "),
                          f"an allow line resting on neither: {line}")
                self.allows.append([kind, backend, glob, reason, 0])
            else:
                key, *cells = line.split("\t")
                check(len(cells) == len(self.columns), f"a row of the wrong width: {line}")
                self.cells[key] = dict(zip(self.columns, cells))

    def allowed(self, kind, backend, key):
        for allow in self.allows:
            if (allow[0] == kind and fnmatch.fnmatchcase(backend, allow[1])
                    and fnmatch.fnmatchcase(key, allow[2])):
                allow[4] += 1
                return True
        return False


def joined(results):
    """Return {(backend, key): {"c": (cell, msg), "rust": (cell, msg)}}."""
    pairs = {}
    for backend, side, key, cell, msg in results:
        pairs.setdefault((backend, key), {})[side] = (cell, msg)
    return pairs


def compare_one(backend, key, sides, expected):
    """Return what is wrong with one cell, as lines; none if nothing."""
    c, rust = sides.get("c"), sides.get("rust")
    if c is None or rust is None:
        return [f"{backend} {key}: one leg did not run"]
    problems = []
    for side, (cell, _) in sides.items():
        if cell.startswith(("TIMEOUT", "WRONGLIB", "EXIT")):
            problems.append(f"{backend} {key}: the {side} leg: {cell}")
    if problems:
        return problems
    got = c[0] if c[0] == rust[0] else f"{c[0]}|{rust[0]}"
    if c[0] != rust[0] and not expected.allowed("rc", backend, key):
        problems.append(f"{backend} {key}: C {c[0]}, Rust {rust[0]}")
    want = expected.cells.get(key, {}).get(backend)
    if want is None:
        problems.append(f"{backend} {key}: not in the expected table (got {got})")
    elif want != got:
        problems.append(f"{backend} {key}: expected {want}, got {got}")
    if c[1] != rust[1] and not expected.allowed("msg", backend, key):
        problems.append(f"{backend} {key}: the messages differ\n    C:    {c[1]}\n"
                        f"    Rust: {rust[1]}")
    return problems


def compare(results, expected, args):
    pairs = joined(results)
    problems = []
    for (backend, key), sides in sorted(pairs.items()):
        problems += compare_one(backend, key, sides, expected)
    # Every cell the table expects of what ran was run.
    ran_sets = {k.split()[0].split("+")[0] for _, k in pairs}
    for key, cells in sorted(expected.cells.items()):
        if key.split()[0].split("+")[0] not in ran_sets or args.cases:
            continue
        for backend in args.backends:
            if cells.get(backend, "-") != "-" and (backend, key) not in pairs:
                problems.append(f"{backend} {key}: expected {cells[backend]}, not run")
    # The control: the harness tells a right name from a wrong one.
    for key, want in CONTROL:
        sides = pairs.get(("openssl", key))
        if sides is None:
            continue
        for side, (cell, _) in sides.items():
            if cell != want:
                problems.append(f"control: openssl {side} {key}: {cell}, not {want}")
    # A planted difference is reported.
    if pairs:
        (backend, key), sides = next(iter(sorted(pairs.items())))
        planted = {**sides, "rust": ("planted", sides["rust"][1])}
        check(compare_one(backend, key, planted, expected),
              "control: a planted difference was not reported")
    full = set(args.backends) == set(BACKENDS) and set(args.sets) == set(SETS) and not args.cases
    if full:
        for kind, backend, glob, _, used in expected.allows:
            if not used:
                problems.append(f"allow {kind} {backend} {glob}: matched nothing")
    return problems


def record(results, expected, args):
    """
    Write the expected table from `results`, the rows and cells not run
    kept as they were, and the allow lines."""
    columns = list(BACKENDS)
    cells = {k: dict(v) for k, v in expected.cells.items()}
    for (backend, key), sides in joined(results).items():
        c, rust = sides["c"][0], sides["rust"][0]
        cells.setdefault(key, {})[backend] = c if c == rust else f"{c}|{rust}"
    head = expected.head or ["# The peer-name case table: see peername.py."]
    head = [line for line in head if not line.startswith("# case\t")]
    lines = [*head, "# case\t" + "\t".join(columns)]
    lines.extend("\t".join([key, *(cells[key].get(b, "-") for b in columns)])
                 for key in sorted(cells))
    lines.append("")
    lines.extend(f"allow\t{kind}\t{backend}\t{glob}\t{reason}"
                 for kind, backend, glob, reason, _ in expected.allows)
    EXPECTED.write_text("\n".join(lines) + "\n")
    print("wrote", EXPECTED, len(cells), "rows")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sets", default=",".join(SETS))
    parser.add_argument("--backends", default=",".join(BACKENDS))
    parser.add_argument("--cases", nargs="*", default=[],
                        help="only the cases whose key matches one of these globs")
    parser.add_argument("--build", type=pathlib.Path, default=ROOT / "build")
    parser.add_argument("--out", type=pathlib.Path, default=None)
    parser.add_argument("--rust-lib", action="append", default=[])
    parser.add_argument("--cargo", type=pathlib.Path)
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    args.sets = args.sets.split(",")
    args.backends = args.backends.split(",")
    check(set(args.sets) <= set(SETS), f"no such set: {args.sets}")
    check(set(args.backends) <= set(BACKENDS), f"no such backend: {args.backends}")
    work = args.out or args.build / "peername"
    results = load_results(work) if args.check or args.record else run(args, work)
    expected = Expected(EXPECTED)
    if args.record:
        record(results, expected, args)
        expected = Expected(EXPECTED)
    problems = compare(results, expected, args)
    pairs = joined(results)
    summary = (f"{len(pairs)} cells ({len({k for _, k in pairs})} cases, "
               f"{len({b for b, _ in pairs})} backends), C and Rust each: "
               f"{len(problems)} problems")
    report = [summary, *problems]
    (work / "report.txt").write_text("\n".join(report) + "\n")
    print("\n".join(report[:200]))
    sys.exit(1 if problems else 0)


if __name__ == "__main__":
    main()
