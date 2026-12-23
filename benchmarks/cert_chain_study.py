#!/usr/bin/env python3
"""
Option C: certificate chain size and TLS 1.3 handshake size for classical vs post-quantum signatures.

For each signature algorithm it builds a 3-level chain (root CA -> intermediate CA -> server leaf) with OpenSSL 3.5,
starts a local `openssl s_server`, and runs full TLS 1.3 handshakes through a small byte-counting TCP relay.
It records: DER size of each certificate, bytes server->client and client->server for the whole handshake,
and the median handshake time. Key exchange is varied too (X25519 vs hybrid X25519MLKEM768).

Byte counts cover the whole TCP connection (handshake plus the server's session tickets, which are the same
for every row), so use differences between rows, and `chain_sent_B` for the certificates alone.
The chain sent is leaf + intermediate (the root is already in the client's trust store).

Needs OpenSSL >= 3.5 (native ML-DSA + ML-KEM). Set OPENSSL_BIN if it is not the default `openssl`.
Run:  python benchmarks/cert_chain_study.py --runs 30 --out data/cert_chain_results.csv
"""
import argparse, csv, os, re, socket, statistics, subprocess, tempfile, threading, time, json

OPENSSL = os.environ.get("OPENSSL_BIN", "openssl")
SIGS = {  # name -> openssl genpkey args
    "RSA-2048":   ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    "ECDSA-P256": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "ML-DSA-44":  ["-algorithm", "ML-DSA-44"],
    "ML-DSA-65":  ["-algorithm", "ML-DSA-65"],
    "ML-DSA-87":  ["-algorithm", "ML-DSA-87"],
}
KEX = ["X25519", "X25519MLKEM768"]
INIT_CWND_BYTES = 10 * 1460   # typical TCP initial congestion window (10 segments, MSS 1460)


MINIMAL_CONF = "[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=x\n"


def sh(*a, **k):
    return subprocess.run([OPENSSL, *a], check=True, capture_output=True, **k)


def der_size(pem):
    return len(sh("x509", "-in", pem, "-outform", "DER").stdout)


def build_chain(d, sig):
    """Root -> intermediate -> leaf (CN=localhost). Returns paths and cert sizes."""
    P = lambda n: os.path.join(d, f"{sig}_{n}")
    for n in ("root", "int", "leaf"):
        sh("genpkey", *SIGS[sig], "-out", P(n + ".key"))
    sh("req", "-x509", "-new", "-key", P("root.key"), "-subj", "/CN=Study Root", "-days", "3650", "-out", P("root.pem"),
       "-addext", "basicConstraints=critical,CA:TRUE")
    for n, signer, subj, ca in (("int", "root", "/CN=Study Intermediate", "CA:TRUE"), ("leaf", "int", "/CN=localhost", "CA:FALSE")):
        sh("req", "-new", "-key", P(n + ".key"), "-subj", subj, "-out", P(n + ".csr"))
        ext = P(n + ".ext")
        open(ext, "w").write(f"basicConstraints=critical,{ca}\nsubjectAltName=DNS:localhost\n")
        sh("x509", "-req", "-in", P(n + ".csr"), "-CA", P(signer + ".pem"), "-CAkey", P(signer + ".key"),
           "-CAcreateserial", "-days", "365", "-extfile", ext, "-out", P(n + ".pem"))
    sizes = {n: der_size(P(n + ".pem")) for n in ("root", "int", "leaf")}
    pk = len(sh("pkey", "-in", P("leaf.key"), "-pubout", "-outform", "DER").stdout)
    return P("leaf.key"), P("leaf.pem"), P("int.pem"), P("root.pem"), sizes, pk


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p


class Relay(threading.Thread):
    """TCP relay that counts bytes in each direction for one connection at a time."""
    def __init__(self, target):
        super().__init__(daemon=True)
        self.target = target; self.srv = socket.socket(); self.srv.bind(("127.0.0.1", 0)); self.srv.listen(8)
        self.port = self.srv.getsockname()[1]; self.c2s = 0; self.s2c = 0; self.done = threading.Event()
    def run(self):
        while True:
            try: cli, _ = self.srv.accept()
            except OSError: return
            up = socket.create_connection(("127.0.0.1", self.target)); self.c2s = self.s2c = 0; self.done.clear()
            def pump(a, b, attr):
                try:
                    while True:
                        data = a.recv(65536)
                        if not data: break
                        setattr(self, attr, getattr(self, attr) + len(data)); b.sendall(data)
                except OSError: pass
                finally:
                    for s in (a, b):
                        try: s.shutdown(socket.SHUT_RDWR)
                        except OSError: pass
            t1 = threading.Thread(target=pump, args=(cli, up, "c2s")); t2 = threading.Thread(target=pump, args=(up, cli, "s2c"))
            t1.start(); t2.start(); t1.join(); t2.join(); cli.close(); up.close(); self.done.set()


def measure(sig, kex, d, runs):
    key, leaf, inter, root, sizes, pk = build_chain(d, sig)
    port = free_port()
    srv = subprocess.Popen([OPENSSL, "s_server", "-accept", str(port), "-cert", leaf, "-cert_chain", inter, "-key", key, "-tls1_3",
                            "-groups", kex, "-www", "-quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    relay = Relay(port); relay.start()
    times, c2s, s2c = [], [], []
    try:
        for i in range(runs + 2):  # first 2 are warm-up
            t0 = time.perf_counter()
            p = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{relay.port}", "-servername", "localhost",
                                "-tls1_3", "-groups", kex, "-CAfile", root, "-verify_return_error", "-brief"],
                               input=b"", capture_output=True, timeout=30)
            dt = (time.perf_counter() - t0) * 1000
            out = (p.stdout + p.stderr).decode("utf-8", "replace")
            if "Verification: OK" not in out:  # chain must verify, otherwise the numbers mean nothing
                raise RuntimeError(f"{sig}/{kex}: chain did not verify: {out[:300]}")
            if kex not in out:
                raise RuntimeError(f"{sig}/{kex}: expected group not negotiated: {out[:300]}")
            relay.done.wait(5)
            if i >= 2: times.append(dt); c2s.append(relay.c2s); s2c.append(relay.s2c)
    finally:
        srv.terminate(); relay.srv.close()
    chain_der = sizes["leaf"] + sizes["int"]
    s2c_med = int(statistics.median(s2c))
    return {"signature": sig, "kex": kex, "leaf_cert_B": sizes["leaf"], "intermediate_cert_B": sizes["int"],
            "root_cert_B": sizes["root"], "chain_sent_B": chain_der, "leaf_pubkey_B": pk,
            "client_to_server_B": int(statistics.median(c2s)), "server_to_client_B": s2c_med,
            "total_handshake_B": int(statistics.median(c2s)) + s2c_med,
            "server_flight_over_initcwnd": s2c_med > INIT_CWND_BYTES,
            "extra_rtts_if_cwnd10": max(0, -(-s2c_med // INIT_CWND_BYTES) - 1),
            "handshake_ms_median": round(statistics.median(times), 2), "handshake_ms_min": round(min(times), 2),
            "handshake_ms_max": round(max(times), 2), "runs": runs}


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--out", default="data/cert_chain_results.csv"); a = ap.parse_args()
    cf = os.path.join(tempfile.gettempdir(), "cert_study_openssl.cnf")  # same config on every machine
    open(cf, "w").write(MINIMAL_CONF); os.environ["OPENSSL_CONF"] = cf
    ver = sh("version").stdout.decode().strip(); print("OpenSSL:", ver)
    if not re.search(r"OpenSSL 3\.[5-9]|OpenSSL [4-9]", ver): raise SystemExit("Need OpenSSL >= 3.5")
    rows = []
    with tempfile.TemporaryDirectory() as d:
        for sig in SIGS:
            for kex in KEX:
                r = measure(sig, kex, d, a.runs); rows.append(r)
                print(f"{sig:11} {kex:15} chain {r['chain_sent_B']:>6} B  s->c {r['server_to_client_B']:>6} B  "
                      f"c->s {r['client_to_server_B']:>5} B  {r['handshake_ms_median']:>6} ms")
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    json.dump({"openssl": ver}, open(a.out.replace(".csv", "_env.json"), "w"))
    print("Saved", a.out)

if __name__ == "__main__": main()
