#!/usr/bin/env python3
"""
Option C part 2: TLS 1.3 handshake time under network delay and packet loss, classical vs post-quantum.

Uses the certificate chains from cert_chain_study.py, a local `openssl s_server`, and Linux `tc netem` on the
loopback interface to add one-way delay and random packet loss. The loopback MTU is set to 1500 for the run
(default is 65536) so that TCP segments and the initial congestion window behave like a real Ethernet path
(initial window = 10 segments ~ 14.6 KB). Everything is restored at the end, even after Ctrl+C.

Time measured = wall time of one `openssl s_client` run (TCP connect + TLS 1.3 handshake + close).
Needs: Linux, sudo (for `tc` and `ip`), OpenSSL >= 3.5.
Run (Ubuntu/WSL):  python benchmarks/netem_study.py --runs 30 --out data/netem_results.csv
"""
import argparse, csv, os, statistics, subprocess, sys, tempfile, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import cert_chain_study as cc

DELAYS_MS = [5, 25]      # one-way delay; round-trip time = 2x  (10 ms and 50 ms)
LOSSES_PCT = [0, 1, 3]   # random packet loss, applied to every packet on loopback (both directions)


def sudo(*a, check=True):
    return subprocess.run(["sudo", *a], check=check, capture_output=True)


def set_netem(delay_ms, loss_pct):
    sudo("tc", "qdisc", "del", "dev", "lo", "root", check=False)
    sudo("tc", "qdisc", "add", "dev", "lo", "root", "netem", "delay", f"{delay_ms}ms", "loss", f"{loss_pct}%")


def percentile(xs, p):
    xs = sorted(xs); k = (len(xs) - 1) * p / 100
    f = int(k); c = min(f + 1, len(xs) - 1)
    return xs[f] + (xs[c] - xs[f]) * (k - f)


def one_cell(sig, kex, files, runs, port):
    key, leaf, inter, root = files
    srv = subprocess.Popen([cc.OPENSSL, "s_server", "-accept", str(port), "-cert", leaf, "-cert_chain", inter, "-key", key,
                            "-tls1_3", "-groups", kex, "-www", "-quiet"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.0)
    times, fails = [], 0
    try:
        for _ in range(runs + 1):  # first run is warm-up
            t0 = time.perf_counter()
            try:
                p = subprocess.run([cc.OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-servername", "localhost",
                                    "-tls1_3", "-groups", kex, "-CAfile", root, "-verify_return_error", "-brief"],
                                   input=b"", capture_output=True, timeout=30)
                out = (p.stdout + p.stderr).decode("utf-8", "replace")
                ok = "Verification: OK" in out
            except subprocess.TimeoutExpired:
                ok = False
            dt = (time.perf_counter() - t0) * 1000
            if ok: times.append(dt)
            else: fails += 1
    finally:
        srv.terminate(); srv.wait()
    return times[1:] if len(times) > 1 else times, fails


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--runs", type=int, default=30)
    ap.add_argument("--out", default="data/netem_results.csv")
    ap.add_argument("--delays", default=",".join(map(str, DELAYS_MS)), help="one-way delays in ms, comma separated")
    ap.add_argument("--losses", default=",".join(map(str, LOSSES_PCT)), help="loss percentages, comma separated")
    a = ap.parse_args()
    delays = [int(x) for x in a.delays.split(",")]; losses = [float(x) for x in a.losses.split(",")]
    cf = os.path.join(tempfile.gettempdir(), "cert_study_openssl.cnf")
    open(cf, "w").write(cc.MINIMAL_CONF); os.environ["OPENSSL_CONF"] = cf
    print("OpenSSL:", cc.sh("version").stdout.decode().strip())
    sudo("-v", check=True) if os.environ.get("NETEM_NO_SUDO_V") is None else None
    rows = []
    try:
        sudo("ip", "link", "set", "dev", "lo", "mtu", "1500")
        with tempfile.TemporaryDirectory() as d:
            chains = {}
            for sig in cc.SIGS:
                key, leaf, inter, root, sizes, _ = cc.build_chain(d, sig)
                chains[sig] = (key, leaf, inter, root)
            for delay in delays:
                for loss in losses:
                    set_netem(delay, loss)
                    for sig in cc.SIGS:
                        for kex in cc.KEX:
                            t, fails = one_cell(sig, kex, chains[sig], a.runs, cc.free_port())
                            if not t: continue
                            r = {"rtt_ms": 2 * delay, "loss_pct": int(loss) if float(loss).is_integer() else loss, "signature": sig, "kex": kex,
                                 "ok_runs": len(t), "failed_runs": fails,
                                 "median_ms": round(statistics.median(t), 1), "p90_ms": round(percentile(t, 90), 1),
                                 "min_ms": round(min(t), 1), "max_ms": round(max(t), 1)}
                            rows.append(r)
                            print(f"RTT {r['rtt_ms']:>3} ms loss {loss}%  {sig:11} {kex:15} "
                                  f"median {r['median_ms']:>7} ms  p90 {r['p90_ms']:>7} ms  failed {fails}")
    finally:  # always put the machine back the way it was
        sudo("tc", "qdisc", "del", "dev", "lo", "root", check=False)
        sudo("ip", "link", "set", "dev", "lo", "mtu", "65536", check=False)
        print("loopback restored (netem removed, MTU 65536)")
    os.makedirs(os.path.dirname(a.out) or ".", exist_ok=True)
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)
    print("Saved", a.out)

if __name__ == "__main__": main()
