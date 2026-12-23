#!/usr/bin/env python3
"""
PQC Migration Readiness Scanner  (v3)

Scans TLS endpoints, reads the server certificate, and scores each asset with
Mosca's inequality:  X + Y > Z  ->  HIGH risk
    X = how long the data must stay confidential (years)
    Y = how long migration will take (years)
    Z = years until a cryptographically relevant quantum computer (CRQC)

New in v3: --scenario baseline|conservative (sourced X, Y values).
New in v2:
  * retries with back-off, longer timeout, automatic "www." fallback
  * optional 3rd column "asset_type" which scales migration time Y
  * parallel scanning (faster for 50-100 hosts)
  * records which hostname actually worked and how many attempts it took

Usage:
    python scanner/pqc_scanner.py data/hosts.txt --z 10 --out data/results.csv

hosts.txt line format (comma separated, last two optional):
    host[:port],category,asset_type
    sbi.co.in,banking,web
    vpn.example.org,government,vpn

Only scan hosts you are allowed to scan. This does one normal TLS handshake.
"""
import argparse
import csv
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# X = how long data must stay confidential (years), per category.
# Basis for each value: see paper/assumptions_and_sources.md
CATEGORY_X = {
    "government": 25,  # EO 13526: classification lasts up to 25 years
    "healthcare": 25,  # health data stays sensitive for a lifetime; 25 is a conservative lower bound
    "banking": 10,     # record-retention rules of 5-10 years; EU roadmap "high risk" = confidential 10+ years
    "ecommerce": 5,    # ASSUMPTION (no source found)
    "general": 2,      # ASSUMPTION: short-lived sessions
    "iot": 10,         # ASSUMPTION: long device life
}

# Y = migration time (years), two scenarios (see assumptions doc).
#  baseline:     leaders' own estimate of 3-5 years (DigiCert survey) and regulator deadlines
#  conservative: peer-reviewed estimate by organisation size, low end of each range:
#                small 5, medium 8, large 12 (category -> size class is an ASSUMPTION)
Y_BY_SCENARIO = {
    "baseline": {
        "government": 5, "healthcare": 4, "banking": 4,
        "ecommerce": 3, "general": 2, "iot": 8,
    },
    "conservative": {
        "government": 12, "healthcare": 8, "banking": 12,
        "ecommerce": 8, "general": 5, "iot": 12,
    },
}

# Multiplier on Y: how hard is this kind of asset to migrate? (ASSUMPTIONS)
ASSET_Y_FACTOR = {
    "web": 1.0,
    "api": 1.0,
    "vpn": 1.5,
    "signing": 1.5,
    "iot": 2.0,
}

TIMEOUT = 15
ATTEMPTS = 3


def parse_target(line):
    parts = [p.strip() for p in line.strip().split(",")]
    hostport = parts[0]
    category = parts[1].lower() if len(parts) > 1 and parts[1] else "general"
    asset = parts[2].lower() if len(parts) > 2 and parts[2] else "web"
    host, port = hostport, 443
    if ":" in hostport:
        host, p = hostport.rsplit(":", 1)
        port = int(p)
    return host, port, category, asset


def describe_key(pub):
    """Return (algorithm, size_or_curve, quantum_vulnerable)."""
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", str(pub.key_size), True
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "ECC", pub.curve.name, True
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", "255", True
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", "448", True
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", str(pub.key_size), True
    return type(pub).__name__, "?", False  # unknown / possibly PQC


def handshake(host, port):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only inspect, we do not trust
    with socket.create_connection((host, port), timeout=TIMEOUT) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            return ssock.getpeercert(binary_form=True), ssock.version(), ssock.cipher()[0]


def fetch_cert(host, port):
    """Try host, then www.host. Retry transient errors. Return (result, used_host, attempts)."""
    candidates = [host]
    if not host.startswith("www."):
        candidates.append("www." + host)
    attempts = 0
    last_error = None
    for cand in candidates:
        for i in range(ATTEMPTS):
            attempts += 1
            try:
                return handshake(cand, port), cand, attempts
            except socket.gaierror as e:  # DNS failure: retrying the same name is pointless
                last_error = e
                break
            except Exception as e:  # timeouts, resets, handshake failures
                last_error = e
                time.sleep(1.5 * (i + 1))
    raise last_error


def mosca(x, y, z):
    margin = (x + y) - z
    if margin > 0:
        level = "HIGH"
    elif margin > -3:
        level = "MEDIUM"
    else:
        level = "LOW"
    return margin, level


def scan(target, z, scenario="baseline"):
    host, port, category, asset = target
    row = {"host": host, "port": port, "category": category, "asset_type": asset}
    try:
        (der, tls_version, cipher), used, attempts = fetch_cert(host, port)
        cert = x509.load_der_x509_certificate(der)
        algo, size, vulnerable = describe_key(cert.public_key())
        days_left = (cert.not_valid_after_utc - datetime.now(timezone.utc)).days
        x = CATEGORY_X.get(category, CATEGORY_X["general"])
        y = Y_BY_SCENARIO[scenario].get(category, Y_BY_SCENARIO[scenario]["general"])
        y = round(y * ASSET_Y_FACTOR.get(asset, 1.0), 2)
        margin, level = mosca(x, y, z) if vulnerable else (None, "N/A")
        row.update(
            {
                "scanned_host": used,
                "attempts": attempts,
                "tls_version": tls_version,
                "cipher": cipher,
                "key_algorithm": algo,
                "key_size_or_curve": size,
                "signature_hash": cert.signature_hash_algorithm.name
                if cert.signature_hash_algorithm
                else "?",
                "cert_expires_in_days": days_left,
                "quantum_vulnerable": vulnerable,
                "Y_scenario": scenario,
                "X_shelf_life": x,
                "Y_migration": y,
                "Z_quantum_arrival": z,
                "mosca_margin": margin,
                "risk": level,
                "error": "",
            }
        )
    except Exception as e:
        row.update({"risk": "ERROR", "error": f"{type(e).__name__}: {e}"})
    return row


FIELDS = [
    "host", "scanned_host", "port", "category", "asset_type", "attempts",
    "tls_version", "cipher", "key_algorithm", "key_size_or_curve",
    "signature_hash", "cert_expires_in_days", "quantum_vulnerable",
    "Y_scenario", "X_shelf_life", "Y_migration", "Z_quantum_arrival", "mosca_margin",
    "risk", "error",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--z", type=float, default=10, help="years until CRQC (default 10)")
    ap.add_argument("--out", default="results.csv")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--scenario", choices=list(Y_BY_SCENARIO), default="baseline",
                    help="migration-time assumptions to use (default baseline)")
    args = ap.parse_args()

    with open(args.hosts_file) as f:
        targets = [parse_target(l) for l in f if l.strip() and not l.lstrip().startswith("#")]

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(lambda t: scan(t, args.z, args.scenario), targets))

    # Migration order: highest Mosca margin first, errors last
    rows.sort(key=lambda r: (r.get("mosca_margin") is None, -(r.get("mosca_margin") or 0)))

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)

    print(f"{'#':<3}{'HOST':<28}{'KEY':<20}{'RISK':<8}MARGIN")
    for i, r in enumerate(rows, 1):
        key = f"{r.get('key_algorithm', '-')}-{r.get('key_size_or_curve', '')}"
        shown = r.get("scanned_host", r["host"])
        print(f"{i:<3}{shown:<28}{key:<20}{r['risk']:<8}{r.get('mosca_margin')}")
    ok = sum(1 for r in rows if r["risk"] != "ERROR")
    print(f"\nScanned OK: {ok}/{len(rows)}   Saved {args.out}")


if __name__ == "__main__":
    main()
