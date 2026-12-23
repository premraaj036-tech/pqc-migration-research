#!/usr/bin/env python3
"""
PQC Migration Readiness Scanner (starter)

Scans TLS endpoints, reads the server certificate, and scores each asset with
Mosca's inequality:  X + Y > Z  ->  HIGH risk
    X = how long the data must stay confidential (years)
    Y = how long migration will take (years)
    Z = years until a cryptographically relevant quantum computer (CRQC)

Usage:
    python3 pqc_scanner.py hosts.txt
    python3 pqc_scanner.py hosts.txt --z 10 --out results.csv

hosts.txt: one entry per line, "host", "host:port" or "host:port,category".
Categories: banking, government, healthcare, ecommerce, general, iot
Lines starting with # are ignored. Only scan hosts you are allowed to scan;
this tool does a normal TLS handshake and nothing else.
"""
import argparse
import csv
import socket
import ssl
from datetime import datetime, timezone

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa

# Default (X, Y) per category in years. These are ASSUMPTIONS: justify and
# vary them in your paper (sensitivity analysis).
CATEGORY_DEFAULTS = {
    "government": (25, 5),
    "healthcare": (25, 4),
    "banking": (10, 4),
    "ecommerce": (5, 3),
    "general": (2, 2),
    "iot": (10, 8),  # long device life, hard to update
}


def parse_target(line):
    line = line.strip()
    category = "general"
    if "," in line:
        line, category = [p.strip() for p in line.split(",", 1)]
    host, port = line, 443
    if ":" in line:
        host, p = line.rsplit(":", 1)
        port = int(p)
    return host, port, category.lower()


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


def fetch_cert(host, port, timeout=8):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # we only inspect, we do not trust
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=host) as ssock:
            der = ssock.getpeercert(binary_form=True)
            return der, ssock.version(), ssock.cipher()[0]


def mosca(x, y, z):
    """Return (margin, level). margin > 0 means data is exposed before migration ends."""
    margin = (x + y) - z
    if margin > 0:
        level = "HIGH"
    elif margin > -3:
        level = "MEDIUM"
    else:
        level = "LOW"
    return margin, level


def scan(host, port, category, z):
    row = {"host": host, "port": port, "category": category}
    try:
        der, tls_version, cipher = fetch_cert(host, port)
        cert = x509.load_der_x509_certificate(der)
        algo, size, vulnerable = describe_key(cert.public_key())
        not_after = cert.not_valid_after_utc
        days_left = (not_after - datetime.now(timezone.utc)).days
        x, y = CATEGORY_DEFAULTS.get(category, CATEGORY_DEFAULTS["general"])
        margin, level = mosca(x, y, z) if vulnerable else (None, "N/A")
        row.update(
            {
                "tls_version": tls_version,
                "cipher": cipher,
                "key_algorithm": algo,
                "key_size_or_curve": size,
                "signature_hash": cert.signature_hash_algorithm.name
                if cert.signature_hash_algorithm
                else "?",
                "cert_expires_in_days": days_left,
                "quantum_vulnerable": vulnerable,
                "X_shelf_life": x,
                "Y_migration": y,
                "Z_quantum_arrival": z,
                "mosca_margin": margin,
                "risk": level,
                "error": "",
            }
        )
    except Exception as e:  # keep scanning even if one host fails
        row.update({"risk": "ERROR", "error": f"{type(e).__name__}: {e}"})
    return row


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--z", type=float, default=10, help="years until CRQC (default 10)")
    ap.add_argument("--out", default="results.csv")
    args = ap.parse_args()

    with open(args.hosts_file) as f:
        targets = [parse_target(l) for l in f if l.strip() and not l.startswith("#")]

    rows = [scan(h, p, c, args.z) for h, p, c in targets]

    # Migration order: highest Mosca margin first, errors last
    rows.sort(key=lambda r: (r.get("mosca_margin") is None, -(r.get("mosca_margin") or 0)))

    fields = [
        "host", "port", "category", "tls_version", "cipher", "key_algorithm",
        "key_size_or_curve", "signature_hash", "cert_expires_in_days",
        "quantum_vulnerable", "X_shelf_life", "Y_migration", "Z_quantum_arrival",
        "mosca_margin", "risk", "error",
    ]
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    print(f"{'#':<3}{'HOST':<28}{'KEY':<20}{'RISK':<8}MARGIN")
    for i, r in enumerate(rows, 1):
        key = f"{r.get('key_algorithm', '-')}-{r.get('key_size_or_curve', '')}"
        print(f"{i:<3}{r['host']:<28}{key:<20}{r['risk']:<8}{r.get('mosca_margin')}")
    print(f"\nSaved {args.out}")


if __name__ == "__main__":
    main()
