#!/usr/bin/env python3
"""
PQC Migration Readiness Scanner  (v5)

For every host the scanner looks at TWO different things, because they are two different risks:

  1. KEY EXCHANGE  (confidentiality, "harvest now, decrypt later")
     Which key-exchange group does the server negotiate? A classical group (X25519, P-256)
     can be recorded today and broken later. A hybrid group (X25519MLKEM768) cannot.
     Risk = Mosca:  X + Y > Z   (X = how long data must stay secret)

  2. CERTIFICATE KEY  (authentication, forgery)
     RSA/ECC certificates can be forged only once a quantum computer exists. Nothing recorded
     today is exposed retroactively, so the data shelf life X does not apply (X = 0).
     Risk = Y > Z   (will we have migrated before the quantum computer exists?)

  Y = years the organisation needs to migrate.  Z = years until a quantum computer exists.

The key-exchange probe needs OpenSSL >= 3.5 (built-in ML-KEM). On Windows that usually means
running from WSL/Ubuntu. Without it the probe is skipped and key exchange is reported as "unknown".

Usage:
    python scanner/pqc_scanner.py data/hosts.txt --z 10 --scenario baseline --out data/results.csv
    python scanner/pqc_scanner.py data/hosts.txt --no-kex      # certificate scan only

hosts.txt line format (comma separated, last two optional):
    host[:port],category,asset_type
    sbi.co.in,banking,web

Only scan hosts you are allowed to scan. Each host gets one ordinary TLS handshake with the
certificate scan and one with the key-exchange probe.
"""
import argparse
import csv
import os
import re
import socket
import ssl
import subprocess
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
ASSET_Y_FACTOR = {"web": 1.0, "api": 1.0, "vpn": 1.5, "signing": 1.5, "iot": 2.0}

TIMEOUT = 15
ATTEMPTS = 3

OPENSSL = os.environ.get("OPENSSL_BIN", "openssl")
# Groups the probe offers: hybrid post-quantum first, classical as fallback so the handshake
# still succeeds against servers that do not know the hybrid groups.
KEX_GROUPS = "X25519MLKEM768:SecP256r1MLKEM768:X25519:secp256r1:secp384r1"
KEX_TIMEOUT = 20


# ------------------------------------------------------------------ input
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


# ------------------------------------------------------------------ certificate scan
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


# ------------------------------------------------------------------ key-exchange probe
def openssl_version():
    """Return (major, minor) of the openssl binary, or None if it cannot be run."""
    try:
        out = subprocess.run([OPENSSL, "version"], capture_output=True, text=True, timeout=10).stdout
        m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
        return (int(m.group(1)), int(m.group(2))) if m else None
    except Exception:
        return None


def run_s_client(host, port, extra):
    """Run one `openssl s_client` handshake. Returns its text output, or None on timeout."""
    cmd = [OPENSSL, "s_client", "-connect", f"{host}:{port}", "-servername", host, "-brief"] + extra
    for _ in range(2):  # one retry on timeout
        try:
            p = subprocess.run(cmd, input=b"", capture_output=True, timeout=KEX_TIMEOUT)
            return (p.stdout + p.stderr).decode("utf-8", "replace")
        except subprocess.TimeoutExpired:
            continue
    return None


def parse_group(text, version):
    """Negotiated key-exchange group from s_client output, or None. version is 'TLSv1.3' or 'TLSv1.2'."""
    if text is None or "CONNECTION ESTABLISHED" not in text or version not in text:
        return None
    m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", text)
    if m:
        return m.group(1)
    # OpenSSL prints classical groups as "Peer Temp Key: X25519, 253 bits" or "ECDH, prime256v1, 256 bits"
    m = re.search(r"(?:Peer|Server) Temp Key:\s*(.+)", text)
    if m:
        parts = [x.strip() for x in m.group(1).split(",")]
        return f"ECDH-{parts[1]}" if parts[0] == "ECDH" and len(parts) > 1 else parts[0]
    return "unknown"


def probe_kex(host, port):
    """
    Find out which key exchange the server uses, and if it is not a TLS 1.3 handshake, why not.
    Returns {"kex_group", "tls13", "kex_note"}.

      1. TLS 1.3, offering hybrid post-quantum groups first and classical groups as fallback.
      2. If that fails: TLS 1.3 with OpenSSL's default groups (server may reject our group list).
      3. If that fails: TLS 1.2 (server may not support TLS 1.3 at all). With TLS 1.2 the key
         exchange is ECDHE/DHE, or plain RSA key transport (no forward secrecy at all).
      4. Otherwise: no handshake possible (blocked, unreachable, protocol mismatch).
    """
    text = run_s_client(host, port, ["-tls1_3", "-groups", KEX_GROUPS])
    if text is None:
        return {"kex_group": "probe_timeout", "tls13": None, "kex_note": "timeout"}
    g = parse_group(text, "TLSv1.3")
    if g:
        return {"kex_group": g, "tls13": True, "kex_note": ""}

    g = parse_group(run_s_client(host, port, ["-tls1_3"]), "TLSv1.3")
    if g:
        return {"kex_group": g, "tls13": True, "kex_note": "rejected the offered group list; works with default groups"}

    text12 = run_s_client(host, port, ["-tls1_2"])
    if text12 and "CONNECTION ESTABLISHED" in text12 and "TLSv1.2" in text12:
        g12 = parse_group(text12, "TLSv1.2")
        name = f"TLS1.2:{g12}" if g12 and g12 != "unknown" else "TLS1.2:RSA-key-transport"
        note = "TLS 1.3 not supported"
        if name.endswith("RSA-key-transport"):
            note += "; RSA key transport = no forward secrecy"
        return {"kex_group": name, "tls13": False, "kex_note": note}

    return {"kex_group": "not_negotiated", "tls13": False,
            "kex_note": "no TLS 1.3 or 1.2 handshake possible (blocked, refused or protocol mismatch)"}


def is_hybrid(group):
    g = (group or "").upper()
    return "MLKEM" in g or "KYBER" in g


# ------------------------------------------------------------------ scoring
def level(margin):
    if margin > 0:
        return "HIGH"
    if margin > -3:
        return "MEDIUM"
    return "LOW"


RANK = {"HIGH": 3, "MEDIUM": 2, "LOW": 1, "MITIGATED": 0, "N/A": 0}


def score(x, y, z, vulnerable_cert, kex):
    """Return the dict of scoring columns. kex is the probe result or None if probing was skipped."""
    conf_margin = x + y - z  # key exchange: confidentiality, Mosca with shelf life
    auth_margin = y - z      # certificate: authentication, no retroactive exposure (X = 0)

    if kex is not None and is_hybrid(kex["kex_group"]):
        conf_risk, conf_margin = "MITIGATED", None
    else:
        conf_risk = level(conf_margin)
    auth_risk = level(auth_margin) if vulnerable_cert else "N/A"
    auth_margin = auth_margin if vulnerable_cert else None

    worst = max(RANK[conf_risk], RANK[auth_risk])
    overall = {3: "HIGH", 2: "MEDIUM"}.get(worst, "LOW")
    margins = [m for m in (conf_margin, auth_margin) if m is not None]
    return {
        "conf_margin": conf_margin, "conf_risk": conf_risk,
        "auth_margin": auth_margin, "auth_risk": auth_risk,
        "mosca_margin": max(margins) if margins else None, "risk": overall,
    }


# ------------------------------------------------------------------ one host
def scan(target, z, scenario="baseline", do_kex=True):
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

        kex = probe_kex(used, port) if do_kex else None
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
                "kex_group": kex["kex_group"] if kex else "not_probed",
                "tls13": kex["tls13"] if kex else None,
                "kex_note": kex["kex_note"] if kex else "",
                "pq_hybrid": bool(kex and is_hybrid(kex["kex_group"])),
                "Y_scenario": scenario,
                "X_shelf_life": x,
                "Y_migration": y,
                "Z_quantum_arrival": z,
                "error": "",
            }
        )
        row.update(score(x, y, z, vulnerable, kex))
    except Exception as e:
        row.update({"risk": "ERROR", "error": f"{type(e).__name__}: {e}"})
    return row


FIELDS = [
    "host", "scanned_host", "port", "category", "asset_type", "attempts",
    "tls_version", "cipher", "key_algorithm", "key_size_or_curve",
    "signature_hash", "cert_expires_in_days", "quantum_vulnerable",
    "kex_group", "tls13", "kex_note", "pq_hybrid",
    "Y_scenario", "X_shelf_life", "Y_migration", "Z_quantum_arrival",
    "conf_margin", "conf_risk", "auth_margin", "auth_risk", "mosca_margin",
    "risk", "error",
]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("hosts_file")
    ap.add_argument("--z", type=float, default=10, help="years until a quantum computer (default 10)")
    ap.add_argument("--out", default="results.csv")
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--scenario", choices=list(Y_BY_SCENARIO), default="baseline",
                    help="migration-time assumptions to use (default baseline)")
    ap.add_argument("--no-kex", action="store_true", help="skip the key-exchange probe")
    args = ap.parse_args()

    do_kex = not args.no_kex
    if do_kex:
        v = openssl_version()
        if v is None or v < (3, 5):
            print(f"NOTE: OpenSSL >= 3.5 not found (found: {v}). Key-exchange probe skipped; "
                  "run from WSL/Ubuntu or set OPENSSL_BIN.")
            do_kex = False
        else:
            print(f"Key-exchange probe enabled (OpenSSL {v[0]}.{v[1]}).")

    with open(args.hosts_file) as f:
        targets = [parse_target(l) for l in f if l.strip() and not l.lstrip().startswith("#")]

    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        rows = list(pool.map(lambda t: scan(t, args.z, args.scenario, do_kex), targets))

    # Migration order: largest Mosca margin first, errors last
    rows.sort(key=lambda r: (r.get("mosca_margin") is None, -(r.get("mosca_margin") or 0)))

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)

    print(f"{'#':<3}{'HOST':<26}{'CERT KEY':<18}{'KEY EXCHANGE':<20}{'CONF':<10}{'AUTH':<8}")
    for i, r in enumerate(rows, 1):
        key = f"{r.get('key_algorithm', '-')}-{r.get('key_size_or_curve', '')}"
        shown = r.get("scanned_host", r["host"])
        print(f"{i:<3}{shown:<26}{key:<18}{str(r.get('kex_group', '-')):<20}"
              f"{str(r.get('conf_risk', r['risk'])):<10}{str(r.get('auth_risk', '')):<8}")
    ok = sum(1 for r in rows if r["risk"] != "ERROR")
    hybrid = sum(1 for r in rows if r.get("pq_hybrid"))
    print(f"\nScanned OK: {ok}/{len(rows)}   hybrid post-quantum key exchange: {hybrid}   Saved {args.out}")


if __name__ == "__main__":
    main()
