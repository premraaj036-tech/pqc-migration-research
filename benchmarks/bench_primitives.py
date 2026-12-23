#!/usr/bin/env python3
"""
Benchmark of key-establishment and signature primitives (Part B, step 1).

Key establishment:  RSA-2048 (OAEP key transport), ECDH P-256, X25519,
                    ML-KEM-512/768/1024, hybrid X25519+ML-KEM-768
Signatures:         RSA-2048, ECDSA P-256, Ed25519, ML-DSA-44/65/87

Measures time per operation (median and 95th percentile, ms) and the sizes that end up
on the wire (public key, ciphertext / signature). The sizes matter most for TLS handshakes.

Usage:
    python benchmarks/bench_primitives.py --out data/bench_primitives.csv
    python benchmarks/bench_primitives.py --iters 500 --out data/bench_pi.csv --label raspberry-pi-4

Needs liboqs and liboqs-python (module `oqs`). Run it on every device you want to compare
and keep the --label different, e.g. laptop-wsl and raspberry-pi-4.
"""
import argparse
import csv
import json
import os
import platform
import statistics
import sys
import time

import oqs
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519

MESSAGE = b"x" * 1024  # message that is signed (a TLS handshake transcript hash is smaller, size does not matter for the speed of the signature itself)
SECRET = b"s" * 32  # a 32-byte session secret for RSA key transport


def timeit(fn, iters):
    """Run fn() iters times. Return (median_ms, p95_ms, last_result)."""
    fn()  # warm-up
    samples = []
    result = None
    for _ in range(iters):
        t0 = time.perf_counter()
        result = fn()
        samples.append((time.perf_counter() - t0) * 1000)
    samples.sort()
    p95 = samples[min(len(samples) - 1, int(0.95 * len(samples)))]
    return statistics.median(samples), p95, result


def spki(pub):
    return pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def raw32(pub):
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def add(rows, label, family, alg, op, iters, stat, pk, out):
    med, p95, _ = stat
    rows.append(
        {
            "device": label, "family": family, "algorithm": alg, "operation": op,
            "iterations": iters, "median_ms": round(med, 4), "p95_ms": round(p95, 4),
            "public_key_bytes": pk, "ciphertext_or_signature_bytes": out,
        }
    )


# ---------------------------------------------------------------- key establishment
def bench_rsa_kem(rows, label, iters, slow_iters):
    priv = rsa.generate_private_key(65537, 2048)
    pub = priv.public_key()
    oaep = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    ct = pub.encrypt(SECRET, oaep)
    pk = len(spki(pub))
    add(rows, label, "KEM", "RSA-2048", "keygen", slow_iters, timeit(lambda: rsa.generate_private_key(65537, 2048), slow_iters), pk, "")
    add(rows, label, "KEM", "RSA-2048", "encapsulate", iters, timeit(lambda: pub.encrypt(SECRET, oaep), iters), pk, len(ct))
    add(rows, label, "KEM", "RSA-2048", "decapsulate", iters, timeit(lambda: priv.decrypt(ct, oaep), iters), pk, len(ct))


def bench_dh(rows, label, iters, name, gen, pub_len):
    """gen() -> private key. X25519 uses priv.exchange(peer), EC keys need priv.exchange(ECDH(), peer)."""
    def ex(priv, peer):
        return priv.exchange(ec.ECDH(), peer) if isinstance(priv, ec.EllipticCurvePrivateKey) else priv.exchange(peer)

    a, b = gen(), gen()
    add(rows, label, "KEM", name, "keygen", iters, timeit(gen, iters), pub_len, "")
    # encapsulate = generate an ephemeral key + one exchange; decapsulate = one exchange
    def encaps():
        e = gen()
        ex(e, a.public_key())
        return e.public_key()
    add(rows, label, "KEM", name, "encapsulate", iters, timeit(encaps, iters), pub_len, pub_len)
    add(rows, label, "KEM", name, "decapsulate", iters, timeit(lambda: ex(a, b.public_key()), iters), pub_len, pub_len)


def bench_mlkem(rows, label, iters, alg):
    with oqs.KeyEncapsulation(alg) as client, oqs.KeyEncapsulation(alg) as server:
        pk = client.generate_keypair()
        ct, _ = server.encap_secret(pk)
        add(rows, label, "KEM", alg, "keygen", iters, timeit(client.generate_keypair, iters), len(pk), "")
        pk = client.generate_keypair()  # keygen above replaced the secret key: make a fresh matching pair
        ct, _ = server.encap_secret(pk)
        add(rows, label, "KEM", alg, "encapsulate", iters, timeit(lambda: server.encap_secret(pk), iters), len(pk), len(ct))
        add(rows, label, "KEM", alg, "decapsulate", iters, timeit(lambda: client.decap_secret(ct), iters), len(pk), len(ct))


def bench_hybrid(rows, label, iters, alg="ML-KEM-768"):
    """X25519 + ML-KEM-768 hybrid: the operations of both run, sizes add up."""
    name = f"X25519+{alg}"
    with oqs.KeyEncapsulation(alg) as client, oqs.KeyEncapsulation(alg) as server:
        def keygen():
            x = x25519.X25519PrivateKey.generate()
            return x, client.generate_keypair()

        x_c, pq_pk = keygen()
        x_pk = raw32(x_c.public_key())

        def encaps():
            x_s = x25519.X25519PrivateKey.generate()
            x_s.exchange(x_c.public_key())
            return raw32(x_s.public_key()), server.encap_secret(pq_pk)

        x_srv_pk, (pq_ct, _) = encaps()
        x_srv_pub = x25519.X25519PublicKey.from_public_bytes(x_srv_pk)

        def decaps():
            x_c.exchange(x_srv_pub)
            return client.decap_secret(pq_ct)

        pk_len, ct_len = len(x_pk) + len(pq_pk), len(x_srv_pk) + len(pq_ct)
        add(rows, label, "KEM", name, "keygen", iters, timeit(keygen, iters), pk_len, "")
        x_c, pq_pk = keygen()  # fresh matching pair after the keygen timing loop
        x_srv_pk, (pq_ct, _) = encaps()
        x_srv_pub = x25519.X25519PublicKey.from_public_bytes(x_srv_pk)
        add(rows, label, "KEM", name, "encapsulate", iters, timeit(encaps, iters), pk_len, ct_len)
        x_srv_pk, (pq_ct, _) = encaps()
        x_srv_pub = x25519.X25519PublicKey.from_public_bytes(x_srv_pk)
        add(rows, label, "KEM", name, "decapsulate", iters, timeit(decaps, iters), pk_len, ct_len)


# ---------------------------------------------------------------- signatures
def bench_sig_classic(rows, label, iters, slow_iters):
    # RSA-2048
    priv = rsa.generate_private_key(65537, 2048)
    pub = priv.public_key()
    sig = priv.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256())
    pk = len(spki(pub))
    add(rows, label, "SIG", "RSA-2048", "keygen", slow_iters, timeit(lambda: rsa.generate_private_key(65537, 2048), slow_iters), pk, "")
    add(rows, label, "SIG", "RSA-2048", "sign", iters, timeit(lambda: priv.sign(MESSAGE, padding.PKCS1v15(), hashes.SHA256()), iters), pk, len(sig))
    add(rows, label, "SIG", "RSA-2048", "verify", iters, timeit(lambda: pub.verify(sig, MESSAGE, padding.PKCS1v15(), hashes.SHA256()), iters), pk, len(sig))
    # ECDSA P-256
    priv = ec.generate_private_key(ec.SECP256R1())
    pub = priv.public_key()
    sig = priv.sign(MESSAGE, ec.ECDSA(hashes.SHA256()))
    pk = len(spki(pub))
    add(rows, label, "SIG", "ECDSA-P256", "keygen", iters, timeit(lambda: ec.generate_private_key(ec.SECP256R1()), iters), pk, "")
    add(rows, label, "SIG", "ECDSA-P256", "sign", iters, timeit(lambda: priv.sign(MESSAGE, ec.ECDSA(hashes.SHA256())), iters), pk, len(sig))
    add(rows, label, "SIG", "ECDSA-P256", "verify", iters, timeit(lambda: pub.verify(sig, MESSAGE, ec.ECDSA(hashes.SHA256())), iters), pk, len(sig))
    # Ed25519
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key()
    sig = priv.sign(MESSAGE)
    add(rows, label, "SIG", "Ed25519", "keygen", iters, timeit(ed25519.Ed25519PrivateKey.generate, iters), 32, "")
    add(rows, label, "SIG", "Ed25519", "sign", iters, timeit(lambda: priv.sign(MESSAGE), iters), 32, len(sig))
    add(rows, label, "SIG", "Ed25519", "verify", iters, timeit(lambda: pub.verify(sig, MESSAGE), iters), 32, len(sig))


def bench_mldsa(rows, label, iters, alg):
    with oqs.Signature(alg) as signer, oqs.Signature(alg) as verifier:
        pk = signer.generate_keypair()
        sig = signer.sign(MESSAGE)
        add(rows, label, "SIG", alg, "keygen", iters, timeit(signer.generate_keypair, iters), len(pk), "")
        pk = signer.generate_keypair()
        sig = signer.sign(MESSAGE)
        add(rows, label, "SIG", alg, "sign", iters, timeit(lambda: signer.sign(MESSAGE), iters), len(pk), len(sig))
        add(rows, label, "SIG", alg, "verify", iters, timeit(lambda: verifier.verify(MESSAGE, sig, pk), iters), len(pk), len(sig))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--iters", type=int, default=200, help="iterations for fast operations")
    ap.add_argument("--slow-iters", type=int, default=10, help="iterations for RSA key generation")
    ap.add_argument("--label", default=platform.node() or "device")
    ap.add_argument("--out", default="bench_primitives.csv")
    args = ap.parse_args()

    rows, L, n, s = [], args.label, args.iters, args.slow_iters
    steps = [
        ("RSA-2048 key transport", lambda: bench_rsa_kem(rows, L, n, s)),
        ("ECDH P-256", lambda: bench_dh(rows, L, n, "ECDH-P256", lambda: ec.generate_private_key(ec.SECP256R1()), 65)),
        ("X25519", lambda: bench_dh(rows, L, n, "X25519", x25519.X25519PrivateKey.generate, 32)),
    ]
    steps += [(a, (lambda a=a: bench_mlkem(rows, L, n, a))) for a in ("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024")]
    steps += [("Hybrid X25519+ML-KEM-768", lambda: bench_hybrid(rows, L, n))]
    steps += [("Classical signatures", lambda: bench_sig_classic(rows, L, n, s))]
    steps += [(a, (lambda a=a: bench_mldsa(rows, L, n, a))) for a in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87")]

    for title, fn in steps:
        print(f"running {title} ...", flush=True)
        fn()

    fields = list(rows[0].keys())
    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    env = {
        "device_label": L, "platform": platform.platform(), "machine": platform.machine(),
        "processor": platform.processor(), "python": sys.version.split()[0],
        "liboqs": oqs.oqs_version(), "liboqs_python": oqs.oqs_python_version(),
        "iterations": n, "rsa_keygen_iterations": s,
    }
    with open(os.path.splitext(args.out)[0] + "_env.json", "w") as f:
        json.dump(env, f, indent=2)

    print(f"\n{'ALGORITHM':<24}{'OPERATION':<13}{'MEDIAN ms':>10}{'P95 ms':>10}{'PK bytes':>10}{'CT/SIG bytes':>14}")
    for r in rows:
        print(f"{r['algorithm']:<24}{r['operation']:<13}{r['median_ms']:>10}{r['p95_ms']:>10}{r['public_key_bytes']:>10}{str(r['ciphertext_or_signature_bytes']):>14}")
    print(f"\nSaved {args.out} and the environment file next to it.")


if __name__ == "__main__":
    main()
