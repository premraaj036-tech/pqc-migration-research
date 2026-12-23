# PQC Migration Research

Prioritising and costing the RSA-to-post-quantum migration.

RSA-2048 is not broken. The risk is that data recorded today can be decrypted once a large quantum
computer exists ("harvest now, decrypt later"), and that RSA/ECC signatures could later be forged. NIST IR 8547
deprecates RSA and ECC after 2030 and disallows them after 2035. This project builds tools to decide **what to migrate first**
and measures **what migration costs**.

## Status

| Part | What | State |
|---|---|---|
| A | Migration readiness scanner: certificate keys, key exchange, risk scoring | working (v5) |
| B | Primitive benchmark (RSA, ECDH, ML-KEM, hybrid, signatures), 5 runs on a laptop | done for one laptop; Raspberry Pi and TLS-level test planned |
| C | Certificate chain size study (RSA/ECDSA vs ML-DSA) | planned |

## Findings so far

Scan of 53 hand-picked public hosts (banks, government, healthcare, e-commerce, universities, tech) on 2026-12-23.
52 were reachable. The single unreachable host differed between two scans (`www.uidai.gov.in`, then `aiims.edu`),
which points to transient failures.

### 1. Certificates: none are post-quantum

| Certificate key | Hosts | Share of 52 |
|---|---|---|
| RSA-2048 | 38 | 73.1% |
| RSA-4096 | 1 | 1.9% |
| ECC secp256r1 | 12 | 23.1% |
| ECC secp384r1 | 1 | 1.9% |
| Post-quantum | 0 | 0% |

### 2. Key exchange: about half already negotiate a hybrid post-quantum group

Each host gets one TLS 1.3 handshake (OpenSSL 3.5.5) offering X25519MLKEM768 first and classical groups as fallback.
If that fails, the scanner retries TLS 1.3 with default groups, then TLS 1.2, and records why in `kex_note`.

| Negotiated key exchange | Hosts | Share of 52 |
|---|---|---|
| X25519MLKEM768 (hybrid post-quantum, TLS 1.3) | 27 | 51.9% |
| X25519 (TLS 1.3) | 12 | 23.1% |
| ECDH P-256 (TLS 1.3) | 5 | 9.6% |
| ECDH P-384 (TLS 1.3) | 1 | 1.9% |
| ECDH P-256 (TLS 1.2 only) | 5 | 9.6% |
| X25519 (TLS 1.2 only) | 1 | 1.9% |
| RSA key transport (TLS 1.2 only, no forward secrecy) | 1 | 1.9% |

**Why the other 25 hosts are not hybrid:** 18 support TLS 1.3 but only offered a classical group; 7 do not support
TLS 1.3 at all (practo.com, nhs.uk, mayoclinic.org, kotak.com, swiggy.com, mit.edu, stanford.edu). Hybrid ML-KEM groups
exist only in TLS 1.3, so for those 7 the first migration step is enabling TLS 1.3. stanford.edu negotiated a cipher
with plain RSA key transport (`AES128-GCM-SHA256`): a recorded session can be decrypted by anyone who later obtains
the server's RSA key, with or without a quantum computer. In the first v4 run these 7 appeared as "TLS 1.3 not
negotiated"; v5 found that they work fine on TLS 1.2.

Hybrid key exchange by category (hosts negotiating a hybrid group / hosts scanned):
banking 6/11, government 8/14, general 7/14, e-commerce 3/6, healthcare 3/7.

![Key exchange negotiated by category](data/kex_adoption.png)

Reading the two tables together: key exchange migration (which protects recorded traffic) has started on roughly
half of the sample, while authentication (certificates) has not started at all. The reasons are not measured here.

### 3. Risk ratings

Each host gets two ratings, because they are two different risks (details in
[`paper/assumptions_and_sources.md`](paper/assumptions_and_sources.md)):

- **Confidentiality** (key exchange): HIGH if X + Y > Z unless a hybrid post-quantum group was negotiated.
- **Authentication** (certificate key): HIGH if Y > Z.

X (data lifetime) and Y (migration time) are assumptions per category; every one is listed with its source or
marked "no source found". With the baseline scenario and Z = 10 years, 15 of 52 hosts (28.8%) are rated HIGH:
5 banking, 6 government and 4 healthcare hosts, all on classical key exchange. With the conservative migration-time
scenario the share is 61.5%. The chart shows how this moves with Z.

![Sensitivity of HIGH-risk share to Z and Y](data/sensitivity.png)

These ratings are model output, not measurements.

### Limitations

- The sample is hand-picked, not random: the numbers describe this sample only, not the internet.
- The key-exchange probe is one handshake from one client (OpenSSL 3.5, one network). Servers may negotiate differently
  with browsers or from other networks.
- 7 hosts did not negotiate TLS 1.3. This includes servers without TLS 1.3 and possibly servers that refuse such probes.
  They are scored as classical, so the HIGH counts are upper bounds.
- Ratings depend on category assumptions (X, Y), not on properties of each individual site.
- Some sources behind X and Y are vendor reports or secondary summaries; see the assumptions file.

## Benchmark results (laptop)

Intel Core i5-12450H, 7.6 GB RAM visible to WSL2 Ubuntu, Python 3.14, liboqs 0.17.0. Five runs of 500 iterations each;
median of the five run medians (`data/bench_primitives_summary.csv`). Timings include Python call overhead,
so compare algorithms against each other rather than quoting absolute values. RSA key generation varies a lot between
runs because it searches for random primes.

| | RSA-2048 | ML-KEM-768 | X25519 | X25519 + ML-KEM-768 |
|---|---|---|---|---|
| Key generation (ms) | 29.5 | 0.0115 | 0.0244 | 0.0369 |
| Encapsulate (ms) | 0.0177 | 0.0126 | 0.0498 | 0.0658 |
| Decapsulate (ms) | 0.4586 | 0.0145 | 0.0269 | 0.0404 |
| Public key (bytes) | 294 | 1,184 | 32 | 1,216 |
| Ciphertext (bytes) | 256 | 1,088 | 32 | 1,120 |

| Signature | RSA-2048 | ECDSA P-256 | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|---|---|
| Sign (ms) | 0.4528 | 0.0197 | 0.0518 | 0.084 | 0.1073 |
| Verify (ms) | 0.0165 | 0.0583 | 0.0235 | 0.0368 | 0.0562 |
| Signature (bytes) | 256 | 71 | 2,420 | 3,309 | 4,627 |

The cost of post-quantum algorithms on this machine is in bytes on the wire, not in computation.

## Run it

Scanner (run from WSL/Ubuntu, the key-exchange probe needs OpenSSL 3.5 or newer):

```bash
source ~/pqc-venv/bin/activate
pip install -r requirements.txt cryptography pandas matplotlib

# hosts.txt: host,category,asset_type   (category: banking|government|healthcare|ecommerce|general|iot)
python scanner/pqc_scanner.py data/hosts.txt --z 10 --scenario baseline --out data/results.csv
python scanner/analyze.py data/results.csv
```

Benchmark (needs liboqs 0.17.0 and `liboqs-python`):

```bash
for i in 1 2 3 4 5; do python benchmarks/bench_primitives.py --iters 500 --label laptop-wsl --out data/bench_run$i.csv; done
python benchmarks/aggregate_runs.py "data/bench_run*.csv" --out data/bench_primitives_summary.csv
```

Only scan hosts you are allowed to scan. The scanner performs ordinary TLS handshakes: one for the certificate and one for the key-exchange probe.

## Roadmap

1. Part C and TLS-level Part B: handshake bytes and time for RSA, ECDSA and ML-DSA certificate chains with classical and hybrid key exchange, then under packet loss and MTU limits.
2. Repeat the benchmark on a Raspberry Pi.
3. Add SSH host keys and code-signing certificates to the scanner.
4. Replace secondary sources in the assumptions file with primary ones.
