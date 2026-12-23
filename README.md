# PQC Migration Research

Prioritising and costing the RSA-to-post-quantum migration.

RSA-2048 is not broken. The risk is that data recorded today can be decrypted once a large quantum
computer exists ("harvest now, decrypt later"), and that RSA/ECC signatures could later be forged. NIST IR 8547
deprecates RSA and ECC after 2030 and disallows them after 2035. This project builds tools to decide **what to migrate first**
and measures **what migration costs**.

## Status

| Part | What | State |
|---|---|---|
| A | Migration readiness scanner with Mosca risk scoring | working (v3) |
| B | RSA vs ML-KEM vs hybrid TLS benchmark on laptop and Raspberry Pi | planned |
| C | Certificate chain size study (RSA/ECDSA vs ML-DSA) | planned |

## Findings so far

Scan of 53 hand-picked public hosts (banks, government, healthcare, e-commerce, universities, tech) on 2026-12-23.
52 were reachable; 1 (`www.uidai.gov.in`) rejected the TLS handshake.

| Certificate key | Hosts | Share of 52 |
|---|---|---|
| RSA-2048 | 38 | 73.1% |
| RSA-4096 | 1 | 1.9% |
| ECC secp256r1 | 12 | 23.1% |
| ECC secp384r1 | 1 | 1.9% |
| Post-quantum | 0 | 0% |

In this sample 39 of 52 hosts (75%) present RSA certificates, 13 (25%) present ECC, and none present a post-quantum key.

**How to read the risk ratings.** The HIGH / MEDIUM / LOW labels come from Mosca's inequality (X + Y > Z) using
assumed values for data lifetime (X) and migration time (Y) per category. They are model output, not measurements.
`data/sensitivity.png` shows how the share of HIGH hosts changes with the quantum-arrival assumption (Z) under two
migration-time scenarios. Every assumption and its source (or "no source found") is listed in
[`paper/assumptions_and_sources.md`](paper/assumptions_and_sources.md).

### Limitations

- The sample is hand-picked, not random: the numbers describe this sample only, not the internet.
- The scanner reads the **certificate** key. Harvest-now-decrypt-later risk depends on the **key exchange**, which is not yet measured.
  A host with an RSA certificate may already use hybrid post-quantum key exchange.
- Ratings depend on category assumptions, not on properties of each individual site.
- Some sources behind X and Y are vendor reports or secondary summaries; see the assumptions file.

## Run it

```powershell
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt

# hosts.txt: host,category,asset_type   (category: banking|government|healthcare|ecommerce|general|iot)
python scanner\pqc_scanner.py data\hosts.txt --z 10 --scenario baseline --out data\results.csv
python scanner\analyze.py data\results.csv
```

Outputs in `data/`: `results.csv` (per host, sorted in suggested migration order), `summary_keys.csv`,
`summary_category.csv`, `sensitivity.csv`, `sensitivity.png`.

Only scan hosts you are allowed to scan. The scanner performs one ordinary TLS handshake per host.

## Roadmap

1. Detect the key-exchange group (hybrid post-quantum or not), not just the certificate key.
2. Add SSH host keys and code-signing certificates.
3. Part B: handshake time, bytes and CPU for RSA, ML-KEM-768 and X25519+ML-KEM-768 under packet loss and MTU limits, on a laptop and a Raspberry Pi.
4. Part C: certificate chain size and the initial TCP congestion window.
5. Replace secondary sources in the assumptions file with primary ones.

![Sensitivity of HIGH-risk share to Z and Y](data/sensitivity.png)
