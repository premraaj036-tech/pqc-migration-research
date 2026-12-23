# Model assumptions and sources

The scanner (v4) looks at two different things for every host, because they are two different risks.

| Risk | What is examined | Rule | Why |
|---|---|---|---|
| **Confidentiality** (harvest now, decrypt later) | The key-exchange group the server negotiates (one TLS 1.3 handshake with `openssl s_client`, offering X25519MLKEM768 first and classical groups as fallback) | HIGH if **X + Y > Z**, unless a hybrid post-quantum group was negotiated (then MITIGATED) | Recorded traffic can be decrypted later, so the data shelf life X counts |
| **Authentication** (forged certificates) | The public key in the server certificate (RSA/ECC) | HIGH if **Y > Z** (X = 0) | A certificate can only be forged once a quantum computer exists. Nothing recorded today is exposed afterwards, so there is no shelf life. The question is whether migration finishes before Z |

Both use the same cut-offs: margin > 0 is HIGH, margin > -3 is MEDIUM, otherwise LOW. A host's overall
rating is the worse of the two. Treating certificate keys with X = 0 is a modelling choice made in this project
(version 3 of the scanner applied X to the certificate key, which overstated the risk of certificates). Check it
against the literature before submission.

In both rules **X** = years the data must stay confidential, **Y** = years the organisation needs to migrate to
post-quantum cryptography, **Z** = years until a cryptographically relevant quantum computer (CRQC) exists.

Mosca's inequality is from M. Mosca, "Cybersecurity in an era with quantum computers: will we be ready?"
(IACR ePrint 2015/1075; verify the exact citation before use).

Every value is labelled **Sourced**, **Partly sourced** or **Assumption**. Assumptions are
varied in the sensitivity analysis (`data/sensitivity.png`) rather than defended.

Scan date: 2026-12-23. Sources were last checked on that date.

---

## Z: years until a CRQC

Z is a probability distribution, not a single number. The scanner treats it as a parameter and sweeps
Z = 5, 8, 10, 12, 15, 20, 25, 30.

| Z | What it means | Basis | Status |
|---|---|---|---|
| 10 (default) | Planning against an event that experts rate as 28-49% likely | Global Risk Institute, *Quantum Threat Timeline Report 2025*: CRQC "quite possible (28-49%)" within 10 years | Sourced |
| 15 | More likely than not | Same report: "likely (51-70%)" within 15 years | Sourced |
| 5 | Aggressive case | Practitioner surveys (e.g. DigiCert, MHP) report many IT leaders expect it within 5 years. These are opinion surveys of IT staff, not quantum experts | Weak: use only as a stress case |
| 20-30 | Optimistic case | No specific source; shows where each category stops being HIGH | Assumption |

Resource estimates behind the timeline: Gidney (2025), "How to factor 2048 bit RSA integers with less than a
million noisy qubits" (arXiv:2505.15917; verify). The GRI report defines CRQC as one that can factor
RSA-2048 in under 24 hours.

Sources
- GRI Quantum Threat Timeline Report 2025: https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/
- DigiCert Quantum Readiness Outlook: https://www.digicert.com/content/dam/digicert/pdfs/report/quantum-readiness-outlook.pdf

---

## X: confidentiality lifetime, per category

| Category | X (years) | Basis | Status |
|---|---|---|---|
| government | 25 | US Executive Order 13526: original classification may last up to 25 years (also the automatic-declassification horizon). This is a US rule used as a proxy; an Indian equivalent should replace it if found | Partly sourced |
| healthcare | 25 | Health data stays sensitive for a patient's lifetime (Forescout; vendor claims of up to 120 years for infant records). 25 is a deliberately conservative lower bound. Legal minimum retention is much shorter (Indian Medical Council Regulations 2002: 3 years for indoor-patient records) but retention is not the same as confidentiality lifetime | Partly sourced |
| banking | 10 | Record-retention rules found: RBI KYC instructions "at least five years" after the relationship ends; an older RBI circular (2009, PMLA amendment) says ten years. The EU PQC roadmap treats data that must stay confidential for 10+ years as "high risk". The current 2025 RBI directions were not read in full: verify before citing | Partly sourced |
| ecommerce | 5 | No source found | Assumption |
| general | 2 | Short-lived session data. Atos notes data with a shelf life of "a few days" (e.g. secure website access) can wait longer to migrate | Assumption |
| iot | 10 | Long device life; no source for a specific number | Assumption |

Sources
- EO 13526: https://www.archives.gov/about/laws/appendix/13526.html and 32 CFR 2001.12 https://www.ecfr.gov/current/title-32/subtitle-B/chapter-XX/part-2001
- Forescout, PQC in healthcare: https://www.forescout.com/research-labs/pqc-in-healthcare-from-data-risk-to-migration-readiness/
- Indian Medical Council Regulations 2002, 1.3.1: https://www.nmc.org.in/rules-regulations/code-of-medical-ethics-regulations-2002/
- RBI circular (ten years): https://website.rbi.org.in/documents/87730/39710850/CIRCFT110909.pdf
- RBI KYC Directions: https://www.rbi.org.in/SCRIPTS/BS_ViewMasDirections.aspx?id=13141
- EU Coordinated Implementation Roadmap: https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography
- Atos, PQC: https://atos.net/en/lp/digital-security-magazine/pqc-the-intricacy-of-implementing-a-game-changer-innovation

---

## Y: migration time

The literature disagrees widely, so the scanner has two scenarios (`--scenario baseline|conservative`).

**Evidence found**

| Evidence | Value | Note |
|---|---|---|
| DigiCert survey: how long leaders expect enterprise-wide deployment | 3-5 years | Self-reported by IT/security leaders |
| IBM Institute for Business Value (2023) | "more than a decade" | Self-reported by leaders |
| NIST (IR 8547 coverage): earlier cryptographic transitions | 10-20 years | Whole ecosystem, not one organisation |
| Peer-reviewed analysis in *Computers* (reported by Quartz) | small 5-7, medium 8-12, large 12-15+ years | Found through a secondary source; locate the original paper before citing |
| Regulatory deadlines | US federal high-value assets: key establishment by 2030-12-31, signatures by 2031-12-31. EU high-risk use cases: by end of 2030. NIST: RSA/ECC deprecated after 2030, disallowed after 2035. NSA CNSA 2.0: software/firmware signing and networking equipment by 2030, browsers/servers/cloud by 2033, all NSS by 2035 | These are deadlines (a budget for Y), not measurements of how long migration takes |

**Scenario tables (years)**

| Category | baseline | conservative | How conservative was derived |
|---|---|---|---|
| government | 5 | 12 | large organisation: low end of 12-15 |
| banking | 4 | 12 | large organisation |
| healthcare | 4 | 8 | medium organisation: low end of 8-12 |
| ecommerce | 3 | 8 | medium organisation |
| general | 2 | 5 | small organisation: low end of 5-7 |
| iot | 8 | 12 | large organisation (hardware also uses the x2.0 asset factor) |

- baseline values follow the 3-5 year leader estimates and the regulator deadlines: **Partly sourced**.
- conservative values use the low end of each peer-reviewed range: **Partly sourced**. The mapping
  from category to organisation size (e.g. banking = large) is an **Assumption**.

**Asset-type factor** multiplies Y: web 1.0, api 1.0, vpn 1.5, signing 1.5, iot 2.0.
**Assumption.** Motivation: NSA and NIST timelines treat firmware signing and network equipment
separately from web servers; Forescout reports medical IoT/OT devices are far less PQC-ready than
IT systems. No source gives these multipliers.

Sources
- NIST IR 8547: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- NIST roadmap summary (10-20 year transitions): https://www.helpnetsecurity.com/2026/10/28/nist-post-quantum-cryptography-migration-roadmap/
- NSA CNSA 2.0 timeline (summary): https://www.entrust.com/blog/2022/10/nsa-announces-new-post-quantum-resistant-algorithm-suite-2-0-and-transition-timetable
- IBM IBV 2023: https://www.ibm.com/downloads/documents/us-en/1443d5f5af4f5316
- Quartz, migration behind schedule (points to the *Computers* analysis): https://qz.com/post-quantum-cryptography-migration-behind-schedule-051426

---

## Known limitations of the model

1. Risk labels depend on assumed X and Y per category, not on measured properties of each site.
   Two hosts with the same RSA-2048 certificate get different ratings if their categories differ.
2. The key-exchange probe is one handshake per host from one network location and one client. A server may
   negotiate differently for other clients (browsers, other networks), and TLS 1.2-only servers are treated as
   classical. A site that supports hybrid key exchange only on some endpoints will be missed.
3. The sample is a hand-picked set of public hosts, not a random sample of the internet.
4. Category thresholds are cut at margin > 0 (HIGH), > -3 (MEDIUM), otherwise LOW. The -3 cut-off is arbitrary.
5. Several sources are vendor reports or secondary summaries (see status column). Replace them with primary
   sources where possible before submission.
