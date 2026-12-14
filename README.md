# AFR-SP: Agile Forensic-Ready Security and Privacy for Pervasive Systems

Reference code for the paper *Agile Forensic-Ready Security and Privacy for Pervasive Systems (AFR-SP)*
by anonymous authors (identities withheld for double-blind review).

All programs use synthetic data only. They do not access the network, and they read or write only the
files named below. The secure enclave is **emulated in software**; latencies are measured on a laptop,
not on a microcontroller.

> **Security note.** All keys in this repository are derived from a fixed random seed so that the experiments are reproducible. They are test keys only: do not use them, or this emulated enclave, to protect real data. The synthetic events contain no real personal data.

## Contents

| File | What it does | Paper section |
|---|---|---|
| `afrsp_poc.py` | Selective cryptographic logger: HMAC chain, keyed StateHash, enclave-triggered signed Merkle checkpoints over SHA-256(E_t), sealed state with a monotonic counter, circular buffer, verifier (key holder and third party), 15 tamper scenarios, design tests (restart, rollback, buffer overflow, silent firmware, checkpoint deletion) and the OTA investigation | IV.D, Tables II and III |
| `afrsp_gate.py`, `schema.json`, `demo/` | CI/CD gate: Privacy Linter and Schema Conformance Test driven by the per-field decision table (including the OTA table with STRIDE/LINDDUN reasons), plus a log-integrity test; three simulated sprints and a 20-snippet linter evaluation | IV.E, Table IV |
| `afrsp_compare.py` | AFR-SP versus verbose logging, a simplified Schneier–Kelsey-style secure log, masking, a compact binary log with the same fields (BIN) and BIN with signed checkpoints at the same frequency (BIN+CP) | IV.F, Table V |
| `run_all.sh` | Runs everything and writes `results/v2_*` | |
| `results/` | Raw outputs of the runs reported in the paper | |

## Reproduce

Requires Python 3.10 or newer.

```
pip install -r requirements.txt
python3 afrsp_poc.py --seed 7        # about 10-20 s; also try --seed 1, 2, 3
python3 afrsp_gate.py --all          # three sprints + conformance test + linter evaluation
python3 afrsp_compare.py             # six schemes on the same 86,400 events
bash run_all.sh                      # all of the above, outputs in results/
```

Single files can be checked with `python3 afrsp_gate.py --target demo/sprint2_bug.py`
(exit code 1 means the gate blocks the change).

## What to expect

Sizes and detection outcomes are deterministic for a given seed; timings vary by a few percent between runs.

* Volume reduction of the selective format versus verbose JSON: 78.69 % (77.98 % including checkpoints).
* None of the values of the fields designated as PII appears in the stored output. This is not a proof of
  anonymity: timestamps, sequence numbers and the device identity remain.
* Checkpoints are 184 B (they now carry the epoch and the record count); volume reduction 78.69 % (77.96 % including checkpoints).
* `afrsp_poc.py`: 14 of 15 scenarios detected; the exception (a collector that deletes the newest checkpoint)
  is detected once the node uploads its next checkpoint, as reported in the paper. The design tests report, for each
  case, what is detected and what is not (for example, a newest checkpoint deleted on the node is not visible in the
  uploaded data until the next checkpoint or a signed attestation of the head).
* `afrsp_gate.py`: sprint 1 passes, sprint 2 is blocked, sprint 3 passes; the Schema Conformance Test catches a mutant
  logger that hashes a PII field; the linter detects 10 of 10 direct violations, flags 0 of 8 clean snippets and misses
  the 2 indirect cases.
* `afrsp_compare.py`: on the eight storage-attacker scenarios AFR-SP and BIN+CP detect 8, SK and Mask 5, BIN 4. A ninth
  scenario (a record written after the last checkpoint when power is lost) is detected only by AFR-SP. BIN+CP needs
  about 2.76 MB/day less than AFR-SP: the per-record HMAC chain is what the extra bytes buy.

## Measurement environment of the reported runs

MacBook Pro, Apple M2 Max, 32 GB RAM, macOS 26.1, Python 3.13.18, OpenSSL 3.5.9, cryptography 50.0.2.
The `results/` folder holds the outputs (`v2_*`) of four runs of `afrsp_poc.py` (seeds 7, 1, 2, 3), of the gate and of
the comparison; the files without the prefix are from version 1 of the code. Timings in a repeated run can differ slightly from the figures printed in the paper.

## Limitations

* Software-emulated enclave (including the sealed storage and the monotonic counter) and synthetic events; no on-device (ESP32-S3) measurement yet, and no measurement of signing and flash writes on a microcontroller.
* The Schneier–Kelsey-style baseline is a simplified re-implementation (key evolution and chaining only).
* The Privacy Linter is a static check over Python logging calls and misses personal data that is passed
  through helper functions or intermediate variables.
* The GitHub Actions workflow in `.github/workflows/` has not been run on a hosted runner at the time of writing.

## License

MIT, see `LICENSE`.
