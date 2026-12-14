#!/usr/bin/env python3
"""
AFR-SP versus classic secure logging -- measured comparison on the same 24-hour synthetic trace.

Six logging schemes process exactly the same 86,400 events (afrsp_poc.raw_event, same seed):
  RAW      verbose JSON, no integrity protection
  SK       Schneier-Kelsey-style secure log (simplified): verbose JSON + forward-secure HMAC chain
           Y_j = HMAC(K_j, Y_{j-1} || seq || payload),  K_{j+1} = SHA-256(K_j)  (old key erased)
  MASK     masking: PII fields replaced by '***', then HMAC chain with one fixed key
  BIN      compact binary record with the SAME fields as AFR-SP (58 B: header, EventID, timestamp,
           StateHash), no integrity protection except sequence numbers
  BIN+CP   BIN + the same signed Merkle checkpoints at the same frequency (enclave builds the leaves),
           but NO per-record HMAC chain
  AFR-SP   afrsp_poc.py: 90-byte records (BIN + HMAC chain) + signed Merkle checkpoints

BIN and BIN+CP separate the gain of the binary format and the hash from the gain of the checkpoints and of the
per-record HMAC chain. SK is a simplified re-implementation of the key-evolution and chaining idea of
Schneier & Kelsey (1999); it has no per-entry encryption and no trusted-server protocol.

Run:  python3 afrsp_compare.py [--events 86400] [--seed 7]      -> prints a summary, writes compare_results.json
"""
import argparse, hashlib, hmac, json, os, platform, random, statistics, struct, sys, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import afrsp_poc as P
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

T0 = 1_767_225_600
PII_FIELDS = P.PII_FIELDS
MASK = "***"
SCHEMES = ("RAW", "SK", "MASK", "BIN", "BIN+CP", "AFR-SP")

def pii_values(ev):
    out = []
    for f in PII_FIELDS:
        v = ev[f]
        out += [str(x) for x in v] if isinstance(v, list) else [str(v)]
    return out

def masked(ev): return {k: (MASK if k in PII_FIELDS else v) for k, v in ev.items()}
def evolve(k): return hashlib.sha256(k).digest()

# ------------------------------------------------------------------ chain verifier for SK and MASK
def verify_chain(records, key0, evolving, n_max):
    findings, y_prev, expected = [], b"\x00" * 32, 0
    keys = [key0]
    if evolving:
        for _ in range(n_max + 1): keys.append(evolve(keys[-1]))
    order = [r[0] for r in records]
    if order != sorted(order): findings.append("records out of order")
    seen = set()
    for seq, payload, mac in records:
        if seq in seen: findings.append(f"duplicate seq {seq}")
        seen.add(seq)
        if seq != expected: findings.append(f"seq {seq}: expected {expected} (gap or reorder)")
        k = keys[seq] if evolving else key0
        calc = hmac.new(k, y_prev + struct.pack(">I", seq) + payload, hashlib.sha256).digest()
        if calc != mac: findings.append(f"seq {seq}: MAC mismatch")
        y_prev, expected = mac, seq + 1
    return findings

# ------------------------------------------------------------------ BIN and BIN+CP
def bin_record(raw, seq, ts_us):
    et, sb = P.classify(raw)
    hdr = struct.pack(P.HDR_FMT, 1, et, seq, 0, 44, 1, 0)
    return hdr + struct.pack(">I", seq) + struct.pack(">Q", ts_us) + hashlib.sha256(sb).digest()      # 58 B, unkeyed hash

class CpOnly:
    """Enclave that builds signed Merkle checkpoints over SHA-256(E_t) but keeps no per-record HMAC chain."""
    def __init__(self, seed):
        self._sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(b"bincp%d" % seed).digest())
        self.pk = self._sk.public_key(); self.leaves, self.no, self.prev, self.seq = [], 0, P.ZERO, 0
    def add(self, e, ts_us):
        self.leaves.append(P.leaf(e)); self.seq += 1
        return self._close(ts_us) if len(self.leaves) >= P.CHECKPOINT_EVERY else None
    def _close(self, ts_us):
        n = len(self.leaves)
        body = struct.pack(P.CP_FMT, self.no, 1, self.seq - n, n, ts_us) + P.merkle_root(self.leaves) + P.ZERO + self.prev
        cp = body + self._sk.sign(body); self.prev = hashlib.sha256(cp).digest(); self.leaves, self.no = [], self.no + 1
        return cp
    def close(self, ts_us): return self._close(ts_us) if self.leaves else None

def verify_bin(records, n_expected=None):
    """Structural checks only (sequence numbers): duplicates, order, gaps."""
    f, seqs = [], [struct.unpack(">I", r[2:6])[0] for r in records]
    if len(set(seqs)) != len(seqs): f.append("duplicate seq")
    if seqs != sorted(seqs): f.append("records out of order")
    if seqs and seqs != list(range(seqs[0], seqs[0] + len(seqs))): f.append("seq gap")
    return f

def verify_bincp(records, cps, pk):
    f = verify_bin(records)
    by = {struct.unpack(">I", r[2:6])[0]: r for r in records}
    prev, expect_no, expect_first, covered = P.ZERO, 0, 0, -1
    for cp in cps:
        c = P.parse_cp(cp)
        try: pk.verify(c["sig"], c["body"])
        except InvalidSignature: f.append("bad signature"); continue
        if c["no"] != expect_no or c["prev"] != prev: f.append("missing/replayed predecessor")
        if c["first"] != expect_first: f.append("seq gap")
        win = [by.get(s) for s in range(c["first"], c["first"] + c["count"])]
        if None in win: f.append("records missing")
        elif P.merkle_root([P.leaf(r) for r in win]) != c["root"]: f.append("Merkle root mismatch")
        prev, expect_no, expect_first, covered = hashlib.sha256(cp).digest(), c["no"] + 1, c["first"] + c["count"], c["first"] + c["count"] - 1
    if any(s > covered for s in by): f.append("records not covered by any checkpoint")
    return f

# ------------------------------------------------------------------ one pass per scheme
def timed_pass(name, n, seed, op, size_of, pii_check):
    rng = random.Random(seed)
    lat, size, pii_hits, store = [], 0, 0, []
    for i in range(n):
        ev = P.raw_event(i, rng, T0)
        vals = pii_values(ev)
        a = time.perf_counter_ns()
        rec = op(i, ev)
        lat.append(time.perf_counter_ns() - a)
        size += size_of(rec)
        pii_hits += pii_check(rec, vals)
        store.append(rec)
    return dict(name=name, lat=lat, size=size, pii=pii_hits, store=store)

def summarize(r, n, raw_size, n_pii_total, extra_bytes=0):
    lat = sorted(r["lat"]); q = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))] / 1000
    tot = r["size"] + extra_bytes
    return dict(bytes_per_record=round(r["size"] / n, 1), mb_per_day=round(r["size"] / 1e6, 2),
                mb_per_day_incl_checkpoints=round(tot / 1e6, 2),
                reduction_vs_raw_pct=round(100 * (1 - r["size"] / raw_size), 2),
                reduction_incl_checkpoints_pct=round(100 * (1 - tot / raw_size), 2),
                pii_values_stored=r["pii"], pii_values_total=n_pii_total,
                latency_us_median=round(q(.5), 2), latency_us_p99=round(q(.99), 2),
                latency_us_mean=round(statistics.mean(lat) / 1000, 2))

def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--events", type=int, default=86_400)
    ap.add_argument("--seed", type=int, default=7); a = ap.parse_args(); n, seed = a.events, a.seed
    if n < 2000: sys.exit('--events must be at least 2000 (the tamper scenarios address records by position)')
    rng0 = random.Random(seed); n_pii_total = 0
    for i in range(n): n_pii_total += len(pii_values(P.raw_event(i, rng0, T0)))
    contains = lambda blob, vals: sum(1 for v in vals if v.encode() in blob)

    raw = timed_pass("RAW", n, seed, lambda i, ev: P.serialize_raw(ev), len, lambda rec, vals: contains(rec, vals))
    raw_size = raw["size"]

    k_sk0 = bytes(random.Random(1).getrandbits(8) for _ in range(32))
    st = {"k": k_sk0, "y": b"\x00" * 32}
    def sk_op(i, ev):
        payload = P.serialize_raw(ev)
        mac = hmac.new(st["k"], st["y"] + struct.pack(">I", i) + payload, hashlib.sha256).digest()
        st["y"] = mac; st["k"] = evolve(st["k"])
        return (i, payload, mac)
    sk = timed_pass("SK", n, seed, sk_op, lambda r: 4 + len(r[1]) + 32, lambda r, vals: contains(r[1], vals))

    k_m = bytes(random.Random(2).getrandbits(8) for _ in range(32))
    stm = {"y": b"\x00" * 32}
    def mask_op(i, ev):
        payload = P.serialize_raw(masked(ev))
        mac = hmac.new(k_m, stm["y"] + struct.pack(">I", i) + payload, hashlib.sha256).digest()
        stm["y"] = mac
        return (i, payload, mac)
    mk = timed_pass("MASK", n, seed, mask_op, lambda r: 4 + len(r[1]) + 32, lambda r, vals: contains(r[1], vals))

    bn = timed_pass("BIN", n, seed, lambda i, ev: bin_record(ev, i, (T0 + i) * 1_000_000), len, lambda rec, vals: contains(rec, vals))

    co = CpOnly(seed); Cb = []; bc_lat, bc_cp = [], []
    rng = random.Random(seed); bc_size = bc_pii = 0; BCR = []
    for i in range(n):
        ev = P.raw_event(i, rng, T0); vals = pii_values(ev)
        s = time.perf_counter_ns(); rec = bin_record(ev, i, (T0 + i) * 1_000_000); cp = co.add(rec, (T0 + i) * 1_000_000); d = time.perf_counter_ns() - s
        (bc_cp if cp else bc_lat).append(d); bc_size += len(rec); bc_pii += contains(rec, vals); BCR.append(rec)
        if cp: Cb.append(cp)
    cp = co.close((T0 + n) * 1_000_000)
    if cp: Cb.append(cp)
    bincp = dict(name="BIN+CP", lat=bc_lat, size=bc_size, pii=bc_pii)

    enc = P.Enclave(seed); node = P.Node(enc); R, C, lat, cpev = [], [], [], []
    rng = random.Random(seed); size = pii = 0
    for i in range(n):
        ev = P.raw_event(i, rng, T0); vals = pii_values(ev); ts = (T0 + i) * 1_000_000
        s = time.perf_counter_ns(); rec = node.log(ev, ts); d = time.perf_counter_ns() - s
        (cpev if node.last_cp else lat).append(d); size += len(rec); pii += contains(rec, vals)
        if node.closed:
            b, c = node.upload(); R += b; C += c
    node.force_close((T0 + n) * 1_000_000); b, c = node.upload(); R += b; C += c
    afr = dict(name="AFR-SP", lat=lat, size=size, pii=pii)

    res = {"platform": dict(machine=platform.machine(), system=platform.platform(), python=platform.python_version()),
           "events": n, "seed": seed, "version": 2}
    res["RAW"] = summarize(raw, n, raw_size, n_pii_total)
    res["SK"] = summarize(sk, n, raw_size, n_pii_total)
    res["MASK"] = summarize(mk, n, raw_size, n_pii_total)
    res["BIN"] = summarize(bn, n, raw_size, n_pii_total)
    res["BIN+CP"] = summarize(bincp, n, raw_size, n_pii_total, sum(map(len, Cb)))
    res["AFR-SP"] = summarize(afr, n, raw_size, n_pii_total, sum(map(len, C)))
    for s_, cpl, cps_ in (("BIN+CP", bc_cp, Cb), ("AFR-SP", cpev, C)):
        res[s_]["checkpoint_bytes_total"] = sum(map(len, cps_))
        res[s_]["latency_us_mean_incl_checkpoint"] = round((sum(bincp["lat"] if s_ == "BIN+CP" else lat) + sum(cpl)) / n / 1000, 2)
        res[s_]["window_closing_event_us_median"] = round(statistics.median(cpl) / 1000, 1)
    # volume decomposition (MB/day): where does the reduction come from?
    v = {s_: res[s_]["mb_per_day_incl_checkpoints"] for s_ in SCHEMES}
    res["decomposition_mb_per_day"] = dict(
        raw=v["RAW"], binary_format_and_statehash=round(v["RAW"] - v["BIN"], 2), signed_checkpoints=round(v["BIN+CP"] - v["BIN"], 2),
        per_record_hmac_chain=round(v["AFR-SP"] - v["BIN+CP"], 2), afr_sp=v["AFR-SP"], bin=v["BIN"], bin_cp=v["BIN+CP"])

    t = time.perf_counter(); f_sk = verify_chain(sk["store"], k_sk0, True, n); res["SK"]["verify_full_day_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter(); f_mk = verify_chain(mk["store"], k_m, False, n); res["MASK"]["verify_full_day_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter(); f_bn = verify_bin(bn["store"]); res["BIN"]["verify_full_day_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter(); f_bc = verify_bincp(BCR, Cb, co.pk); res["BIN+CP"]["verify_full_day_s"] = round(time.perf_counter() - t, 3)
    t = time.perf_counter(); f_afr = P.verify(R, C, enc.escrow_key(), enc.pk); res["AFR-SP"]["verify_full_day_s"] = round(time.perf_counter() - t, 3)
    res["clean_verification_findings"] = dict(SK=len(f_sk), MASK=len(f_mk), BIN=len(f_bn), BIN_CP=len(f_bc), AFR_SP=len(f_afr))

    # ---------------------------------------------------------------- tamper scenarios (storage attacker A1)
    i = 1234
    SKs, MKs, BNs = sk["store"], mk["store"], bn["store"]
    sk_v = lambda recs: bool(verify_chain(recs, k_sk0, True, n))
    mk_v = lambda recs: bool(verify_chain(recs, k_m, False, n))
    bn_v = lambda recs: bool(verify_bin(recs))
    bc_v = lambda recs, cps=Cb: bool(verify_bincp(recs, cps, co.pk))
    af_v = lambda recs, cps=C: bool(P.verify(recs, cps, enc.escrow_key(), enc.pk))
    def flip_chain(recs, j):
        r = list(recs); s, p, m = r[j]; p = bytearray(p); p[10] ^= 1; r[j] = (s, bytes(p), m); return r
    def flip_bin(recs, j):
        r = list(recs); b = bytearray(r[j]); b[30] ^= 1; r[j] = bytes(b); return r
    scen = []
    def add(name, sk_r, mk_r, bn_r, bc_r, af_r): scen.append(dict(scenario=name, SK=sk_r, MASK=mk_r, BIN=bn_r, BIN_CP=bc_r, AFR_SP=af_r))
    sw = lambda L: L[:i] + [L[i+1], L[i]] + L[i+2:]
    add("Alter one past record", sk_v(flip_chain(SKs, i)), mk_v(flip_chain(MKs, i)), bn_v(flip_bin(BNs, i)), bc_v(flip_bin(BCR, i)), af_v(flip_bin(R, i)))
    add("Delete one record", sk_v(SKs[:i] + SKs[i+1:]), mk_v(MKs[:i] + MKs[i+1:]), bn_v(BNs[:i] + BNs[i+1:]), bc_v(BCR[:i] + BCR[i+1:]), af_v(R[:i] + R[i+1:]))
    add("Swap two adjacent records", sk_v(sw(SKs)), mk_v(sw(MKs)), bn_v(sw(BNs)), bc_v(sw(BCR)), af_v(sw(R)))
    add("Duplicate (replay) a record", sk_v(SKs[:i] + [SKs[i-5]] + SKs[i:]), mk_v(MKs[:i] + [MKs[i-5]] + MKs[i:]),
        bn_v(BNs[:i] + [BNs[i-5]] + BNs[i:]), bc_v(BCR[:i] + [BCR[i-5]] + BCR[i:]), af_v(R[:i] + [R[i-5]] + R[i:]))
    fs = (i, SKs[i][1], os.urandom(32)); fm = (i, MKs[i][1], os.urandom(32))
    fb = BNs[i][:26] + os.urandom(32); fa = R[i][:58] + os.urandom(32)
    add("Insert a forged record", sk_v(SKs[:i] + [fs] + SKs[i:]), mk_v(MKs[:i] + [fm] + MKs[i:]), bn_v(BNs[:i] + [fb] + BNs[i:]),
        bc_v(BCR[:i] + [fb] + BCR[i:]), af_v(R[:i] + [fa] + R[i:]))
    add("Truncate the last 30 records", sk_v(SKs[:-30]), mk_v(MKs[:-30]), bn_v(BNs[:-30]), bc_v(BCR[:-30]), af_v(R[:-30]))
    add("Delete the entire log", sk_v([]), mk_v([]), bn_v([]), bc_v([]), af_v([]))
    add("Roll back to an older consistent copy", sk_v(SKs[:n // 2]), mk_v(MKs[:n // 2]), bn_v(BNs[:n // 2]), bc_v(BCR[:n // 2]), af_v(R[:n // 2]))
    # --- 9th scenario: record written after the last checkpoint when power is lost (the open window cannot be closed)
    rngc = random.Random(seed + 5); ec = P.Enclave(seed + 5); nc = P.Node(ec); cc = CpOnly(seed + 5); bcr, bcc = [], []
    for k in range(100):                                    # 1 full window + 40 events in the open one
        evc = P.raw_event(k, rngc, T0); tsc = (T0 + k) * 1_000_000
        nc.log(evc, tsc); rb = bin_record(evc, k, tsc); c_ = cc.add(rb, tsc); bcr.append(rb)
        if c_: bcc.append(c_)
    rec_boot, _ = ec.power_cycle((T0 + 101) * 1_000_000); nc.open.append(rec_boot)
    for k in range(101, 161):
        evc = P.raw_event(k, rngc, T0); nc.log(evc, (T0 + k) * 1_000_000)
    nc.force_close((T0 + 161) * 1_000_000); Rc, Cc = nc.upload()
    clean_afr = P.verify(Rc, Cc, ec.escrow_key(), ec.pk)
    idx = next(x for x, r in enumerate(Rc) if P.parse_rec(r)["epoch"] == 1 and P.parse_rec(r)["seq"] == 90)
    afr_tail = bool(P.verify(flip_bin(Rc, idx), Cc, ec.escrow_key(), ec.pk)) and not clean_afr
    bc_clean = verify_bincp(bcr, bcc, cc.pk); bc_tail = verify_bincp(flip_bin(bcr, 90), bcc, cc.pk) != bc_clean
    scen.append(dict(scenario="Alter a record written after the last checkpoint (power lost)", SK=None, MASK=None, BIN=False, BIN_CP=bc_tail, AFR_SP=afr_tail))
    res["tamper"] = scen
    res["tamper_detected"] = {k: sum(bool(s[k]) for s in scen[:8]) for k in ("SK", "MASK", "BIN", "BIN_CP", "AFR_SP")}
    res["tamper_total"] = 8
    res["tamper_detected_with_crash_tail"] = {k: sum(bool(s[k]) for s in scen) for k in ("BIN", "BIN_CP", "AFR_SP")}

    # ---------------------------------------------------------------- out-of-model case: the chain key K_SE (or the chain key of SK/Mask) leaks
    kk, j = n // 2, (40_000 if n >= 50_000 else 4 * n // 9)
    k_now = k_sk0
    for _ in range(kk): k_now = evolve(k_now)
    s_, p_, m_ = SKs[j]; p2 = bytearray(p_); p2[10] ^= 1
    forged = (s_, bytes(p2), hmac.new(k_now, SKs[j-1][2] + struct.pack(">I", s_) + bytes(p2), hashlib.sha256).digest())
    sk_kc = sk_v(SKs[:j] + [forged] + SKs[j+1:])
    mm = list(MKs); y = MKs[j-1][2]
    for t_ in range(j, n):
        s_, p_, _ = mm[t_]; p_ = bytes(bytearray(p_)[:10] + bytes([p_[10] ^ 1 if t_ == j else p_[10]]) + bytearray(p_)[11:])
        mac = hmac.new(k_m, y + struct.pack(">I", s_) + p_, hashlib.sha256).digest(); mm[t_] = (s_, p_, mac); y = mac
    mk_kc = mk_v(mm)
    ra = list(R); h = R[j-1][58:]
    for t_ in range(j, len(ra)):
        e = bytearray(ra[t_][:58])
        if t_ == j: e[30] ^= 1
        h = hmac.new(enc.escrow_key(), h + bytes(e), hashlib.sha256).digest(); ra[t_] = bytes(e) + h
    res["key_compromise"] = dict(SK=sk_kc, MASK=mk_kc, BIN="n/a (no key)", BIN_CP="n/a (no chain key)", AFR_SP=af_v(ra))
    json.dump(res, open("compare_results.json", "w"), indent=2)

    # ---------------------------------------------------------------- print
    print(f"\nTrace: {n} events, seed {seed}   ({res['platform']['system']}, Python {res['platform']['python']})\n")
    print(f"{'':36}" + "".join(f"{s_:>10}" for s_ in SCHEMES))
    def row(label, key, fmt="{}"):
        print(f"{label:36}" + "".join(f"{fmt.format(res[s_][key]):>10}" for s_ in SCHEMES))
    row("bytes per record", "bytes_per_record", "{:.1f}")
    row("volume, records only (MB/day)", "mb_per_day", "{:.2f}")
    row("volume incl. checkpoints (MB/day)", "mb_per_day_incl_checkpoints", "{:.2f}")
    row("reduction vs RAW, records (%)", "reduction_vs_raw_pct", "{:.2f}")
    row("reduction vs RAW, incl. cp (%)", "reduction_incl_checkpoints_pct", "{:.2f}")
    print(f"{'PII values stored (of ' + str(n_pii_total) + ')':36}" + "".join(f"{res[s_]['pii_values_stored']:>10}" for s_ in SCHEMES))
    row("latency median (us)", "latency_us_median", "{:.2f}")
    row("latency p99 (us)", "latency_us_p99", "{:.2f}")
    d = res["decomposition_mb_per_day"]
    print(f"\nWhere the volume goes (MB/day): RAW {d['raw']} -> BIN {d['bin']} (binary format + StateHash: -{d['binary_format_and_statehash']}) "
          f"-> BIN+CP {d['bin_cp']} (signed checkpoints: +{d['signed_checkpoints']}) -> AFR-SP {d['afr_sp']} (per-record HMAC chain: +{d['per_record_hmac_chain']})")
    print(f"Verification of the full day (s): " + ", ".join(f"{s_} {res[s_]['verify_full_day_s']}" for s_ in SCHEMES[1:]))
    print(f"Clean-log verification findings (must be 0): {res['clean_verification_findings']}\n")
    print(f"{'Tamper scenario (A1: storage attacker)':44}{'SK':>6}{'MASK':>6}{'BIN':>6}{'BIN+CP':>8}{'AFR-SP':>8}")
    yn = lambda b: 'n/a' if b is None else ('yes' if b else 'NO')
    for s in scen:
        print(f"{s['scenario']:44}{yn(s['SK']):>6}{yn(s['MASK']):>6}{yn(s['BIN']):>6}{yn(s['BIN_CP']):>8}{yn(s['AFR_SP']):>8}")
    dd = res["tamper_detected"]; T = res["tamper_total"]
    print(f"{'Detected':44}{dd['SK']:>4}/{T}{dd['MASK']:>3}/{T}{dd['BIN']:>3}/{T}{dd['BIN_CP']:>5}/{T}{dd['AFR_SP']:>5}/{T}")
    print(f"{'Detected incl. the 9th scenario (BIN, BIN+CP, AFR-SP only)':44}{'':>12}{res['tamper_detected_with_crash_tail']['BIN']:>3}/9{res['tamper_detected_with_crash_tail']['BIN_CP']:>5}/9{res['tamper_detected_with_crash_tail']['AFR_SP']:>5}/9")
    kc = res["key_compromise"]
    print(f"Out-of-model: chain key leaked, past record rewritten -> detected? SK {yn(kc['SK'])}, MASK {yn(kc['MASK'])}, AFR-SP {yn(kc['AFR_SP'])}")
    print("\nwrote compare_results.json")

if __name__ == "__main__":
    main()
