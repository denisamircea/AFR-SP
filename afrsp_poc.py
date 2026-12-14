#!/usr/bin/env python3
"""
AFR-SP proof-of-concept (version 2): selective cryptographic logger + verifier.

Mechanism of Section III.C:
  E_t = Header || EventID || Timestamp || StateHash(S_t \\ P_t)       (1)   58 bytes
  H_t = HMAC_{K_SE}(H_{t-1} || E_t)                                    (2)
  L_t = <E_t, H_t>                                                      (3)   90 bytes
  StateHash = HMAC_{K_SH}(canonical non-PII state), K_SH derived from K_SE inside the enclave
Every M events the *enclave itself* closes a window: Merkle root over leaves SHA-256(0x00 || E_t),
signed with Ed25519, hash-linked to the previous checkpoint, and the enclave state is sealed with a
hardware monotonic counter. Firmware cannot suppress the checkpoint.

Run:  python3 afrsp_poc.py  [--events 86400] [--seed 7]      -> results.json
Everything reported is measured on the machine that runs it.
"""
import argparse, hashlib, hmac, json, os, platform, random, re, statistics, struct, time
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

# ---------------------------------------------------------------- parameters
CHECKPOINT_EVERY = 60          # M, events per checkpoint window (60 s at 1 event/s)
RING_BYTES = 256 * 1024        # log partition reserved on a 1 MB-Flash node
REC_LEN = 90                   # 14 + 4 + 8 + 32 + 32
E_LEN = 58
HDR_FMT = ">BBIBHIB"           # version, type, seq, mode, payload_len, epoch, reserved = 14 B
CP_FMT = ">IIIIQ"              # cp_no, epoch, first_seq, count, ts_us = 24 B
CP_BODY, CP_LEN = 24 + 96, 24 + 96 + 64   # body = 24 + root + h_last + prev ; + Ed25519 signature
assert struct.calcsize(HDR_FMT) == 14 and struct.calcsize(CP_FMT) == 24
PII_FIELDS = ("user_name", "user_email", "patient_id", "src_ip", "mac", "gps")
EV_TELEMETRY, EV_AUTH, EV_OTA, EV_OTA_REJECT, EV_BOOT, EV_OVERFLOW = 1, 2, 3, 4, 0xFD, 0xFE
ZERO = b"\x00" * 32

# Release manifest of the update server (public information used by the investigator for OTA events)
RELEASES = [("2.4.%d" % k, hashlib.sha256(b"AFR-SP release 2.4.%d" % k).hexdigest()) for k in range(6)]

def canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":")).encode()

def derive_k_sh(k_se):
    return hmac.new(k_se, b"AFR-SP StateHash key", hashlib.sha256).digest()

# ---------------------------------------------------------------- synthetic workload
FIRST = ["Ana", "Maria", "Ioana", "Andrei", "Mihai", "Elena", "Radu", "Cristina"]
LAST = ["Popescu", "Ionescu", "Dumitru", "Stan", "Matei", "Georgescu"]

def raw_event(i, rng, t0):
    """One verbose JSON record as a conventional logger would store it."""
    fn, ln = rng.choice(FIRST), rng.choice(LAST)
    kind = rng.choices(["telemetry", "auth", "ota"], weights=[96, 3.9, 0.1])[0]
    ev = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(t0 + i)) + "Z",
        "device_id": "edge-node-0042",
        "fw": "2.3.1",
        "event": kind,
        "user_name": f"{fn} {ln}",
        "user_email": f"{fn.lower()}.{ln.lower()}@example.org",
        "patient_id": f"P-{rng.randint(100000, 999999)}",
        "src_ip": f"10.{rng.randint(0,255)}.{rng.randint(0,255)}.{rng.randint(1,254)}",
        "mac": ":".join(f"{rng.randint(0,255):02x}" for _ in range(6)),
        "gps": [round(44.43 + rng.uniform(-.05, .05), 6), round(26.10 + rng.uniform(-.05, .05), 6)],
        "state": {
            "temp_c": round(rng.uniform(20, 40), 1),
            "hr_bpm": rng.randint(50, 140),
            "batt_pct": rng.randint(5, 100),
            "rssi_dbm": rng.randint(-95, -40),
            "uptime_s": i,
        },
        "hdr": {"proto": "mqtt", "qos": 1, "topic": "site/ward3/telemetry", "msg_id": i},
    }
    if kind == "auth":
        ev["auth"] = {"method": "psk", "result": rng.choice(["ok", "fail"])}
    if kind == "ota":
        signed = rng.random() > .5
        # accepted update: an image from the public release manifest; rejected: a forged image
        digest = (RELEASES[int(hashlib.sha256(b"ota%d" % i).hexdigest(), 16) % len(RELEASES)][1] if signed
                  else hashlib.sha256(b"forged image %d" % i).hexdigest())
        ev["ota"] = {"image_sha256": digest, "signed": signed}
    return ev

def serialize_raw(ev):
    return json.dumps(ev, separators=(",", ":")).encode()

def classify(raw):
    """Event type and the canonical bytes of the evidence state that enters the StateHash
    (the 'hash' fields of the per-field decision table, schema.json)."""
    kind = raw["event"]
    if kind == "ota":
        ok = raw["ota"]["signed"]
        state = {"fw_from": raw["fw"], "image_sha256": raw["ota"]["image_sha256"],
                 "outcome": "installed" if ok else "rejected"}
        return (EV_OTA if ok else EV_OTA_REJECT), canon(state)
    state = {k: v for k, v in raw.items() if k not in PII_FIELDS and k != "ts"}   # S_t \ P_t
    return (EV_TELEMETRY if kind == "telemetry" else EV_AUTH), canon(state)

# ---------------------------------------------------------------- Merkle tree over SHA-256(E_t)
def leaf(e):
    return hashlib.sha256(b"\x00" + e).digest()

def _levels(leaves):
    lvl, out = list(leaves), []
    while True:
        out.append(lvl)
        if len(lvl) == 1:
            return out
        if len(lvl) % 2:
            lvl = lvl + [lvl[-1]]
        lvl = [hashlib.sha256(b"\x01" + lvl[k] + lvl[k + 1]).digest() for k in range(0, len(lvl), 2)]

def merkle_root(leaves):
    return _levels(leaves)[-1][0]

def merkle_proof(leaves, idx):
    path = []
    for lvl in _levels(leaves)[:-1]:
        if len(lvl) % 2:
            lvl = lvl + [lvl[-1]]
        path.append(lvl[idx ^ 1]); idx //= 2
    return path

def merkle_check(e, idx, proof, root):
    h = leaf(e)
    for sib in proof:
        h = hashlib.sha256(b"\x01" + (h + sib if idx % 2 == 0 else sib + h)).digest(); idx //= 2
    return h == root

# ---------------------------------------------------------------- parsing helpers
def parse_rec(r):
    ver, typ, seq, mode, plen, epoch, rsv = struct.unpack(HDR_FMT, r[:14])
    eid, ts = struct.unpack(">IQ", r[14:26])
    return dict(ver=ver, type=typ, seq=seq, mode=mode, plen=plen, epoch=epoch, rsv=rsv,
                eventid=eid, ts=ts, sh=r[26:58], tag=r[58:90], e=r[:58])

def parse_cp(cp):
    no, epoch, first, count, ts = struct.unpack(CP_FMT, cp[:24])
    return dict(no=no, epoch=epoch, first=first, count=count, ts=ts, root=cp[24:56], h_last=cp[56:88],
                prev=cp[88:120], body=cp[:120], sig=cp[120:])

# ---------------------------------------------------------------- emulated enclave
class MonotonicCounter:
    """Models a secure-element counter: it can only be incremented, never set or reset."""
    def __init__(self): self._v = 0
    @property
    def value(self): return self._v
    def increment(self): self._v += 1; return self._v

class SealedStateError(Exception): pass
class RollbackDetected(SealedStateError): pass

class Enclave:
    """Holds K_SE, K_SH, the signing key, the sequence counter and the chain head.
    Exposed operations: append(), tick(), attest(), power_cycle(). Firmware cannot request an HMAC over
    arbitrary input, rewind seq/H_prev, or prevent a checkpoint: append() closes the window by itself
    every M events, and tick() is driven by a secure timer."""
    def __init__(self, seed, counter=None):
        r = random.Random(seed)
        self._k_se = bytes(r.getrandbits(8) for _ in range(32))
        self._k_sh = derive_k_sh(self._k_se)
        self._sk = Ed25519PrivateKey.from_private_bytes(bytes(r.getrandbits(8) for _ in range(32)))
        self.pk = self._sk.public_key()
        self.counter = counter or MonotonicCounter()
        self.M = CHECKPOINT_EVERY
        self.sealed = None            # sealed state, stored in EXTERNAL flash (an attacker with write access can replace it)
        self.locked = False
        self._reset_volatile()

    def _reset_volatile(self):
        self.epoch, self.seq, self._h_prev = 1, 0, ZERO
        self._pending = []            # leaves of the open window
        self._cp_prev, self.cp_no, self.last_cp_ts = ZERO, 0, 0

    # -- core operations ---------------------------------------------------
    def append(self, etype, mode, ts_us, state_bytes):
        """Returns (record, checkpoint-or-None). The StateHash is computed inside the enclave."""
        if self.locked:
            raise SealedStateError("enclave locked after a failed boot")
        sh = hmac.new(self._k_sh, state_bytes, hashlib.sha256).digest()
        hdr = struct.pack(HDR_FMT, 1, etype, self.seq, mode, 44, self.epoch, 0)
        e = hdr + struct.pack(">I", self.seq) + struct.pack(">Q", ts_us) + sh
        h = hmac.new(self._k_se, self._h_prev + e, hashlib.sha256).digest()
        self._h_prev = h
        self._pending.append(leaf(e))
        self.seq += 1
        cp = self._checkpoint(ts_us) if len(self._pending) >= self.M else None
        return e + h, cp

    def _checkpoint(self, ts_us, allow_empty=False):
        n = len(self._pending)
        if n == 0 and not allow_empty:
            return None
        root = merkle_root(self._pending) if n else hashlib.sha256(b"").digest()
        body = struct.pack(CP_FMT, self.cp_no, self.epoch, self.seq - n, n, ts_us) + root + self._h_prev + self._cp_prev
        cp = body + self._sk.sign(body)
        self._cp_prev = hashlib.sha256(cp).digest()
        self._pending, self.cp_no, self.last_cp_ts = [], self.cp_no + 1, ts_us
        self._seal()
        return cp

    def force_checkpoint(self, ts_us):
        """Close the window now (end of trace, switch to Forensic Mode, before shutdown)."""
        return self._checkpoint(ts_us)

    def tick(self, now_us, max_interval_us):
        """Secure timer: if no checkpoint was issued for max_interval, issue one (possibly an empty
        heartbeat). Firmware cannot disable the timer."""
        if now_us - self.last_cp_ts >= max_interval_us:
            return self._checkpoint(now_us, allow_empty=True)
        return None

    def attest(self, nonce):
        """Signed statement of the current head, bound to the verifier's nonce."""
        msg = b"AFR-SP attest" + nonce + struct.pack(">III", self.cp_no, self.epoch, self.seq) + self._h_prev
        return msg, self._sk.sign(msg)

    # -- sealing, restart, rollback protection ------------------------------------
    def _seal(self):
        c = self.counter.increment()
        st = struct.pack(">IIII", c, self.cp_no, self.epoch, self.seq) + self._h_prev + self._cp_prev
        self.sealed = st + hmac.new(self._k_se, b"seal" + st, hashlib.sha256).digest()

    def power_cycle(self, ts_us, sealed=None):
        """Power loss and restart. Volatile state is lost; state is restored from the sealed blob read
        from external flash (the attacker may have replaced it). Returns the EV_BOOT record, or raises."""
        blob = self.sealed if sealed is None else sealed
        self._reset_volatile()
        if blob is None:
            if self.counter.value > 0:
                self.locked = True; raise SealedStateError("sealed state missing but the hardware counter is > 0")
            return None
        st, tag = blob[:-32], blob[-32:]
        if not hmac.compare_digest(tag, hmac.new(self._k_se, b"seal" + st, hashlib.sha256).digest()):
            self.locked = True; raise SealedStateError("sealed state has an invalid tag")
        c, self.cp_no, ep, self.seq = struct.unpack(">IIII", st[:16])
        if c < self.counter.value:
            self.locked = True; raise RollbackDetected(f"sealed counter {c} < hardware counter {self.counter.value}")
        self._h_prev, self._cp_prev = st[16:48], st[48:80]
        self.epoch = ep + 1
        self.locked = False
        return self.append(EV_BOOT, 0, ts_us, canon({"boot": True, "prev_epoch": ep, "restored_seq": self.seq}))

    def escrow_key(self):             # K_SE, handed to the investigator by the escrow agent (K_SH is derived from it)
        return self._k_se

# ---------------------------------------------------------------- node side
class Node:
    """Untrusted firmware side: parses events, calls the enclave, stores records in a bounded ring and uploads.
    Closed windows are kept as (checkpoint, records). When the ring is full, the oldest window's RECORDS are
    dropped (its signed checkpoint stays, so the loss is bounded and authenticated) and the drop is chained."""
    def __init__(self, enclave, ring_bytes=RING_BYTES):
        self.enc, self.ring_bytes = enclave, ring_bytes
        self.open, self.closed = [], []       # open: records of the current window; closed: [cp, records|None]
        self.dropped_records = 0
        self.last_cp = None

    def _size(self):
        return len(self.open) * REC_LEN + sum(CP_LEN + (len(w[1]) * REC_LEN if w[1] else 0) for w in self.closed)

    def _emit(self, etype, mode, ts_us, state_bytes):
        rec, cp = self.enc.append(etype, mode, ts_us, state_bytes)
        self.open.append(rec); self.last_cp = cp
        if cp:
            self.closed.append([cp, self.open]); self.open = []
        return rec

    def log(self, raw, ts_us, mode=0):
        et, sb = classify(raw)
        rec = self._emit(et, mode, ts_us, sb)
        if self.last_cp and self._size() > self.ring_bytes:
            cp_seen = self.last_cp
            self._make_room(ts_us)
            self.last_cp = cp_seen
        return rec

    def _make_room(self, ts_us):
        through = None
        while self._size() > self.ring_bytes:
            w = next((w for w in self.closed if w[1]), None)
            if w is None: break
            c = parse_cp(w[0]); self.dropped_records += len(w[1]); w[1] = None
            through = c["first"] + c["count"] - 1
        if through is not None:       # one chained marker, cumulative: the newest marker always survives
            self._emit(EV_OVERFLOW, 0, ts_us, canon({"dropped_through": through}))

    def force_close(self, ts_us):
        cp = self.enc.force_checkpoint(ts_us)
        if cp:
            self.closed.append([cp, self.open]); self.open = []
        return cp

    def upload(self):
        """Upload everything closed so far; the ring is freed after the collector accepts it."""
        recs, cps = [], []
        for cp, rs in self.closed:
            cps.append(cp); recs += rs or []
        self.closed = []
        return recs, cps

# ---------------------------------------------------------------- verifier
def verify_ex(records, cps, pk, k_se=None):
    """Returns (alerts, notes). With k_se the verifier is the investigator (HMAC chain + StateHash markers);
    without it, it is a third party who only has the public key (Merkle root + signatures)."""
    alerts, notes = [], []
    k_sh = derive_k_sh(k_se) if k_se else None
    recs, order = {}, []
    for r in records:
        if len(r) != REC_LEN:
            alerts.append(f"malformed record ({len(r)} bytes)"); continue
        p = parse_rec(r); key = (p["epoch"], p["seq"]); order.append(key)
        if key in recs: alerts.append(f"duplicate record epoch {key[0]} seq {key[1]}")
        recs.setdefault(key, r)
    if order != sorted(order):
        alerts.append("records out of order")
    markers = {parse_rec(r)["sh"] for r in recs.values() if parse_rec(r)["type"] == EV_OVERFLOW}
    ends = [parse_cp(c)["first"] + parse_cp(c)["count"] - 1 for c in cps if len(c) == CP_LEN and parse_cp(c)["count"]]
    declared_through = max([x for x in ends if k_sh and hmac.new(k_sh, canon({"dropped_through": x}), hashlib.sha256).digest() in markers], default=-1)
    prev_cp, expect_no, expect_first, anchor = ZERO, 0, 0, ZERO
    covered, anchor_of_epoch, epochs_seen = set(), {}, set()
    for cp in cps:
        if len(cp) != CP_LEN:
            alerts.append("malformed checkpoint"); continue
        c = parse_cp(cp)
        try:
            pk.verify(c["sig"], c["body"])
        except InvalidSignature:
            alerts.append(f"checkpoint {c['no']}: bad signature"); continue
        if c["no"] != expect_no or c["prev"] != prev_cp:
            alerts.append(f"checkpoint {c['no']}: missing/replayed predecessor (expected #{expect_no})")
        if c["first"] != expect_first:
            alerts.append(f"checkpoint {c['no']}: seq gap {expect_first}..{c['first'] - 1}")
        keys = [(c["epoch"], s) for s in range(c["first"], c["first"] + c["count"])]
        window = [recs.get(k) for k in keys]; covered.update(keys); epochs_seen.add(c["epoch"])
        missing = [k[1] for k, w in zip(keys, window) if w is None]
        if missing:
            last = c["first"] + c["count"] - 1
            if last <= declared_through:
                notes.append(f"checkpoint {c['no']}: records {c['first']}..{last} dropped on overflow "
                             f"(declared by a chained, enclave-authenticated marker; the signed checkpoint bounds the loss)")
            else:
                alerts.append(f"checkpoint {c['no']}: {len(missing)} record(s) missing (seq {missing[0]}..{missing[-1]})")
        else:
            if k_se:
                h = anchor
                for r in window:
                    if hmac.new(k_se, h + r[:E_LEN], hashlib.sha256).digest() != r[E_LEN:]:
                        alerts.append(f"seq {parse_rec(r)['seq']}: HMAC mismatch (altered/forged/reordered)")
                    h = r[E_LEN:]
                if h != c["h_last"]:
                    alerts.append(f"checkpoint {c['no']}: chain head mismatch")
            root = merkle_root([leaf(r[:E_LEN]) for r in window]) if window else hashlib.sha256(b"").digest()
            if root != c["root"]:
                alerts.append(f"checkpoint {c['no']}: Merkle root mismatch")
        anchor, prev_cp, expect_no, expect_first = c["h_last"], hashlib.sha256(cp).digest(), c["no"] + 1, c["first"] + c["count"]
        anchor_of_epoch[c["epoch"]] = anchor
    extra = sorted(k for k in recs if k not in covered)
    if extra:
        last_epoch = max([k[0] for k in recs] + list(epochs_seen))
        for ep in sorted({k[0] for k in extra}):
            tail = [recs[k] for k in extra if k[0] == ep]
            ok = True
            if k_se:
                h = anchor_of_epoch.get(ep, next((anchor_of_epoch[e] for e in sorted(anchor_of_epoch, reverse=True) if e < ep), ZERO))
                for r in tail:
                    if hmac.new(k_se, h + r[:E_LEN], hashlib.sha256).digest() != r[E_LEN:]:
                        ok = False; alerts.append(f"epoch {ep} seq {parse_rec(r)['seq']}: HMAC mismatch in uncovered tail")
                    h = r[E_LEN:]
            if ep < last_epoch:
                notes.append(f"epoch {ep}: {len(tail)} record(s) after the last checkpoint (reset); "
                             + ("HMAC chain verified" if k_se and ok else "not Merkle-covered"))
            else:
                alerts.append(f"{len(tail)} record(s) not covered by any checkpoint (unverified tail)")
    return alerts, notes

def verify(records, cps, k_se, pk):
    return verify_ex(records, cps, pk, k_se)[0]

def verify_public(records, cps, pk):
    return verify_ex(records, cps, pk, None)[0]

def liveness(cps, now_us, max_interval_us):
    """Collector rule: the newest signed checkpoint must not be older than max_interval."""
    if not cps: return ["no checkpoint received"]
    last = max(parse_cp(c)["ts"] for c in cps)
    return [f"silent node: newest checkpoint is {(now_us - last) / 1e6:.0f} s old"] if now_us - last > max_interval_us else []

def verify_attestation(pk, nonce, att, collector_head_no):
    msg, sig = att
    try: pk.verify(sig, msg)
    except InvalidSignature: return ["attestation: bad signature"]
    if msg[:13] != b"AFR-SP attest" or msg[13:13 + len(nonce)] != nonce: return ["attestation: wrong nonce"]
    cp_no = struct.unpack(">I", msg[13 + len(nonce):17 + len(nonce)])[0]
    return [f"node is at checkpoint #{cp_no} but the collector holds up to #{collector_head_no - 1}"] if cp_no > collector_head_no else []

# ---------------------------------------------------------------- helpers for experiments
def build_trace(n, seed, node_factory=None, t0=1_767_225_600, upload_every_window=True):
    """Runs the node over n events, uploading every closed window. Returns everything the experiments need."""
    rng = random.Random(seed)
    enc = Enclave(seed); node = Node(enc)
    R, C, raw_sizes, log_ns, cpev_ns, pii_values, ota_truth, afr_bytes = [], [], [], [], [], set(), [], 0
    for i in range(n):
        ev = raw_event(i, rng, t0)
        rb = serialize_raw(ev); raw_sizes.append(len(rb))
        for f in PII_FIELDS:
            v = ev[f]; pii_values.update([str(x) for x in v] if isinstance(v, list) else [str(v)])
        if ev["event"] == "ota":
            ota_truth.append((i, ev["ota"]["image_sha256"], ev["ota"]["signed"], classify(ev)[1]))
        ts_us = (t0 + i) * 1_000_000
        a = time.perf_counter_ns(); rec = node.log(ev, ts_us); dt = time.perf_counter_ns() - a
        (cpev_ns if node.last_cp else log_ns).append(dt)
        afr_bytes += len(rec)
        if node.closed:
            b, c = node.upload(); R += b; C += c
    node.force_close((t0 + n) * 1_000_000)
    b, c = node.upload(); R += b; C += c
    return dict(enc=enc, node=node, R=R, C=C, raw_sizes=raw_sizes, log_ns=log_ns, cpev_ns=cpev_ns,
                pii_values=pii_values, ota_truth=ota_truth, afr_bytes=afr_bytes, t0=t0)

def pii_scan(R, C, pii_values):
    """A PII string can only occur inside a run of printable bytes at least as long as itself,
    so every printable run of the stored bytes is checked exhaustively against all PII values."""
    blob = b"".join(R) + b"".join(C)
    minlen = min(len(v) for v in pii_values); vals = {v.encode() for v in pii_values}; hits = 0
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % minlen, blob):
        run_ = m.group()
        for L in range(minlen, len(run_) + 1):
            for s in range(0, len(run_) - L + 1):
                if run_[s:s + L] in vals: hits += 1
    return hits

def field_audit(R, C):
    """Parse every stored record into its fields; show that every byte is accounted for and what stays linkable."""
    types, ts, shs, bad = {}, set(), {}, 0
    for r in R:
        p = parse_rec(r)
        if len(r) != REC_LEN or p["ver"] != 1 or p["plen"] != 44 or p["rsv"] != 0 or p["eventid"] != p["seq"]:
            bad += 1
        types[p["type"]] = types.get(p["type"], 0) + 1
        ts.add(p["ts"]); shs[p["sh"]] = shs.get(p["sh"], 0) + 1
    return dict(records=len(R), malformed=bad, bytes_per_record_accounted=REC_LEN,
                fields="version, type, seq, mode, payload_len, epoch, reserved, EventID, timestamp, StateHash, HMAC tag",
                events_by_type={str(k): v for k, v in sorted(types.items())},
                distinct_exact_timestamps=len(ts), statehash_values=len(shs),
                statehash_values_seen_more_than_once=sum(1 for v in shs.values() if v > 1),
                records_sharing_a_statehash=sum(v for v in shs.values() if v > 1))

def ota_investigation(T):
    """What the investigator can do with 90-byte OTA records, the escrowed key and the public release manifest."""
    k_sh = derive_k_sh(T["enc"].escrow_key())
    ota = [parse_rec(r) for r in T["R"] if parse_rec(r)["type"] in (EV_OTA, EV_OTA_REJECT)]
    truth = {i: (d, s, sb) for i, d, s, sb in T["ota_truth"]}
    by_seq = {p["seq"]: p for p in ota}
    # the node assigns seq = index here because no overflow/boot records occur in the main trace
    res = dict(ota_events=len(ota), type_matches_outcome=0, installed=0, installed_identified=0,
               rejected=0, rejected_flagged_unknown_image=0, rejected_matched_when_digest_is_captured=0,
               unkeyed_hash_dictionary_recovered=0, keyed_hash_dictionary_recovered=0)
    manifest_states = {d: canon({"fw_from": "2.3.1", "image_sha256": d, "outcome": "installed"}) for _, d in RELEASES}
    unkeyed = {hashlib.sha256(s).digest(): d for d, s in manifest_states.items()}
    for i, (d, signed, sb) in truth.items():
        p = by_seq[i]
        res["type_matches_outcome"] += (p["type"] == EV_OTA) == signed
        if signed:
            res["installed"] += 1
            hit = [dd for dd, s in manifest_states.items() if hmac.new(k_sh, s, hashlib.sha256).digest() == p["sh"]]
            res["installed_identified"] += (hit == [d])
            # what the PREVIOUS design (unkeyed SHA-256) would have exposed to anyone holding the public manifest
            res["unkeyed_hash_dictionary_recovered"] += (unkeyed.get(hashlib.sha256(sb).digest()) == d)
            # the same dictionary attack against the stored (keyed) value, without K_SE
            res["keyed_hash_dictionary_recovered"] += (unkeyed.get(p["sh"]) == d)
        else:
            res["rejected"] += 1
            if not any(hmac.new(k_sh, s, hashlib.sha256).digest() == p["sh"] for s in manifest_states.values()):
                res["rejected_flagged_unknown_image"] += 1
            cand = canon({"fw_from": "2.3.1", "image_sha256": d, "outcome": "rejected"})
            res["rejected_matched_when_digest_is_captured"] += hmac.new(k_sh, cand, hashlib.sha256).digest() == p["sh"]
    return res

# ---------------------------------------------------------------- design tests (points 2 and 3 of the review)
def _tel(i, rng, t0=1_767_225_600):
    ev = raw_event(i, rng, t0)
    return ev, (t0 + i) * 1_000_000

def design_tests(seed):
    out = []
    def add(name, attacker, detected, how, expected=True, **kw):
        out.append(dict(test=name, attacker=attacker, detected=bool(detected), expected_detect=expected, how=how, **kw))
    t0 = 1_767_225_600

    # -- who verifies what: third party with the public key only
    T = build_trace(1200, seed)
    R, C, pk, k = T["R"], T["C"], T["enc"].pk, T["enc"].escrow_key()
    r = list(R); b = bytearray(r[500]); b[30] ^= 1; r[500] = bytes(b)
    add("Altered record, checked by a third party WITHOUT K_SE", "A1", verify_public(r, C, pk), "Merkle root over SHA-256(E_t)")
    add("Clean log, third party WITHOUT K_SE", "-", not verify_public(R, C, pk), "no alerts expected (reported as 'detected' = verifies clean)")
    leaves = [leaf(x[:E_LEN]) for x in R[0:60]]; pr = merkle_proof(leaves, 17)
    add("Inclusion proof of ONE record against the signed checkpoint (no K_SE, no other records)", "-",
        merkle_check(R[17][:E_LEN], 17, pr, parse_cp(C[0])["root"]), f"proof = {len(pr)} hashes = {32*len(pr)} B instead of a 60-record window of {60*REC_LEN} B")
    b = bytearray(R[17][:E_LEN]); b[40] ^= 1
    add("Same proof for an altered record is rejected", "A1", not merkle_check(bytes(b), 17, pr, parse_cp(C[0])["root"]), "")

    # -- A1 and the checkpoints stored on the node
    rng = random.Random(seed); enc = Enclave(seed); node = Node(enc); R2, C2 = [], []
    for i in range(300):
        ev, ts = _tel(i, rng); node.log(ev, ts)
    b_, c_ = node.upload(); R2, C2 = b_, c_                       # 5 checkpoints reached the collector
    for i in range(300, 360):
        ev, ts = _tel(i, rng); node.log(ev, ts)                    # 6th window closed on the node, not yet uploaded
    b6, c6 = node.upload()
    nonce = os.urandom(8)
    add("Newest checkpoint deleted on the node before upload (A1): collector data alone", "A1",
        verify(R2, C2, k, pk), "nothing detectable from the uploaded data alone", expected=False)
    add("... same, with a challenge-response attestation of the head", "A1",
        verify_attestation(pk, nonce, enc.attest(nonce), len(C2)), "signed (checkpoint no., seq, chain head) bound to a nonce")
    for i in range(360, 420):
        ev, ts = _tel(i, rng); node.log(ev, ts)
    b7, c7 = node.upload()
    add("... same, detected when the next checkpoint arrives", "A1", verify(R2 + b7, C2 + c7, k, pk), "prev-hash link of the next checkpoint")
    # records of a closed window deleted, checkpoint kept, no overflow marker
    add("Window records deleted, checkpoint kept, no overflow marker (A1)", "A1",
        verify(R2[:60] + R2[120:], C2, k, pk), "checkpoint covers records that are not there; not declared by a chained marker")

    # -- firmware that never calls checkpoint(), drops checkpoints, or goes silent (A2)
    rng = random.Random(seed); enc = Enclave(seed); node = Node(enc); R3, C3 = [], []
    for i in range(600):
        ev, ts = _tel(i, rng); node.log(ev, ts)                    # firmware never calls any checkpoint function
    R3, C3 = node.upload()
    add("Firmware never calls checkpoint(): the enclave still closes every window", "A2",
        len(C3) == 10 and not verify(R3, C3, k, enc.pk), f"{len(C3)} checkpoints for 600 events with M = {CHECKPOINT_EVERY}")
    add("Firmware uploads records but drops the checkpoints", "A2", verify(R3, [], k, enc.pk), "records not covered by any checkpoint")
    now = t0 * 1_000_000 + 600 * 1_000_000
    add("Firmware goes silent (no append, no upload)", "A2", liveness(C3[:5], now, 120 * 1_000_000), "collector timeout on the newest signed checkpoint (cannot be told apart from an outage)")
    hb = enc.tick(now + 400 * 1_000_000, 120 * 1_000_000)          # secure timer fires an empty heartbeat checkpoint
    add("Secure timer issues a signed heartbeat during the silence; chain still verifies", "-",
        hb is not None and not verify(R3, C3 + [hb], k, enc.pk) and not liveness(C3 + [hb], now + 410 * 1_000_000, 120 * 1_000_000),
        "an empty window is signed and linked like any other")

    # -- restart: persistent counter, rollback protection
    rng = random.Random(seed); enc = Enclave(seed); node = Node(enc)
    for i in range(1000):                                          # 16 full windows + 40 events in the open one
        ev, ts = _tel(i, rng); node.log(ev, ts)
    sealed_old = enc.sealed
    for i in range(1000, 1100):
        ev, ts = _tel(i, rng); node.log(ev, ts)
    R4, C4 = node.upload()
    rec, cp = enc.power_cycle((t0 + 1100) * 1_000_000)            # crash: power loss with an open window
    node.open.append(rec)                                          # old-epoch records stay on flash
    for i in range(1100, 1500):
        ev, ts = _tel(i, rng); node.log(ev, ts)
    node.force_close((t0 + 1500) * 1_000_000)
    R5, C5 = node.upload()
    a, nts = verify_ex(R4 + R5, C4 + C5, enc.pk, k)
    add("Restart after power loss with an open window: chain continues, boot recorded, epoch + 1", "-", not a,
        f"alerts={len(a)}; notes: " + "; ".join(nts)[:200])
    enc2 = Enclave(seed, counter=enc.counter); enc2.sealed = enc.sealed
    try:
        enc2.power_cycle(0, sealed=sealed_old); rolled = False
    except RollbackDetected as e:
        rolled = True; msg = str(e)
    add("Rollback: A1 replaces the sealed state with an older copy", "A1", rolled, msg if rolled else "accepted")
    enc3 = Enclave(seed, counter=enc.counter)
    try:
        enc3.power_cycle(0, sealed=None); gone = False
    except SealedStateError:
        gone = True
    add("Sealed state deleted (counter > 0)", "A1", gone, "enclave refuses to continue: fail-closed")

    # -- recovery after the ring buffer fills (outage of 120 minutes)
    rng = random.Random(seed); enc = Enclave(seed); node = Node(enc)
    for i in range(7200):
        ev, ts = _tel(i, rng); node.log(ev, ts)                    # no upload during the outage
    node.force_close((t0 + 7200) * 1_000_000)                      # the link returns: close the window, then upload
    R6, C6 = node.upload()
    a, nts = verify_ex(R6, C6, enc.pk, k)
    add("Recovery after a 120-minute outage on a 256 KiB ring: loss declared, bounded and authenticated", "-", not a and len(nts) > 0,
        f"{node.dropped_records} records dropped, {len(nts)} windows declared lost, {len(C6)} checkpoints kept; alerts={len(a)}",
        records_dropped=node.dropped_records, windows_declared_lost=len(nts))
    return out

# ---------------------------------------------------------------- experiment
def run(n_events, seed):
    T = build_trace(n_events, seed)
    enc, R, C, raw_sizes = T["enc"], T["R"], T["C"], T["raw_sizes"]
    afr_bytes = T["afr_bytes"]
    pii_hits = pii_scan(R, C, T["pii_values"])
    a = time.perf_counter(); base = verify(R, C, enc.escrow_key(), enc.pk); verify_s = time.perf_counter() - a
    a = time.perf_counter(); base_pub = verify_public(R, C, enc.pk); verify_pub_s = time.perf_counter() - a
    lat, cpe = sorted(T["log_ns"]), T["cpev_ns"]
    q = lambda p: lat[min(len(lat) - 1, int(p * len(lat)))] / 1000
    total_ns = sum(lat) + sum(cpe)
    tamper = tamper_suite(R, C, enc, seed)
    return dict(
        version=2,
        platform=dict(cpu=platform.processor() or platform.machine(), python=platform.python_version(),
                      openssl=__import__("ssl").OPENSSL_VERSION, os=platform.platform()),
        events=n_events, checkpoint_every=CHECKPOINT_EVERY,
        raw=dict(mean_bytes=round(statistics.mean(raw_sizes), 1), min=min(raw_sizes), max=max(raw_sizes), total_bytes=sum(raw_sizes)),
        afr=dict(record_bytes=REC_LEN, total_record_bytes=afr_bytes, checkpoint_bytes=len(C[0]), checkpoints=len(C),
                 total_with_checkpoints=afr_bytes + sum(map(len, C))),
        reduction_records_pct=round(100 * (1 - afr_bytes / sum(raw_sizes)), 2),
        reduction_with_cp_pct=round(100 * (1 - (afr_bytes + sum(map(len, C))) / sum(raw_sizes)), 2),
        pii=dict(distinct_pii_values=len(T["pii_values"]), occurrences_in_output=pii_hits),
        stored_fields=field_audit(R, C),
        latency_us=dict(median=round(q(.5), 2), p99=round(q(.99), 2), max=round(lat[-1] / 1000, 2),
                        mean=round(statistics.mean(lat) / 1000, 2), note="events that did not close a window"),
        window_closing_event_us=dict(median=round(statistics.median(cpe) / 1000, 1), p99=round(sorted(cpe)[int(.99 * len(cpe))] / 1000, 1),
                                     note="event that triggered the checkpoint: append + Merkle + Ed25519 + sealing"),
        mean_us_per_event_all=round(total_ns / n_events / 1000, 2),
        verify_full_trace_s=round(verify_s, 3), verify_public_full_trace_s=round(verify_pub_s, 3),
        baseline_findings=base, baseline_findings_public=base_pub,
        ota=ota_investigation(T), design_tests=design_tests(seed), tamper=tamper)

def tamper_suite(R, C, enc, seed):
    k, pk = enc.escrow_key(), enc.pk
    out = []
    def case(name, attacker, recs, cps, expected=True):
        f = verify(recs, cps, k, pk)
        out.append(dict(scenario=name, attacker=attacker, detected=bool(f), expected_detect=expected, finding=f[0] if f else "-"))
    i = 1234
    # A1: storage attacker (read/write to log flash or to a batch at rest; no key access)
    r = list(R); b = bytearray(r[i]); b[30] ^= 0x01; r[i] = bytes(b)
    case("Alter one historical record (StateHash byte)", "A1", r, C)
    r = list(R); b = bytearray(r[i]); b[18:26] = struct.pack(">Q", 0); r[i] = bytes(b)      # timestamp field, bytes 18..25
    case("Alter timestamp of one record", "A1", r, C)
    case("Delete one record from the middle", "A1", R[:i] + R[i + 1:], C)
    r = list(R); r[i], r[i + 1] = r[i + 1], r[i]
    case("Swap (reorder) two adjacent records", "A1", r, C)
    case("Replay/duplicate an earlier record", "A1", R[:i] + [R[i - 5]] + R[i:], C)
    forged = R[i][:E_LEN] + hashlib.sha256(b"fake").digest()
    case("Insert a forged record (random HMAC)", "A1", R[:i] + [forged] + R[i:], C)
    case("Truncate tail (last 30 records), checkpoint kept", "A1", R[:len(R) - 30], C)
    case("Delete entire log, checkpoints kept upstream", "A1", [], C)
    case("Roll back log to an older consistent snapshot", "A1", R[:len(R) // 2], C)
    # A3 (late detection): the upstream hides the newest checkpoint; the node later uploads its next one
    nxt, cp_next = [], None
    for s in range(CHECKPOINT_EVERY):
        rec, cp = enc.append(EV_TELEMETRY, 0, 0, hashlib.sha256(b"n%d" % s).digest()); nxt.append(rec); cp_next = cp or cp_next
    late = (R[:-CHECKPOINT_EVERY] + nxt, C[:-1] + [cp_next])
    # A2: malicious firmware calls the enclave but cannot read keys or rewind the counter: it only gets a record with a NEW seq
    rec_new, _ = enc.append(EV_TELEMETRY, 0, 0, hashlib.sha256(b"rewrite-seq-0").digest())
    r = list(R); r[0] = rec_new
    case("Rewrite an old record via the enclave append API", "A2", r, C)
    case("Upstream deletes latest checkpoint + its records", "A3", R[:-CHECKPOINT_EVERY], C[:-1], expected=False)
    case("  ... detected once the node's next checkpoint arrives", "A3", *late)
    case("Upstream deletes a middle checkpoint", "A3", R, C[:5] + C[6:])
    case("Upstream replays an old checkpoint", "A3", R, C[:10] + [C[3]] + C[10:])
    cpb = bytearray(C[2]); cpb[40] ^= 1
    case("Upstream edits a checkpoint root", "A3", R, C[:2] + [bytes(cpb)] + C[3:])
    return out

if __name__ == "__main__":
    ap = argparse.ArgumentParser(); ap.add_argument("--events", type=int, default=86_400)
    ap.add_argument("--seed", type=int, default=7); a = ap.parse_args()
    res = run(a.events, a.seed)
    with open("results.json", "w") as fh:
        json.dump(res, fh, indent=2)
    print(json.dumps({k: v for k, v in res.items() if k not in ("tamper", "design_tests")}, indent=2))
    print("\n== tamper scenarios (A1 = storage, A2 = firmware, A3 = collector)")
    for t in res["tamper"]:
        print(f"[{t['attacker']}] {t['scenario']:<54} detected={t['detected']!s:<5}  {t['finding']}")
    print("\n== design tests (who verifies what, checkpoints, restart, buffer)")
    for t in res["design_tests"]:
        print(f"[{t['attacker']:>2}] {t['test']:<92} ok={t['detected']!s:<5} {t['how']}")
