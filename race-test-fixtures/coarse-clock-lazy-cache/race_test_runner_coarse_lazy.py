#!/usr/bin/env python3
"""
AIEGIS coarse-clock + lazy-cache substrate variant.

This is a SECOND substrate fork of the audit-pack-signing v0.5 §12 race-test
runner. Two changes from the canonical runner:

1. Coarse clock (CLOCK_MONOTONIC_COARSE or software-quantised) — same as
   /tmp/race_test_runner_coarse.py.
2. Cache TTL — workers re-read the generation counter only every N ticks of
   the coarse clock, instead of on every request. This is the realistic
   "what if my implementation polls the generation lazily" question that
   the floor rule §3.2 was written to govern.

Combined, this gives us a substrate where:
- r is observable-clock resolution (controllable via --quantum-ms)
- k is the number of post-revoke ACCEPTs (driven by cache TTL)
- The floor rule's substrate term k × r can actually exceed 50ms

We expose --check-ttl-ticks N: workers check the generation counter every
N coarse-clock ticks. N=0 = check every request (canonical), N=1 = check
once per tick (typical), N=4 = check every 4 ticks (lazy).

This is the substrate the §3.2 floor rule was actually written for, and
the one we lacked a data point on.
"""

from __future__ import annotations
import argparse
import ctypes
import multiprocessing as mp
import os
import platform
import sqlite3
import statistics
import sys
import time
from datetime import datetime, timezone


REVOKED_AGENT = "agent_race_test_subject"
OPERATOR = "operator_race_test"
WORKER_COUNT = 4
QPS_PER_WORKER = 500
DURATION_S = 3.0
REVOKE_AT_S = 1.5


# ─────────────────────────────────────────────────────────────────────────
# Coarse-clock substrate (reusing the variant from race_test_runner_coarse.py)
# ─────────────────────────────────────────────────────────────────────────

class _Coarse:
    def __init__(self, quantum_ms: int, force_software: bool = False):
        self.quantum_ns = quantum_ms * 1_000_000
        self.system = platform.system()
        self._force_software = force_software
        self._libc = None
        self._clock_id = None
        if not force_software and self.system == "Linux":
            try:
                self._libc = ctypes.CDLL("libc.so.6", use_errno=True)
                class Timespec(ctypes.Structure):
                    _fields_ = [("tv_sec", ctypes.c_long),
                                ("tv_nsec", ctypes.c_long)]
                self._Timespec = Timespec
                self._libc.clock_gettime.argtypes = [ctypes.c_int, ctypes.POINTER(Timespec)]
                self._libc.clock_gettime.restype = ctypes.c_int
                self._clock_id = 6  # CLOCK_MONOTONIC_COARSE
            except Exception:
                self._libc = None

    def now_ns(self) -> int:
        if self._libc is not None:
            ts = self._Timespec()
            if self._libc.clock_gettime(self._clock_id, ctypes.byref(ts)) == 0:
                return ts.tv_sec * 1_000_000_000 + ts.tv_nsec
        ns = time.monotonic_ns()
        return (ns // self.quantum_ns) * self.quantum_ns

    def measure_resolution(self, samples: int = 50000) -> dict:
        deltas = []
        prev = self.now_ns()
        for _ in range(samples):
            cur = self.now_ns()
            if cur != prev:
                deltas.append(cur - prev)
                prev = cur
        if not deltas:
            return {"min_ns": None, "median_ns": None, "p99_ns": None, "n": 0}
        sd = sorted(deltas)
        return {
            "min_ns": sd[0],
            "median_ns": int(statistics.median(deltas)),
            "p99_ns": sd[int(len(sd) * 0.99) - 1] if len(sd) >= 100 else sd[-1],
            "n": len(deltas),
        }


# ─────────────────────────────────────────────────────────────────────────
# Mechanism (canonical, plus lazy cache TTL)
# ─────────────────────────────────────────────────────────────────────────

def init_db(path: str) -> None:
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS revocations(
                operator TEXT, agent_id TEXT, ts TEXT, reason TEXT
            )""")
        conn.execute("""
            CREATE TABLE IF NOT EXISTS revocation_meta(
                id INTEGER PRIMARY KEY, generation INTEGER
            )""")
        conn.execute("INSERT OR IGNORE INTO revocation_meta(id, generation) VALUES (1, 0)")
        conn.execute("DELETE FROM revocations")
        conn.execute("UPDATE revocation_meta SET generation = 0 WHERE id = 1")
        conn.commit()
    finally:
        conn.close()


def revoke(path: str, agent_id: str, reason: str) -> float:
    conn = sqlite3.connect(path)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("BEGIN IMMEDIATE")
        conn.execute(
            "INSERT INTO revocations(operator, agent_id, ts, reason) VALUES(?,?,?,?)",
            (OPERATOR, agent_id, datetime.now(timezone.utc).isoformat(), reason),
        )
        conn.execute("UPDATE revocation_meta SET generation = generation + 1 WHERE id = 1")
        conn.commit()
        return time.time()
    finally:
        conn.close()


def worker_loop(worker_id: int, db_path: str, start_at: float, stop_at: float,
                results_path: str, quantum_ms: int, force_software: bool,
                check_ttl_ticks: int) -> None:
    """Worker with COARSE clock + LAZY cache re-check.

    check_ttl_ticks: re-read the generation counter only when the coarse clock
    has advanced this many ticks since the last check. 0 = check every request
    (canonical). 1 = check at most once per coarse tick. N = check every N ticks.
    """
    coarse = _Coarse(quantum_ms, force_software=force_software)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    cache = {REVOKED_AGENT: (time.time(), set())}
    last_gen = 0
    last_check_tick = 0
    quantum_ns = coarse.quantum_ns
    decisions = []
    interval = 1.0 / QPS_PER_WORKER

    while time.time() < start_at:
        time.sleep(0.0005)

    next_t = start_at
    while time.time() < stop_at:
        now = time.time()
        if now < next_t:
            time.sleep(max(0, next_t - now))
        next_t += interval

        t0_ns = coarse.now_ns()

        # Lazy cache: only re-read generation counter if check_ttl_ticks have
        # elapsed since the last check (measured on the COARSE clock).
        current_tick = t0_ns // quantum_ns if quantum_ns else 0
        if check_ttl_ticks == 0 or (current_tick - last_check_tick) >= check_ttl_ticks:
            cur_gen = conn.execute(
                "SELECT generation FROM revocation_meta WHERE id = 1"
            ).fetchone()[0]
            if cur_gen != last_gen:
                cache.clear()
                last_gen = cur_gen
            last_check_tick = current_tick

        if REVOKED_AGENT not in cache:
            row = conn.execute(
                "SELECT 1 FROM revocations WHERE agent_id = ? LIMIT 1",
                (REVOKED_AGENT,),
            ).fetchone()
            cache[REVOKED_AGENT] = (time.time(), {"revoked"} if row else set())

        revoked = "revoked" in cache[REVOKED_AGENT][1]
        decision = "REJECT" if revoked else "ACCEPT"

        latency_us = int(max(0, (coarse.now_ns() - t0_ns)) / 1000)
        ts = time.time()
        decisions.append(f"{ts:.6f},{worker_id},{decision},{latency_us}")

    conn.close()
    with open(results_path, "a") as f:
        f.write("\n".join(decisions) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="/tmp/race_test_coarse_lazy.db")
    ap.add_argument("--results", default="/tmp/race_test_coarse_lazy_results.csv")
    ap.add_argument("--quantum-ms", type=int, default=16)
    ap.add_argument("--force-software", action="store_true")
    ap.add_argument("--check-ttl-ticks", type=int, default=1,
                    help="Re-read generation counter every N coarse-clock ticks (0=every request, 1=per tick, N=lazy)")
    args = ap.parse_args()

    coarse = _Coarse(args.quantum_ms, force_software=args.force_software)
    res = coarse.measure_resolution()
    if res["n"]:
        kind = "CLOCK_MONOTONIC_COARSE" if coarse._libc else "software-quantised"
        print(f"clock substrate: {kind}")
        print(f"clock resolution: min={res['min_ns']/1e6:.3f}ms median={res['median_ns']/1e6:.3f}ms p99={res['p99_ns']/1e6:.3f}ms (n={res['n']})")
    else:
        print(f"clock substrate: software-quantised quantum={args.quantum_ms}ms")
    print(f"cache TTL: re-read generation every {args.check_ttl_ticks} coarse tick(s)")

    if os.path.exists(args.db): os.remove(args.db)
    if os.path.exists(args.db + "-wal"): os.remove(args.db + "-wal")
    if os.path.exists(args.db + "-shm"): os.remove(args.db + "-shm")
    if os.path.exists(args.results): os.remove(args.results)
    init_db(args.db)

    start_at = time.time() + 0.5
    stop_at = start_at + DURATION_S
    revoke_at = start_at + REVOKE_AT_S

    workers = [
        mp.Process(target=worker_loop, args=(i, args.db, start_at, stop_at,
                                              args.results, args.quantum_ms,
                                              args.force_software,
                                              args.check_ttl_ticks))
        for i in range(WORKER_COUNT)
    ]
    for w in workers:
        w.start()

    while time.time() < revoke_at:
        time.sleep(0.001)
    revoke_t = revoke(args.db, REVOKED_AGENT, "test")
    print(f"revoke committed at t={revoke_t - start_at:.3f}s")

    for w in workers:
        w.join()

    total = 0
    accept_after_revoke = 0
    latencies_after = []
    accept_lags_ms = []  # time between revoke commit and each leaky ACCEPT
    with open(args.results) as f:
        for line in f:
            line = line.strip()
            if not line: continue
            ts_s, _, decision, lat_us = line.split(",")
            ts = float(ts_s)
            total += 1
            if ts > revoke_t and decision == "ACCEPT":
                accept_after_revoke += 1
                latencies_after.append(int(lat_us))
                accept_lags_ms.append((ts - revoke_t) * 1000)

    p99_ms = 0.0
    if latencies_after:
        p99_ms = sorted(latencies_after)[int(len(latencies_after) * 0.99) - 1] / 1000.0

    print(f"total requests: {total}")
    print(f"ACCEPTs after revoke commit: {accept_after_revoke}")
    if accept_lags_ms:
        sl = sorted(accept_lags_ms)
        print(f"post-revoke ACCEPT lag (worst observable): max={sl[-1]:.2f}ms p99={sl[int(len(sl)*0.99)-1]:.2f}ms median={statistics.median(sl):.2f}ms")
    print(f"P99 security window (worst observed): {p99_ms:.2f}ms")

    if res["n"]:
        r_ms = res["median_ns"] / 1e6
        k = accept_after_revoke
        substrate_term_ms = k * r_ms
        floor_ms = max(50.0, substrate_term_ms)
        print(f"floor analysis: r={r_ms:.3f}ms k={k} k*r={substrate_term_ms:.2f}ms → floor=max(50,{substrate_term_ms:.2f})={floor_ms:.2f}ms")
        if substrate_term_ms > 50:
            print(f"⚠ SUBSTRATE-BOUND REGIME: k×r = {substrate_term_ms:.2f}ms > 50ms — §3.2 substrate term binds")
        else:
            print("→ 50ms floor binds (substrate term below ceiling)")

    # Compare worst observable lag to floor
    if accept_lags_ms:
        worst_lag = max(accept_lags_ms)
        applicable_floor_ms = max(50.0, accept_after_revoke * (res["median_ns"] / 1e6) if res["n"] else 0)
        if worst_lag <= applicable_floor_ms:
            print(f"PASS: worst lag {worst_lag:.2f}ms ≤ floor {applicable_floor_ms:.2f}ms")
            return 0
        else:
            print(f"FAIL: worst lag {worst_lag:.2f}ms > floor {applicable_floor_ms:.2f}ms")
            return 1
    if p99_ms <= 50:
        print("PASS: within 50ms P99 bound")
        return 0
    print("FAIL: P99 exceeds 50ms")
    return 1


if __name__ == "__main__":
    sys.exit(main())
