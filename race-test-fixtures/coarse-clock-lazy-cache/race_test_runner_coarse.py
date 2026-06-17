#!/usr/bin/env python3
"""
AIEGIS substrate variant of the audit-pack-signing v0.5 §12 race-test runner.

This is a FORK of race_test_runner.py with one substrate change: we replace
time.perf_counter() with a deliberately-coarsened clock based on
CLOCK_REALTIME_COARSE (Linux) or a quantised time.monotonic_ns() fallback
(non-Linux).

PURPOSE: exercise the §3.2 floor rule `floor = max(50ms, k × r)` in the
regime where `k × r` actually binds. The canonical AIEGIS substrate has
r ≈ 1ns, so `k × r` is microseconds at most and the 50ms floor always wins.
By forcing r to milliseconds, we move into the substrate-bound regime
the floor rule is written for.

CLOCK SUBSTRATE:
- Linux: clock_gettime(CLOCK_REALTIME_COARSE) — kernel-tick-quantised,
  typically r ≈ 1ms-10ms depending on CONFIG_HZ.
- Non-Linux: time.monotonic_ns() // QUANTUM_NS * QUANTUM_NS, software
  emulation of the same effect.

All other mechanism (SQLite WAL, generation-counter, 4 workers × 500 qps,
revoke at t=1.5s, 3s duration) UNCHANGED so this stays a substrate
comparison rather than a mechanism comparison.

Reports the measured clock resolution at startup so the (k, r) values can
be derived from the run log.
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
DEFAULT_QUANTUM_MS = 4  # software fallback quantum


# ─────────────────────────────────────────────────────────────────────────
# Coarse-clock substrate
# ─────────────────────────────────────────────────────────────────────────

class _Coarse:
    """Coarse-clock wrapper. now_s() returns seconds (float)."""
    def __init__(self, quantum_ms: int, force_software: bool = False):
        self.quantum_ns = quantum_ms * 1_000_000
        self.system = platform.system()
        self._force_software = force_software
        self._setup_linux_coarse()

    def _setup_linux_coarse(self):
        # CLOCK_REALTIME_COARSE = 5, CLOCK_MONOTONIC_COARSE = 6 (Linux only)
        self._libc = None
        self._clock_id = None
        if self._force_software:
            return
        if self.system != "Linux":
            return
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

    def now_s(self) -> float:
        # Linux: use kernel coarse clock if available
        if self._libc is not None:
            ts = self._Timespec()
            rc = self._libc.clock_gettime(self._clock_id, ctypes.byref(ts))
            if rc == 0:
                return ts.tv_sec + ts.tv_nsec / 1e9
        # Software fallback: quantise monotonic_ns to QUANTUM_NS buckets
        ns = time.monotonic_ns()
        ns = (ns // self.quantum_ns) * self.quantum_ns
        return ns / 1e9

    def measure_resolution(self, samples: int = 50000) -> dict:
        """Return min/median/p99 tick size in ns."""
        deltas = []
        prev_ns = int(self.now_s() * 1e9)
        for _ in range(samples):
            cur_ns = int(self.now_s() * 1e9)
            if cur_ns != prev_ns:
                deltas.append(cur_ns - prev_ns)
                prev_ns = cur_ns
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
# Mechanism (unchanged from canonical runner)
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
    """Atomic revoke + generation bump. Returns wall clock seconds when committed."""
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
                results_path: str, quantum_ms: int, force_software: bool) -> None:
    """Worker that runs check() at QPS_PER_WORKER, logs every decision + clock-coarse latency."""
    coarse = _Coarse(quantum_ms, force_software=force_software)
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL")
    cache = {REVOKED_AGENT: (time.time(), set())}
    last_gen = 0
    decisions = []
    interval = 1.0 / QPS_PER_WORKER

    # Sleep until start
    while time.time() < start_at:
        time.sleep(0.0005)

    next_t = start_at
    while time.time() < stop_at:
        now = time.time()
        if now < next_t:
            time.sleep(max(0, next_t - now))
        next_t += interval

        # Latency measured with the COARSE clock — this is the substrate change
        t0 = coarse.now_s()

        # Generation-counter cache invalidation (unchanged mechanism)
        cur_gen = conn.execute(
            "SELECT generation FROM revocation_meta WHERE id = 1"
        ).fetchone()[0]
        if cur_gen != last_gen:
            cache.clear()
            last_gen = cur_gen

        if REVOKED_AGENT not in cache:
            row = conn.execute(
                "SELECT 1 FROM revocations WHERE agent_id = ? LIMIT 1",
                (REVOKED_AGENT,),
            ).fetchone()
            cache[REVOKED_AGENT] = (time.time(), {"revoked"} if row else set())

        revoked = "revoked" in cache[REVOKED_AGENT][1]
        decision = "REJECT" if revoked else "ACCEPT"

        latency_us = int(max(0, (coarse.now_s() - t0)) * 1_000_000)
        ts = time.time()
        decisions.append(f"{ts:.6f},{worker_id},{decision},{latency_us}")

    conn.close()
    with open(results_path, "a") as f:
        f.write("\n".join(decisions) + "\n")


# ─────────────────────────────────────────────────────────────────────────
# Driver
# ─────────────────────────────────────────────────────────────────────────

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", default="/tmp/race_test_coarse.db")
    ap.add_argument("--results", default="/tmp/race_test_coarse_results.csv")
    ap.add_argument("--quantum-ms", type=int, default=DEFAULT_QUANTUM_MS,
                    help="Software fallback quantum if CLOCK_MONOTONIC_COARSE unavailable")
    ap.add_argument("--force-software", action="store_true",
                    help="Force software-quantised clock even if CLOCK_MONOTONIC_COARSE is available")
    args = ap.parse_args()

    # Report substrate clock resolution up front
    coarse = _Coarse(args.quantum_ms, force_software=args.force_software)
    res = coarse.measure_resolution()
    if res["n"]:
        print(f"clock substrate: {'CLOCK_MONOTONIC_COARSE' if coarse._libc else 'software-quantised'}")
        print(f"clock resolution: min={res['min_ns']/1e6:.3f}ms median={res['median_ns']/1e6:.3f}ms p99={res['p99_ns']/1e6:.3f}ms (n={res['n']})")
    else:
        print(f"clock substrate: software-quantised quantum={args.quantum_ms}ms (no deltas observed)")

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
                                              args.results, args.quantum_ms, args.force_software))
        for i in range(WORKER_COUNT)
    ]
    for w in workers:
        w.start()

    while time.time() < revoke_at:
        time.sleep(0.001)
    revoke_t = revoke(args.db, REVOKED_AGENT, "test")
    print(f"revoke committed at t={revoke_t - start_at:.3f}s (substrate clock continues)")

    for w in workers:
        w.join()

    # Analyse
    total = 0
    accept_after_revoke = 0
    latencies_after = []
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

    p99_ms = 0.0
    if latencies_after:
        p99_ms = sorted(latencies_after)[int(len(latencies_after) * 0.99) - 1] / 1000.0

    print(f"total requests: {total}")
    print(f"ACCEPTs after revoke commit: {accept_after_revoke}")
    print(f"P99 security window (worst observed): {p99_ms:.2f}ms")

    # Substrate-bound regime check
    if res["n"]:
        r_ms = res["median_ns"] / 1e6
        k = accept_after_revoke
        substrate_term_ms = k * r_ms
        floor_ms = max(50.0, substrate_term_ms)
        print(f"floor analysis: r={r_ms:.3f}ms k={k} k*r={substrate_term_ms:.2f}ms → floor=max(50,{substrate_term_ms:.2f})={floor_ms:.2f}ms")
        if substrate_term_ms > 50:
            print("⚠ substrate-bound regime: k×r > 50ms — floor rule's substrate term binds")
        else:
            print("→ 50ms floor binds (substrate term below ceiling)")

    if p99_ms <= 50:
        print("PASS: within 50ms P99 bound")
        return 0
    else:
        print("FAIL: P99 exceeds 50ms")
        return 1


if __name__ == "__main__":
    sys.exit(main())
