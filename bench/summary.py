"""Print the median of each measurement per condition and tunnel as a
Markdown table. Usage: python3 bench/summary.py results.csv"""
import csv, statistics, sys

rows = list(csv.DictReader(open(sys.argv[1])))
cols = ["connect_ms", "idle_rtt_ms", "loaded_rtt_ms", "down_mbps", "up_mbps"]
groups = {}
for r in rows:
    groups.setdefault((r["condition"], r["tunnel"]), []).append(r)
print("| Link | Tunnel | Connect (ms) | Idle RTT (ms) | RTT under load (ms) | Down (Mbit/s) | Up (Mbit/s) |")
print("|---|---|--:|--:|--:|--:|--:|")
for (cond, tun), rs in groups.items():
    cells = []
    for c in cols:
        v = [float(r[c]) for r in rs if r[c] not in ("", None)]
        m = statistics.median(v) if v else None
        if m is None:
            cells.append("–")
        elif c == "connect_ms" and tun == "none":
            cells.append("–")
        else:
            cells.append(f"{m:.0f}" if m >= 100 else f"{m:.1f}")
    print(f"| {cond} | {tun} | " + " | ".join(cells) + " |")
