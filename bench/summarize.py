#!/usr/bin/env python3
"""Prints Markdown tables of medians and ranges from benchmark CSVs."""
import csv, os, statistics, sys
from collections import defaultdict


def load(name, key):
    g = defaultdict(list)
    for r in csv.DictReader(open(f"{sys.argv[1]}/{name}.csv")):
        g[tuple(r[k] for k in key)].append(r)
    return g


def cell(rows, col, scale=1, nd=1):
    v = [float(r[col]) / scale for r in rows if r[col] not in ("", "inf")]
    if not v:
        return "-"
    f = lambda x: f"{x:,.{nd}f}"
    return f"{f(statistics.median(v))} ({f(min(v))}–{f(max(v))})"


print("| Load | Target/s | Achieved/s | Agent CPU % | RSS MiB | Dropped (total) | p50 µs | p99 µs | Generator CPU % |")
print("| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |")
for (op, rate), rows in load("agent", ["op", "target_rate"]).items():
    print(f"| {op} | {int(rate):,} | {cell(rows, 'achieved_rate', nd=0)} | {cell(rows, 'agent_cpu_pct')} | {cell(rows, 'rss_mib')} | "
          f"{sum(int(r['dropped']) for r in rows)} | {cell(rows, 'lat_p50_us', nd=0)} | {cell(rows, 'lat_p99_us', nd=0)} | {cell(rows, 'gen_cpu_pct')} |")

print("\n| Operation | Probes | Mean µs | p50 µs | p99 µs | Added mean µs |")
print("| --- | --- | ---: | ---: | ---: | ---: |")
s = load("syscall", ["op", "mode"])
for op in ("open", "connect", "exec"):
    base = {r["run"]: float(r["mean_ns"]) for r in s[(op, "off")]}
    for mode in ("off", "on-nomatch", "on"):
        rows = s.get((op, mode))
        if not rows:
            continue
        for r in rows:
            r["added"] = float(r["mean_ns"]) - base[r["run"]]
        nd = 2 if op == "open" else 1
        added = "-" if mode == "off" else cell(rows, "added", 1000, nd)
        print(f"| {op} | {mode} | {cell(rows, 'mean_ns', 1000, nd)} | {cell(rows, 'p50_ns', 1000, nd)} | {cell(rows, 'p99_ns', 1000, nd)} | {added} |")

print("\n| Rule set | Event | Time per event (ns) |")
print("| --- | --- | ---: |")
for (name,), rows in load("rules", ["benchmark"]).items():
    _, rules, ev = name.split("/")
    print(f"| {rules} | {ev} | {cell(rows, 'median_ns', nd=0)} |")

if os.path.exists(f"{sys.argv[1]}/compare.csv"):
    print("\n| Load | Target/s | Agent | Agent CPU % | RSS MiB | Dropped (total) | p50 µs | p99 µs |")
    print("| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: |")
    for (op, rate, agent), rows in load("compare", ["op", "target_rate", "agent"]).items():
        print(f"| {op} | {int(rate):,} | {agent} | {cell(rows, 'agent_cpu_pct')} | {cell(rows, 'rss_mib')} | "
              f"{sum(int(r['dropped']) for r in rows)} | {cell(rows, 'lat_p50_us', nd=0)} | {cell(rows, 'lat_p99_us', nd=0)} |")
