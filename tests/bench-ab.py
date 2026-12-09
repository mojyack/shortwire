#!/usr/bin/env python3
# interleaved a/b runs of bench.py, prints medians
# usage: bench-ab.py ROUNDS OUT.jsonl PEER_LINKER LABEL=SHORTWIRED... -- BENCH_ARGS...
#   runs every binary once per round, in turn, so that the variation of the host affects all of them equally
#   results are appended to OUT.jsonl
import json, os, statistics, subprocess, sys

here = os.path.dirname(os.path.abspath(__file__))
if len(sys.argv) < 5 or "--" not in sys.argv:
    sys.exit(f"usage: {sys.argv[0]} ROUNDS OUT.jsonl PEER_LINKER LABEL=SHORTWIRED... -- BENCH_ARGS...")
rounds, out, peer_linker = int(sys.argv[1]), sys.argv[2], sys.argv[3]
rest = sys.argv[4:]
sep = rest.index("--")
bins = [x.split("=", 1) for x in rest[:sep]]
bench_args = rest[sep + 1:]
for _ in range(rounds):
    for label, binary in bins:
        for attempt in range(5):
            res = subprocess.run([sys.executable, os.path.join(here, "bench.py"), "--label", label, "--json", out, *bench_args, binary, peer_linker],
                                 capture_output=True, text=True)
            if res.returncode == 0:
                print(res.stdout, end="", flush=True)
                break
            # the setup occasionally fails (see sessions), retry
            print(f"# {label} setup failed, retrying: {res.stderr.strip().splitlines()[-1:]}", flush=True)

rows = [json.loads(line) for line in open(out)]
labels = [label for label, _ in bins]
tests = list(dict.fromkeys(r["test"] for r in rows))
keys = ["mbps", "kpps", "loss", "srv_cpu", "cli_cpu", "srv_us_per_pkt", "cli_us_per_pkt", "srv_s_per_gb", "cli_s_per_gb"]
fmt = lambda v, s: "-" if v is None else format(v, s)
print("\n# medians")
for test in tests:
    for label in labels:
        sel = [r for r in rows if r["test"] == test and r["label"] == label]
        if not sel:
            continue
        med = {}
        for k in keys:
            values = [r[k] for r in sel if r.get(k) is not None]
            med[k] = statistics.median(values) if values else None
        print(f"{test:18} {label:8} n={len(sel)} {fmt(med['mbps'], '8.1f')}Mbps {fmt(med['kpps'], '6.1f')}kpps loss {fmt(med['loss'], '5.1f')}% "
              f"tx {fmt(med['srv_cpu'], '5.1f')}% {fmt(med['srv_us_per_pkt'], '5.2f')}us/p {fmt(med['srv_s_per_gb'], '5.2f')}s/GB | "
              f"rx {fmt(med['cli_cpu'], '5.1f')}% {fmt(med['cli_us_per_pkt'], '5.2f')}us/p {fmt(med['cli_s_per_gb'], '5.2f')}s/GB")
