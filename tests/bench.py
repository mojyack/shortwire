#!/usr/bin/env python3
# local throughput/cpu benchmark of shortwired
# usage: bench.py [options] SHORTWIRED PEER_LINKER
#   SHORTWIRED and PEER_LINKER are built with -Dtest=true, use a release build to get meaningful numbers
#   each daemon and iperf3 process is pinned to one cpu, see --help
# reported per test:
#   tunnel throughput and packet rate seen by iperf3
#   tx(srv): the daemon reading the vnic and sending (server), rx(cli): the daemon receiving and writing the vnic (client)
#     cpu% of one core, sys% of the cpu time, cpu seconds per GB of delivered data, cpu us per packet it handled
#   tx: packets read from the vnic (sends: sendmsg calls), rx: packets written to the vnic,
#   drop vnic: dropped in the vnic queue before the tx daemon read them, sock: dropped at the rx daemon's socket
# caveat: the loopback receive of the outer udp runs in the sender's context, so tx includes it
# topology (all inside an unprivileged user+net namespace):
#   netns W: peer-linker, both daemons (ice over loopback, -b lo)
#   netns A: vnic of the server daemon, iperf3 client
#   netns B: vnic of the client daemon, iperf3 server
# the vnics are created in W by the daemons and moved to A/B after "ready",
# so the tunnel traffic crosses the daemons while the outer udp stays on loopback
import argparse, json, os, re, subprocess, sys, tempfile, time

def sh(*args, check=True, **kw):
    return subprocess.run(args, check=check, **kw)

def ns(pid, *args, **kw):
    return sh("nsenter", f"--net=/proc/{pid}/ns/net", *args, **kw)

def cpu_ns(pid):
    # (run time, utime ticks, stime ticks)
    # process cpu clock (CPUCLOCK_SCHED), works without CONFIG_SCHED_INFO
    run = time.clock_gettime_ns(((~pid) << 3) | 2)
    with open(f"/proc/{pid}/stat") as f:
        fields = f.read().rsplit(")", 1)[1].split()
    return run, int(fields[11]), int(fields[12])

def dump_logs(path):
    d = os.path.dirname(path)
    for name in sorted(os.listdir(d)):
        if name.endswith(".log"):
            print(f"==== {name}")
            print(open(os.path.join(d, name)).read())

def udp_snmp():
    # netns W (current): Udp counters of both daemons
    # the sockets are dual-stack, count both udp and udp6
    with open("/proc/net/snmp") as f:
        lines = [l.split() for l in f if l.startswith("Udp:")]
    ret = dict(zip(lines[0][1:], map(int, lines[1][1:])))
    with open("/proc/net/snmp6") as f:
        for l in f:
            k, v = l.split()
            if k.startswith("Udp6"):
                k = k[4:]
                ret[k] = ret.get(k, 0) + int(v)
    return ret

def dev_stat(pid, dev, name):
    # sysfs shows the netns of its mounter, use procfs of a process in the netns
    with open(f"/proc/{pid}/net/dev") as f:
        for l in f:
            if l.strip().startswith(dev + ":"):
                v = list(map(int, l.split(":", 1)[1].split()))
                return {"rx_packets": v[1], "tx_packets": v[9], "tx_dropped": v[11]}[name]
    raise RuntimeError(f"{dev} not found")

def wait_line(path, pattern, proc, timeout=30):
    deadline = time.time() + timeout
    while time.time() < deadline:
        with open(path) as f:
            m = re.search(pattern, f.read(), re.M)
            if m:
                return m
        if proc.poll() is not None:
            dump_logs(path)
            sys.exit(f"{path} exited before {pattern!r}")
        time.sleep(0.1)
    dump_logs(path)
    sys.exit(f"timeout waiting for {pattern!r} in {path}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("shortwired")
    p.add_argument("peer_linker")
    p.add_argument("--client-shortwired", help="use another binary for the client daemon (compatibility check)")
    p.add_argument("--enc", default="chacha20-poly1305")
    # by default the last four cpus, which are the big cores on big.LITTLE arm
    cpus = sorted(os.sched_getaffinity(0))[-4:]
    cpus = [str(cpus[i % len(cpus)]) for i in range(4)]
    p.add_argument("--server-cpu", default=cpus[2], help="cpu of the server (tx) daemon")
    p.add_argument("--client-cpu", default=cpus[3], help="cpu of the client (rx) daemon")
    p.add_argument("--iperf-client-cpu", default=cpus[0])
    p.add_argument("--iperf-server-cpu", default=cpus[1])
    p.add_argument("--time", type=int, default=10)
    p.add_argument("--repeat", type=int, default=1)
    # test spec: proto:len:rate[:streams], rate in iperf3 -b syntax, 0 for unlimited
    p.add_argument("--tests", default="udp:1300:500M,udp:1300:0,udp:64:0,tcp:0:0:4")
    p.add_argument("--json", help="append results to this file")
    p.add_argument("--label", default="")
    p.add_argument("--keep", action="store_true", help="print the daemon logs at the end")
    a = p.parse_args()
    a.shortwired = os.path.realpath(a.shortwired)
    a.peer_linker = os.path.realpath(a.peer_linker)
    a.client_shortwired = os.path.realpath(a.client_shortwired or a.shortwired)

    if os.environ.get("SW_BENCH_INNER") is None:
        os.environ["SW_BENCH_INNER"] = "1"
        os.execvp("unshare", ["unshare", "--map-root-user", "--net", sys.executable, *sys.argv])

    work = tempfile.mkdtemp(prefix="swbench.")
    procs = []
    def cleanup():
        for pr in reversed(procs):
            try:
                pr.kill()
            except Exception:
                pass
        for pr in procs:
            try:
                pr.wait(timeout=3)
            except Exception:
                pass
    try:
        sh("ip", "link", "set", "lo", "up")
        nets = []
        for _ in range(2):
            pr = subprocess.Popen(["unshare", "--net", "sleep", "infinity"])
            procs.append(pr)
            nets.append(pr.pid)
        time.sleep(0.2)
        for pid in nets:
            ns(pid, "ip", "link", "set", "lo", "up")

        key = os.path.join(work, "key.bin")
        with open(key, "wb") as f:
            f.write(os.urandom(32))
        plog = os.path.join(work, "peer-linker.log")
        pl = subprocess.Popen(["stdbuf", "-oL", a.peer_linker], stdout=open(plog, "w"), stderr=subprocess.STDOUT)
        procs.append(pl)
        time.sleep(0.5)

        common = ["-pa", "127.0.0.1", "-pp", "8080", "-u", "bench", "-b", "lo"]
        if a.enc != "none":
            common += ["-k", key]
        slog = os.path.join(work, "server.log")
        clog = os.path.join(work, "client.log")
        sv = subprocess.Popen(["taskset", "-c", a.server_cpu, "stdbuf", "-oL", a.shortwired, *common, "-c", "192.168.2.1/24", "-s", "-e", a.enc],
                              stdout=open(slog, "w"), stderr=subprocess.STDOUT)
        procs.append(sv)
        wait_line(plog, "pad bench_server regist", pl)
        cl = subprocess.Popen(["taskset", "-c", a.client_cpu, "stdbuf", "-oL", a.client_shortwired, *common, "-c", "192.168.2.2/24"],
                              stdout=open(clog, "w"), stderr=subprocess.STDOUT)
        procs.append(cl)
        sdev = wait_line(slog, r"^interface created: (\S+)", sv).group(1)
        cdev = wait_line(clog, r"^interface created: (\S+)", cl).group(1)
        wait_line(slog, "^ready", sv)
        wait_line(clog, "^ready", cl)
        for dev, pid, addr in ((sdev, nets[0], "192.168.2.1/24"), (cdev, nets[1], "192.168.2.2/24")):
            sh("ip", "link", "set", dev, "netns", f"/proc/{pid}/ns/net")
            ns(pid, "ip", "addr", "add", addr, "dev", dev)
            ns(pid, "ip", "link", "set", dev, "up")
        ns(nets[0], "ping", "-c", "1", "-W", "2", "192.168.2.2", stdout=subprocess.DEVNULL)

        isrv = subprocess.Popen(["nsenter", f"--net=/proc/{nets[1]}/ns/net", "taskset", "-c", a.iperf_server_cpu, "iperf3", "-s", "-B", "192.168.2.2"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        procs.append(isrv)
        time.sleep(0.5)

        results = []
        for rep in range(a.repeat):
            for spec in a.tests.split(","):
                f = spec.split(":")
                proto, length, rate = f[0], int(f[1]), f[2]
                streams = int(f[3]) if len(f) > 3 else 1
                cmd = ["nsenter", f"--net=/proc/{nets[0]}/ns/net", "taskset", "-c", a.iperf_client_cpu,
                       "iperf3", "-c", "192.168.2.2", "-J", "-t", str(a.time), "-P", str(streams)]
                if proto == "udp":
                    cmd += ["-u", "-l", str(length), "-b", rate]
                elif rate != "0":
                    cmd += ["-b", rate]
                u0, d0, w0, r0 = udp_snmp(), dev_stat(nets[0], sdev, "tx_dropped"), dev_stat(nets[1], cdev, "rx_packets"), dev_stat(nets[0], sdev, "tx_packets")
                s0, c0 = cpu_ns(sv.pid), cpu_ns(cl.pid)
                t0 = time.time()
                out = subprocess.run(cmd, capture_output=True, text=True)
                t1 = time.time()
                s1, c1 = cpu_ns(sv.pid), cpu_ns(cl.pid)
                u1, d1, w1, r1 = udp_snmp(), dev_stat(nets[0], sdev, "tx_dropped"), dev_stat(nets[1], cdev, "rx_packets"), dev_stat(nets[0], sdev, "tx_packets")
                # packets read from the vnic by the tx daemon, written to the vnic by the rx daemon
                tx_pkts = r1 - r0
                send_calls = u1["OutDatagrams"] - u0["OutDatagrams"]
                rx_pkts_dev = w1 - w0
                vnic_drop = d1 - d0
                sock_drop = u1["RcvbufErrors"] - u0["RcvbufErrors"]
                try:
                    j = json.loads(out.stdout)
                except json.JSONDecodeError:
                    print(f"iperf3 failed: {out.stdout} {out.stderr}")
                    continue
                if "error" in j:
                    print(f"iperf3 error: {j['error']}")
                    continue
                end = j["end"]
                secs = end["sum_received"]["seconds"] if proto == "tcp" else end["sum"]["seconds"]
                if proto == "udp":
                    s = end["sum"]
                    # the client side report carries the receiver's counters
                    rx_pkts = s["packets"] - s["lost_packets"]
                    rx_bytes = rx_pkts * length
                    loss = s["lost_percent"]
                else:
                    rx_bytes = end["sum_received"]["bytes"]
                    rx_pkts = None
                    loss = None
                wall = t1 - t0
                scpu = (s1[0] - s0[0]) / 1e9
                ccpu = (c1[0] - c0[0]) / 1e9
                r = {
                    "label": a.label, "test": spec, "rep": rep,
                    "mbps": rx_bytes * 8 / secs / 1e6,
                    "kpps": rx_pkts / secs / 1e3 if rx_pkts is not None else None,
                    "loss": loss,
                    "srv_cpu": scpu / wall * 100, "cli_cpu": ccpu / wall * 100,
                    "srv_sys": (s1[2] - s0[2]) / max(1, (s1[1] - s0[1]) + (s1[2] - s0[2])) * 100,
                    "cli_sys": (c1[2] - c0[2]) / max(1, (c1[1] - c0[1]) + (c1[2] - c0[2])) * 100,
                    "srv_s_per_gb": scpu / (rx_bytes / 1e9) if rx_bytes else None,
                    "cli_s_per_gb": ccpu / (rx_bytes / 1e9) if rx_bytes else None,
                    "srv_us_per_pkt": scpu / tx_pkts * 1e6 if tx_pkts else None,
                    "cli_us_per_pkt": ccpu / rx_pkts_dev * 1e6 if rx_pkts_dev else None,
                    "tx_kpps": tx_pkts / wall / 1e3, "send_kcps": send_calls / wall / 1e3, "rx_kpps": rx_pkts_dev / wall / 1e3,
                    "vnic_drop_kpps": vnic_drop / wall / 1e3, "sock_drop_kpps": sock_drop / wall / 1e3,
                }
                results.append(r)
                fmt = lambda v, s: "-" if v is None else format(v, s)
                print(f"{a.label:10} {spec:18} {fmt(r['mbps'], '8.1f')}Mbps {fmt(r['kpps'], '7.1f')}kpps loss {fmt(loss, '5.1f')}% | "
                      f"tx(srv) {r['srv_cpu']:5.1f}% sys{r['srv_sys']:3.0f}% {fmt(r['srv_s_per_gb'], '6.2f')}s/GB {fmt(r['srv_us_per_pkt'], '5.2f')}us/pkt | "
                      f"rx(cli) {r['cli_cpu']:5.1f}% sys{r['cli_sys']:3.0f}% {fmt(r['cli_s_per_gb'], '6.2f')}s/GB {fmt(r['cli_us_per_pkt'], '5.2f')}us/pkt | "
                      f"tx {r['tx_kpps']:.0f}k ({r['send_kcps']:.0f}k sends) rx {r['rx_kpps']:.0f}k drop vnic {r['vnic_drop_kpps']:.0f}k sock {r['sock_drop_kpps']:.0f}k", flush=True)
                time.sleep(1)
        if a.json:
            with open(a.json, "a") as f:
                for r in results:
                    f.write(json.dumps(r) + "\n")
        for pr in (sv, cl):
            if pr.poll() is not None:
                print("daemon exited")
        if a.keep:
            for path in (slog, clog):
                print(f"==== {path}")
                print(open(path).read())
    finally:
        cleanup()
        subprocess.run(["rm", "-rf", work])

main()
