# socklytics

A process-aware network observability agent for Linux, built with Rust and eBPF.

> **Status: planning.** No code has been written yet. This README describes what the project sets out to build. The full plan is in [docs/master-plan.md](docs/master-plan.md).

## What it is

Most network tools tell you what a machine is doing. `iftop` shows that the host is sending 80 MB/s to an IP address. `ss` shows which sockets are open. `tcpdump` shows the packets. None of them answers the question an operator usually has, which is *who is responsible*.

socklytics observes network activity inside the kernel and attributes it to the process that caused it. Instead of "80 MB/s to 203.0.113.12", the goal is:

> `python` (PID 1842), in container `api-worker`, opened 37 connections to `203.0.113.12:443`, transferred 420 MB, and saw 12 TCP retransmissions.

The first release sets out to answer one question well:

**Which processes are communicating over the network, with whom, how much, and how healthy are those connections?**

## What it sets out to achieve

1. **Correct process attribution.** Every connection is tied to the process that opened or accepted it, and stays correctly attributed when processes fork, exit, share sockets, or have their PID reused.
2. **Connection lifecycle tracking.** A reliable inventory of active TCP connections, from the connection attempt through to close, including failures and resets.
3. **TCP health per connection.** Connect latency, round-trip time estimates, retransmissions, and byte counts, each with documented semantics.
4. **Low and measured overhead.** The agent must not be the reason a server is slow. CPU cost, memory use, and event loss are measured and published, not assumed.
5. **No silent data loss.** When events are dropped, the agent counts them and says so.
6. **Verifiable results.** Output is validated against established tools (BCC's `tcpconnect`, `tcplife`, `tcpretrans`, `tcprtt`) under reproducible workloads.

It is also a learning project. The aim is to understand the kernel networking stack, the eBPF verifier, and kernel-to-userspace event pipelines well enough to explain every measurement the tool reports.

## Why not BCC or bpftrace

bpftrace and BCC can already produce much of this with far less code. They were ruled out on purpose: both let you state what to observe and then handle the rest for you, and the rest is what this project exists to learn. Here the kernel programs, event layouts, maps, ring buffer handling, and probe lifecycle are all written by hand, with Aya covering only program loading. Both tools are still used, bpftrace for exploring hooks and the BCC tools as the reference for validation. The full reasoning is in the [master plan](docs/master-plan.md#why-not-build-on-bcc-or-bpftrace).

## Why Rust

The agent needs low-level access and runs with elevated privileges, holding the right to load programs into the kernel and observe every process on the machine. A memory bug in a process like that is a route to compromising the host. The eBPF verifier keeps the kernel-side programs from harming the kernel, but it does nothing for the userspace agent that decodes raw bytes coming out of the ring buffer. Rust covers that side. Writing both halves in Rust also means the event layouts are defined once and shared, so the kernel and the agent cannot disagree about them. The full reasoning, including what this choice costs, is in the [master plan](docs/master-plan.md#why-rust).

## What it will look like

These are design targets, not output from working software.

```
$ sudo socklytics top
PROCESS       PID      CONNS   RX         TX         RETRANS
backup        1820     4       1.2 GB     4.8 GB     0
node          2301     37      420 MB     180 MB     12
postgres      1030     18      290 MB     120 MB     0
```

```
$ sudo socklytics inspect 1842
Process:        api-server (PID 1842, started 14:02:11)
Destination:    10.0.0.12:5432
State:          established
Connect time:   18.4 ms
RTT estimate:   42.1 ms
Retransmits:    12
Duration:       34.8 s
Bytes sent:     2.4 MB
Bytes received: 18.7 MB
```

## How it works

```
Linux kernel            TCP stack, sockets, process lifecycle
      |
eBPF programs           tracepoints and kprobes; collect fields, update counters
      |
BPF maps + ring buffer  shared state, and compact events delivered to userspace
      |
Rust agent              decode, enrich, correlate, aggregate
      |
CLI                     top, connections, inspect, tcp, doctor
```

The kernel-side programs do as little as possible: read a few fields, update a counter, emit a small event. Everything expensive (correlating events into connection records, resolving process metadata, aggregation) happens in userspace.

Both halves are written in Rust, using [Aya](https://aya-rs.dev/) for the eBPF side and Tokio for the agent.

## Scope

| Area | Decision |
|---|---|
| TCP connection tracking and lifecycle | Core |
| Process attribution | Core |
| Connect latency, RTT, retransmissions, resets | Core |
| Per-process and per-connection byte counters | Core |
| CLI | Core |
| Benchmarks and accuracy validation | Core |
| DNS observation | Stretch, with documented limitations |
| Docker and cgroup awareness | Stretch, basic support |
| Local API, persistence, Prometheus metrics | Stretch |
| Web dashboard, network map, OpenTelemetry | Deferred |
| Kubernetes integration, XDP packet processing | Deferred |
| Payload inspection, TLS decryption | Excluded |
| Firewalling or policy enforcement | Excluded |

socklytics is not a replacement for Wireshark, tcpdump, or Cilium. It never captures packet payloads.

## Roadmap

| Phase | Deliverable |
|---|---|
| 1. Kernel instrumentation | A process-aware TCP connection tracer |
| 2. Connection lifecycle | A reliable active connection inventory |
| 3. Network performance | Per-process TCP diagnostics and traffic counters |
| 4. CLI and validation | A usable CLI, plus published benchmarks |
| 5. DNS and workload enrichment (stretch) | Domains, executables, and containers instead of bare IPs |
| 6. Agent interface (stretch) | Daemon, local API, history, Prometheus metrics |

Each phase produces something that works on its own. Details, exit criteria, and the reasoning behind the order are in the [master plan](docs/master-plan.md).

## Requirements

Planned, subject to the compatibility work in the master plan:

- Linux on x86_64, kernel 5.8 or newer, with BTF available at `/sys/kernel/btf/vmlinux`
- Root, or the `CAP_BPF`, `CAP_PERFMON`, and `CAP_NET_ADMIN` capabilities
- To build: Rust stable and nightly (with `rust-src`), `bpf-linker`, and `bpftool`

## Prior art

These projects cover overlapping ground and are worth knowing:

- [BCC](https://github.com/iovisor/bcc) — individual tracing tools; the reference for validating this project's measurements
- [Cilium Hubble](https://github.com/cilium/hubble) — flow visibility and service maps for Kubernetes
- [Pixie](https://github.com/pixie-io/pixie) — eBPF observability for Kubernetes workloads
- [Netdata](https://github.com/netdata/netdata) — broad system monitoring

socklytics differs in being host-first and process-centric: one standalone binary for an ordinary Linux server, workstation, or Docker host, with no cluster or observability stack required.

## License

Copyright (C) 2026 Makan Sulaiman.

socklytics is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 2 of the License, or (at your option) any later version. See [LICENSE](LICENSE) for the full text.

This applies to the whole project, including the kernel-side eBPF programs.
