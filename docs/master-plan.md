# socklytics master plan

This document is the plan for the whole project: what it is for, what is in and out of scope, how it is built, the order of work, and how the results are proven. It is written before any code exists and should be updated as decisions are made or reversed.

Contents:

1. [Purpose](#1-purpose)
2. [Principles](#2-principles)
3. [Scope](#3-scope)
4. [Architecture](#4-architecture)
5. [Data model](#5-data-model)
6. [Kernel instrumentation](#6-kernel-instrumentation)
7. [Userspace agent](#7-userspace-agent)
8. [CLI](#8-cli)
9. [Phases](#9-phases)
10. [Validation and benchmarks](#10-validation-and-benchmarks)
11. [Kernel compatibility](#11-kernel-compatibility)
12. [Privacy and security](#12-privacy-and-security)
13. [Repository layout and toolchain](#13-repository-layout-and-toolchain)
14. [Risks](#14-risks)
15. [Open decisions](#15-open-decisions)
16. [References](#16-references)

---

## 1. Purpose

### The problem

Existing tools show what a machine is doing on the network, but not which process is responsible. An operator who sees high bandwidth, rising retransmissions, or an unexpected outbound connection has to stitch together `ss`, `iftop`, `tcpdump`, and `ps` by hand, and the connection is often gone before they finish.

### The answer

socklytics is a single Linux binary that observes TCP activity inside the kernel with eBPF and attributes it to processes. The first release answers one question:

**Which processes are communicating over the network, with whom, how much, and how healthy are those connections?**

### Why build it

The project has two goals, in this order:

1. **Learning.** Understand the kernel networking stack, the eBPF verifier, socket lifecycle, and kernel-to-userspace event pipelines well enough to explain every number the tool reports.
2. **Demonstrating systems depth.** A public repository whose value is correctness and evidence: documented measurement semantics, published benchmarks, and validation against established tools.

It is not built to compete with Hubble, Pixie, or Netdata. That space is crowded, and user adoption is not a success criterion.

### Why not build on BCC or bpftrace

Most of what the core phases measure can already be had from existing tools. A few lines of bpftrace will print every TCP connection with its PID, and BCC ships `tcpconnect`, `tcplife`, and `tcpretrans` ready to run. Building socklytics on top of either would be faster. It was ruled out because the point of the project is to learn eBPF itself, and both tools hide the parts worth learning.

- **bpftrace** is a language for stating intent. You write "on this probe, print these fields" and it generates the program, creates the maps, sizes the buffers, and moves the data to userspace. The verifier, the memory layout of events, map types, and the transport are all decided for you.
- **BCC** sits lower, since you still write the kernel program in restricted C. But it rewrites that C before compiling it (inserting the safe kernel reads for you, for example), generates the map plumbing, and handles loading, attaching, and event delivery from a Python front end. It also compiles on the target machine at run time, which needs a compiler and kernel headers there, and is the opposite of the single self-contained binary this project wants.

With either one, the work becomes describing what to observe. This project wants the work underneath that:

- writing programs that the verifier accepts, and understanding why it rejects the ones it rejects
- reading kernel structures explicitly, and knowing which reads are safe in which context
- designing the binary layout of events shared between kernel and userspace
- choosing map types and sizing them, and deciding what happens on eviction
- managing the ring buffer, including what happens when it is full
- loading, attaching, and detaching programs, and detecting what a given kernel supports
- making one build portable across kernels with BTF and CO-RE

Aya is also an abstraction layer, and the choice is about where the line sits. Aya handles the system calls for loading programs and maps and parsing the object file. Everything in the list above stays in this project's code. Going lower still, to raw `bpf()` system calls, would mostly teach ELF parsing and syscall bookkeeping.

BCC and bpftrace still have two roles here. bpftrace is used to explore what a hook exposes before committing to it, and the BCC tools are the reference that socklytics is validated against (see [Validation and benchmarks](#10-validation-and-benchmarks)).

### Why Rust

The agent needs low-level access: fixed binary layouts shared with the kernel, raw bytes read from a ring buffer, direct system calls, and no runtime pauses. That normally means C or C++. Rust gives the same access with memory safety, and memory safety matters more than usual here because the agent runs with elevated privileges.

**The agent is a privileged, long-running process.** It holds the capabilities to load programs into the kernel and observe every process on the machine. A buffer overflow or use-after-free in a program like that is a path to compromising the host, not just a crash. The agent's main job is also the kind of work where those bugs come from: decoding binary records, indexing into buffers, and managing caches of objects with different lifetimes across concurrent tasks.

**The verifier does not cover this.** The eBPF verifier guarantees that the kernel-side programs cannot crash the kernel, loop forever, or read memory they should not. It says nothing about the userspace process on the other end of the ring buffer. The verifier protects the kernel from the eBPF programs; Rust protects the agent from itself. Both are needed, and the second is the larger body of code.

**What Rust does and does not add on the kernel side.** The verifier applies the same rules to an eBPF program whatever language it was written in, so Rust does not make the kernel programs safer in the sense that matters to the kernel. Reading kernel memory is still done through explicit helper calls inside `unsafe` blocks. What Rust adds there is practical:

- The event and map types are defined once, in a crate compiled into both the kernel programs and the agent. The two sides cannot disagree about a struct's layout, which is a common source of silent corruption when the kernel side is C and the userspace side is something else.
- Every unchecked operation is marked `unsafe`, so the places that need careful review are easy to find.
- One language, one build, and one set of tooling across the whole project.

**Other reasons.**

- No garbage collector and no runtime, which fits the goal of low and predictable overhead.
- A single self-contained binary to deploy.
- Concurrency checked at compile time, which matters for a pipeline with several tasks sharing connection state.

**The cost.** C with libbpf is the mainstream way to write eBPF, and most documentation, examples, and kernel samples assume it. Rust on the kernel side is newer: it needs a nightly toolchain and a separate linker, some program types and helpers have thinner coverage, and verifier errors refer to compiled bytecode that is harder to map back to Rust source than to C. The plan accepts this, and uses the C implementations in BCC and libbpf-tools as the reference for what each hook should read.

### What success looks like

- The connection inventory matches BCC's `tcplife` and `tcpconnect` under controlled workloads, and any differences are explained.
- Attribution stays correct across fork, exit, PID reuse, and shared sockets, and there are tests that prove it.
- Overhead and event loss are measured under load and published with the method and raw data.
- Someone reading the repository can understand why each kernel hook was chosen and what each metric means.

### What failure looks like

- A broad feature list where no single measurement can be trusted.
- Numbers reported without stated semantics.
- Events dropped without the tool saying so.
- A dashboard built before the tracer is correct.

---

## 2. Principles

1. **Correctness before features.** A new capability is not started until the previous one is validated.
2. **Minimal work in the kernel.** eBPF programs read fields, update counters, and emit compact events. Correlation, enrichment, and aggregation happen in userspace.
3. **Never drop silently.** Every place an event can be lost has a counter, and the counters are visible to the user.
4. **Facts are separate from inferences.** "12 retransmissions on this connection" is a fact. "The remote server is overloaded" is an inference, and the tool does not state it as fact.
5. **Every metric has documented semantics.** A TCP RTT estimate is not application latency. A completed handshake does not mean a request succeeded. The docs say what each number is and is not.
6. **Attribution is recorded when it is known.** The owning process is captured when the socket is connected or accepted, not reconstructed later from a context that may belong to a different task.
7. **Each phase ships something usable.** No phase depends on a later one to be worth running.
8. **Prefer stable interfaces.** Tracepoints before kprobes; kprobes only where no tracepoint exposes what is needed.

---

## 3. Scope

### Tiers

| Tier | Meaning |
|---|---|
| Core | Defines the project. Phases 1 to 4. The project is complete when these are done and validated. |
| Stretch | Worth doing if the core is solid. Phases 5 and 6. |
| Deferred | Plausible future work. Not planned. |
| Excluded | Will not be built. |

### Feature decisions

| Feature | Tier | Notes |
|---|---|---|
| TCP connection tracking (IPv4 and IPv6) | Core | Outbound and inbound |
| Process attribution | Core | PID, start time, UID, command name |
| Connection lifecycle and state | Core | Attempt, established, closed, failed, reset |
| Connect latency | Core | |
| RTT estimates | Core | From the kernel's smoothed RTT |
| Retransmissions | Core | |
| Byte counters per connection and process | Core | Socket-level |
| CLI | Core | Foreground commands; no daemon needed |
| Event-loss accounting | Core | |
| Benchmarks and accuracy validation | Core | |
| `doctor` command and feature detection | Core | |
| Executable path and parent process | Stretch | Phase 5 |
| Cgroup and network namespace identity | Stretch | IDs captured from phase 1; names resolved in phase 5 |
| Docker container names | Stretch | Phase 5 |
| DNS observation | Stretch | Phase 5, with confidence levels |
| Daemon mode, local API, live streaming | Stretch | Phase 6 |
| SQLite history | Stretch | Phase 6 |
| Prometheus metrics | Stretch | Phase 6 |
| UDP flows beyond DNS | Deferred | |
| OpenTelemetry export | Deferred | |
| Web dashboard and network dependency map | Deferred | |
| Alerting and anomaly detection | Deferred | |
| Kubernetes pod identity | Deferred | |
| XDP and interface-level packet telemetry | Deferred | |
| Remote aggregation across hosts | Deferred | |
| Packet payload capture | Excluded | |
| HTTP inspection and TLS decryption | Excluded | |
| Firewalling or policy enforcement | Excluded | |

---

## 4. Architecture

### Data flow

```
+--------------------------------------------------------------+
| Kernel                                                       |
|                                                              |
|  TCP stack / sockets / scheduler                             |
|        |                                                     |
|  eBPF programs (tracepoints, kprobes)                        |
|        |                    |                                |
|  BPF maps                Ring buffer                         |
|  (socket state,          (lifecycle and                      |
|   byte counters,          diagnostic events)                 |
|   drop counters)                                             |
+--------|--------------------|--------------------------------+
         | periodic read      | async read
+--------v--------------------v--------------------------------+
| Userspace agent (Rust, Tokio)                                |
|                                                              |
|  Decoder      validate and decode binary records             |
|     |                                                        |
|  Enricher     process metadata from /proc                    |
|     |                                                        |
|  Correlator   build and update connection records            |
|     |                                                        |
|  Aggregator   per-process totals, rates, histograms          |
|     |                                                        |
|  Consumers    CLI views (later: API, storage, metrics)       |
+--------------------------------------------------------------+
```

### Two transport paths

Not everything should be an event.

- **Ring buffer** carries low-volume, high-value events: connection attempt, established, closed, failed, retransmit. Each is a discrete fact worth keeping.
- **BPF maps** carry high-volume counters. Bytes sent and received are updated in the kernel on every send and receive, and userspace reads the totals periodically. Emitting an event per `sendmsg` would overwhelm the ring buffer under any real load.

### Structure

The project is a modular monolith: one binary, with modules that have clear boundaries. Three crates at the start:

| Crate | Role |
|---|---|
| `socklytics-ebpf` | Kernel-side programs. `no_std`, built for the BPF target. |
| `socklytics-common` | Event and map types shared by kernel and userspace. `no_std`, `#[repr(C)]`. |
| `socklytics` | The agent and CLI binary. |

Decoder, correlator, enricher, and aggregator start as modules inside `socklytics`. A module becomes its own crate only when there is a concrete reason, such as a second consumer or a need to test it in isolation.

---

## 5. Data model

### Event header

Every event sent through the ring buffer starts with the same header:

| Field | Type | Purpose |
|---|---|---|
| `schema_version` | u16 | Lets kernel programs evolve without breaking userspace |
| `kind` | u16 | Event type discriminator |
| `cpu` | u32 | CPU the event was emitted on, for ordering diagnostics |
| `ts_mono_ns` | u64 | Monotonic kernel timestamp, used for ordering and durations |
| `sock_cookie` | u64 | Kernel socket cookie, the join key across events |

Wall-clock time is not captured in the kernel. Userspace measures the offset between the monotonic clock and wall-clock time at startup and converts on display.

### Event kinds

| Kind | Emitted when | Key payload |
|---|---|---|
| `ConnectAttempt` | A process calls connect on a TCP socket | Process identity, address tuple |
| `Established` | Socket reaches the established state | Address tuple, direction |
| `Accepted` | A process accepts an inbound connection | Process identity, address tuple |
| `ConnectFailed` | An attempt ends without being established | Error code |
| `Closed` | Socket reaches the closed state | Final byte counts, final RTT, retransmit total |
| `Retransmit` | A segment is retransmitted | Socket state at the time |
| `Reset` | A reset is sent or received | Direction |
| `ProcessExec` | A process executes a new binary | PID, start time, command name |
| `ProcessExit` | A process exits | PID, start time |

### Process identity

A PID alone does not identify a process, because PIDs are reused. A process is identified by:

- **PID** (thread group ID)
- **Start time** of the task, read from the kernel

Captured alongside: thread ID, UID, GID, command name (16 bytes), cgroup ID, and network namespace inode number. The cgroup and namespace IDs are cheap to capture and are recorded from phase 1, even though they are only resolved to container names in phase 5.

### Connection identity

A connection is identified by its **socket cookie** when available, with the following recorded for display, matching, and fallback:

- Network namespace inode
- Address family
- Protocol
- Local address and port
- Remote address and port

Address handling rules:

- IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are normalised to IPv4 in userspace so that the same peer does not appear twice.
- The tuple alone is not unique over time, because ports are reused. The cookie, or the tuple combined with the first-seen timestamp, is.

### Connection record

The correlator maintains one record per connection:

| Field | Source |
|---|---|
| Identity (cookie, tuple, namespace) | First event |
| Direction (outbound or inbound) | `ConnectAttempt` or `Accepted` |
| Owning process | Captured at connect or accept |
| State | State transition events |
| Timestamps (attempt, established, closed) | Event timestamps |
| Connect latency | Established minus attempt |
| Bytes sent and received | Counter map while live; `Closed` event for the final value |
| RTT estimate | Sampled; final value from `Closed` |
| Retransmit count | `Retransmit` events |
| Completeness flag | Set when the record was built from partial data |

The completeness flag exists because the agent can start after a connection was opened, or lose an event. A record with missing history is marked, not presented as complete.

### Ownership model

A socket can outlive its creator, be inherited across `fork`, or be passed to another process. The model is:

- The **opener** is the process that connected or accepted. It is recorded once and never changes.
- If the opener exits while the socket is still alive, the record keeps the opener's identity and is marked as orphaned.
- Tracking every process that holds a descriptor for the socket is deferred. Byte counters attribute traffic to the task that performed the send or receive, which exposes sharing where it matters without modelling descriptor tables.

---

## 6. Kernel instrumentation

The hooks below are candidates. Availability and semantics vary across kernel versions, so each one is confirmed against the target kernels before it is relied on, and the reasoning is recorded in `docs/kernel-compatibility/`.

### Connection lifecycle

| Hook | Type | Used for |
|---|---|---|
| `tcp_v4_connect`, `tcp_v6_connect` | kprobe | Outbound attempt. Runs in the calling process's context, so attribution is reliable here. |
| `inet_csk_accept` | kretprobe | Inbound connection accepted. Runs in the accepting process's context. |
| `sock:inet_sock_set_state` | tracepoint | All TCP state transitions: established, closed, failed. |

The important subtlety: `inet_sock_set_state` often fires in interrupt context, where the current task is whatever happened to be running on that CPU, not the socket's owner. It must not be used for attribution. Process identity is captured at connect or accept, stored in a BPF map keyed by socket, and joined to later state events.

### TCP health

| Hook | Type | Used for |
|---|---|---|
| `tcp:tcp_retransmit_skb` | tracepoint | Retransmissions |
| `tcp:tcp_receive_reset`, `tcp:tcp_send_reset` | tracepoint | Resets |
| `tcp_sock` fields read at state change | field read | Smoothed RTT, total bytes, total retransmits |

RTT is read from the kernel's own smoothed estimate at close and at sampling points. This is the kernel's estimate of round-trip time for the TCP connection. It is not application request latency.

### Byte counters

Two candidate approaches, to be decided in phase 3 by measurement:

| Approach | How | Trade-off |
|---|---|---|
| Per-call accounting | kprobes on `tcp_sendmsg` and `tcp_cleanup_rbuf`, updating a map keyed by socket | Live rates and per-task attribution, at a cost on every send and receive |
| Read kernel totals | Read the socket's cumulative byte fields at close and at sampling points | Near-zero overhead, but no live rate between samples and no per-task split |

These measure socket-level bytes: what the application sent and received over TCP. They do not include protocol headers and will not match interface-level counters. The two are never added together.

### Process lifecycle

| Hook | Type | Used for |
|---|---|---|
| `sched:sched_process_exec` | tracepoint | New executable, to refresh process metadata |
| `sched:sched_process_exit` | tracepoint | Process end, to mark records and expire cache entries |

### BPF maps

| Map | Type | Purpose |
|---|---|---|
| Events | Ring buffer | Kernel-to-userspace event delivery |
| Socket owners | LRU hash, keyed by socket | Process identity and attempt timestamp captured at connect or accept |
| Byte counters | LRU hash or socket storage | Per-socket sent and received totals |
| Drop counters | Per-CPU array | Count of events that could not be reserved in the ring buffer, per event kind |
| Config | Array | Runtime settings pushed from userspace |

LRU maps bound kernel memory. When an entry is evicted, the connection continues to be tracked from state events but loses its attribution, and the record is flagged as incomplete.

### DNS (phase 5)

Candidate approach: observe UDP port 53 traffic at the socket layer, copy the DNS message bytes only, and parse them in userspace. DNS is the one place where message contents are read, and it is limited to DNS.

Known limits, to be documented and surfaced as confidence levels:

- A local caching resolver such as systemd-resolved makes the upstream query on behalf of the application. The process seen sending the query is the resolver, not the application.
- DNS over HTTPS and DNS over TLS are invisible.
- Applications with their own resolvers or caches produce no observable query.

An IP-to-domain mapping is therefore labelled by how it was established, for example "this process queried this name and then connected to an address in the answer" versus "some process on this host resolved this name to this address".

---

## 7. Userspace agent

### Pipeline

1. **Ring buffer reader.** An async task reads records as they arrive and hands them to the decoder over a bounded channel.
2. **Decoder.** Checks record length and schema version, then converts the raw bytes into typed events. Malformed or unknown records are counted and skipped.
3. **Enricher.** Adds process metadata. Reads `/proc/<pid>` once per process, verifies the start time matches, and caches the result in a bounded cache keyed by PID and start time.
4. **Correlator.** Applies events to connection records. Handles events arriving out of order across CPUs, missing events, and connections first seen mid-life.
5. **Aggregator.** Maintains per-process and per-destination totals and rates over time windows.
6. **Counter poller.** Reads byte counters and drop counters from BPF maps on an interval.

### Startup

Connections that already exist when the agent starts have no captured owner. At startup the agent reads existing sockets from the kernel's socket diagnostics interface and `/proc` to seed the inventory. These records are best-effort and are flagged as such.

### Backpressure and loss

Loss can occur in three places, and each is counted:

| Where | Cause | Counter |
|---|---|---|
| Kernel | Ring buffer full, reservation fails | Per-CPU drop counter, per event kind |
| Kernel | LRU map eviction | Detected in userspace as state events with no owner |
| Userspace | Bounded channel full | Agent-side drop counter |

Rules:

- All buffers are bounded. The agent's memory use has a fixed ceiling.
- Loss counters are shown in `socklytics status` and flagged in other views when non-zero.
- When events are lost, affected connection records are marked incomplete.
- High-volume data goes through counter maps, so the ring buffer only carries events proportional to connection churn, not traffic volume.

### Self-measurement

The agent reports on itself: events per second, ring buffer usage, drop counts, channel depth, CPU time, and resident memory. These feed both the `status` command and the benchmarks.

---

## 8. CLI

The CLI is the primary interface. It must be useful over SSH on a machine with no graphical environment.

In the core phases there is no daemon. Each command loads the eBPF programs, runs in the foreground, and unloads on exit. This means a command only sees history from the moment it starts, plus whatever the startup scan recovers. Daemon mode, where the CLI becomes a client of a long-running agent, arrives in phase 6.

| Command | Purpose | Phase |
|---|---|---|
| `socklytics trace` | Stream connection events as they happen | 1 |
| `socklytics connections` | Live table of active connections, with filters | 2 |
| `socklytics top` | Processes ranked by traffic, connections, or retransmits | 3 |
| `socklytics tcp` | TCP health: latency, RTT, retransmissions, failures | 3 |
| `socklytics inspect <pid>` | Everything known about one process's network activity | 4 |
| `socklytics status` | Loaded probes, event rates, loss counters | 4 |
| `socklytics doctor` | Check permissions, kernel version, BTF, and each probe | 4 |
| `socklytics dns` | DNS activity | 5 |
| `socklytics containers` | Activity grouped by container | 5 |

Common behaviour:

- `--json` on every command for machine-readable output.
- Filters by process name, PID, destination, port, and state.
- Clear errors when run without sufficient privileges, pointing to `doctor`.

---

## 9. Phases

Each phase lists what is built, what it delivers, and the criteria for calling it done. Estimates assume one developer working alongside other commitments. They are rough and the early phases are the most likely to run over, because that is where the toolchain and the verifier are learned.

### Phase 0: Foundations

Estimate: 2 to 4 days.

- Install the toolchain: nightly Rust with `rust-src`, `bpf-linker`.
- Scaffold the three-crate workspace.
- Load a trivial eBPF program and confirm a round trip from kernel to userspace.
- Experiment with `bpftrace` on the candidate hooks to see what they expose before writing any Rust.
- Set up CI for formatting, lints, and builds of both halves.

Done when: a clean checkout builds with one command, and a trivial program loads and logs.

### Phase 1: Kernel instrumentation

Estimate: 3 to 7 days.

- Hook outbound TCP connection attempts for IPv4 and IPv6.
- Capture process identity and the address tuple.
- Define the event header and the `ConnectAttempt` event in the shared crate.
- Deliver events through the ring buffer and count failed reservations.
- Decode and print events in the terminal with `socklytics trace`.

Deliverable: a process-aware TCP connection tracer.

Done when: output matches BCC's `tcpconnect` for a scripted set of connections, across IPv4 and IPv6.

### Phase 2: Connection lifecycle

Estimate: 1 to 2 weeks.

- Hook socket state transitions and inbound accepts.
- Store the owner at connect or accept, and join it to later state events.
- Build the correlator and the connection record.
- Handle failed attempts, resets, and close.
- Identify processes by PID and start time.
- Seed existing connections at startup.
- Mark orphaned and incomplete records.
- Ship `socklytics connections`.

Deliverable: a reliable active connection inventory.

Done when:

- The inventory matches `ss` for steady-state connections and BCC's `tcplife` for completed ones.
- Tests cover: fork then parent exit, socket passed to a child, PID reuse, connection refused, connection timed out, reset by peer, and agent started mid-connection.

### Phase 3: Network performance

Estimate: 1 to 2 weeks.

- Connect latency from attempt to established.
- Retransmission events and per-connection counts.
- RTT estimates.
- Byte counters, with the approach chosen by measuring both candidates.
- Per-process aggregation over time windows.
- Ship `socklytics top` and `socklytics tcp`.
- Write the measurement semantics document.

Deliverable: process-level network diagnostics.

Done when:

- Byte counts match `iperf3` reported totals within a stated tolerance.
- Retransmit counts respond as expected to packet loss injected with `tc netem`, and agree with BCC's `tcpretrans`.
- Connect latency and RTT respond as expected to injected delay.

### Phase 4: CLI and validation

Estimate: 1 to 2 weeks.

- `inspect`, `status`, and `doctor` commands.
- JSON output and filters across all commands.
- Feature detection with graceful degradation when a probe is unavailable.
- The benchmark harness and the three benchmark scenarios.
- Compatibility testing across the kernel matrix.
- Publish results, method, and raw data in `docs/benchmarks/`.

Deliverable: a usable CLI with published evidence of accuracy and overhead.

Done when: the benchmark report is reproducible from the repository, and `doctor` gives a correct diagnosis on every kernel in the matrix.

**This is the end of the core. The project is complete in the sense that matters once phase 4 is done.**

### Phase 5: DNS and workload enrichment (stretch)

Estimate: 2 to 3 weeks.

- Executable path and parent process from `/proc`.
- Cgroup path resolution and Docker container names.
- DNS query and response capture, parsed in userspace.
- IP-to-domain correlation with confidence levels.
- Ship `socklytics dns` and `socklytics containers`.

Deliverable: activity described by domain, executable, and container instead of bare addresses and PIDs.

Done when: container attribution is correct for host-to-container and container-to-container traffic on a Docker host, and DNS limitations are documented with a test for the systemd-resolved case.

### Phase 6: Agent interface (stretch)

Estimate: 2 to 3 weeks.

- Daemon mode under systemd.
- Local API over a Unix socket, with the CLI as a client.
- Live event streaming.
- SQLite history for closed connections and aggregates, written in batches, never one write per event.
- Retention limits.
- Prometheus metrics endpoint.

Deliverable: a standalone monitoring agent with history.

Done when: the agent runs for a week on a real machine with bounded memory and disk use and no unexplained loss.

### Beyond

Not planned, listed so that their absence is deliberate: OpenTelemetry export, a web dashboard, the network dependency map, alerting, anomaly detection, Kubernetes identity, XDP packet telemetry, and multi-host aggregation.

---

## 10. Validation and benchmarks

Claims about accuracy and overhead need evidence that someone else can reproduce.

### Test layers

| Layer | What it covers | Needs root |
|---|---|---|
| Unit tests | Decoder, correlator state machine, address normalisation, aggregation | No |
| Replay tests | Recorded event sequences fed through the pipeline, including out-of-order and lossy sequences | No |
| Integration tests | Real eBPF programs against scripted workloads in network namespaces | Yes |
| Comparison tests | Output compared with BCC tools on the same workload | Yes |

The correlator takes typed events as input and has no dependency on eBPF, so most of the hard logic is testable without privileges.

### Reference tools

| Measurement | Compared against |
|---|---|
| Connection attempts | BCC `tcpconnect`, `tcpaccept` |
| Connection lifetime and bytes | BCC `tcplife` |
| Retransmissions | BCC `tcpretrans` |
| RTT | BCC `tcprtt` |
| Active connections | `ss` |
| Throughput | `iperf3` |

### Workload tools

- `iperf3` and `netperf` for throughput
- `wrk` or `hey` for connection churn
- `tc` with `netem` for injected latency, loss, and jitter
- `stress-ng` for CPU pressure
- Network namespaces and veth pairs for isolated, repeatable topologies

### Benchmark scenarios

1. **Idle.** The agent running on a quiet machine. Measures baseline cost.
2. **Connection churn.** Many short-lived TCP connections. Stresses the event path.
3. **Sustained traffic.** High throughput across multiple processes. Stresses the counter path.

Each scenario is run with and without the agent.

### Published metrics

| Metric | Shows |
|---|---|
| Events per second processed | Capacity |
| Event loss percentage | Reliability under load |
| Agent CPU time | Cost of monitoring |
| Agent resident memory | Resource use |
| Workload throughput with and without the agent | Impact on the system |
| Workload latency with and without the agent | Impact on the system |
| Attribution accuracy | Correct process identification |
| Detection latency | Time from kernel event to visibility |

Every published result includes the hardware, kernel version, agent configuration, workload commands, raw data, and the script that produced it.

---

## 11. Kernel compatibility

### Baseline

- **Architecture:** x86_64. arm64 is deferred.
- **Minimum kernel:** 5.8, the first with the BPF ring buffer.
- **BTF:** required. The agent relies on CO-RE so that one build runs across kernels with different struct layouts.

CO-RE handles differences in struct layout. It does not guarantee that a function, tracepoint, or field exists. Those are checked at startup.

### Feature detection

At startup, and in `doctor`, the agent checks:

- Kernel version and BTF availability
- Required capabilities
- Whether each tracepoint and kprobe target exists
- Whether each program loads and attaches

Probes are grouped by feature. If a feature's probes cannot attach, that feature is disabled, the rest continue, and the user is told what is missing and what they lose.

### Test matrix

Proposed, to be confirmed in phase 4:

| Kernel | Representative distribution |
|---|---|
| 5.10 | Debian 11 |
| 5.15 | Ubuntu 22.04 |
| 6.1 | Debian 12 |
| 6.8 | Ubuntu 24.04 |
| Current | The development machine |

Tested in virtual machines. Development happens on a recent kernel where every feature is available, so nothing learned there says anything about older kernels. The matrix has to be exercised deliberately, starting no later than phase 4.

---

## 12. Privacy and security

The agent runs with privileges and sees sensitive information. The rules:

- **No payloads.** Packet and stream contents are never captured. The single exception is DNS messages in phase 5, limited to DNS.
- **Minimal process data.** Command name and executable path only. Command-line arguments and environment variables are not collected, because they often contain secrets.
- **Least privilege.** Target `CAP_BPF`, `CAP_PERFMON`, and `CAP_NET_ADMIN` instead of full root where the kernel allows it. The exact set is confirmed during phase 4.
- **Local by default.** No network listener in the core phases. When the API arrives in phase 6 it is a Unix socket with file permissions, not a TCP port.
- **Protected history.** Stored telemetry is readable only by root, with retention limits.
- **Disclosure.** The documentation states exactly what is observed and stored.

---

## 13. Repository layout and toolchain

### Layout

```
socklytics/
├── Cargo.toml                   workspace
├── README.md
├── crates/
│   ├── socklytics/              agent and CLI binary
│   ├── socklytics-common/       shared event and map types
│   └── socklytics-ebpf/         kernel-side programs
├── tests/
│   ├── integration/             privileged tests against real probes
│   ├── replay/                  recorded event sequences
│   └── bench/                   benchmark harness and scenarios
└── docs/
    ├── master-plan.md           this document
    ├── semantics.md             what each measurement means
    ├── event-schema.md          event layouts and versions
    ├── kernel-compatibility/    hooks, versions, and test results
    └── benchmarks/              results, method, raw data
```

Directories are created when they are first needed.

### Toolchain

| Tool | Purpose |
|---|---|
| Rust stable | Userspace agent |
| Rust nightly with `rust-src` | Building the eBPF crate |
| `bpf-linker` | Linking eBPF object files |
| `bpftool` | Generating kernel type bindings and inspecting loaded programs |
| `bpftrace` | Exploring hooks before committing to them |
| BCC tools | Reference implementations for validation |

### Main dependencies

| Area | Choice |
|---|---|
| eBPF loading and userspace API | Aya |
| Kernel-side programs | `aya-ebpf` |
| Async runtime | Tokio |
| CLI parsing | clap |
| Local API (phase 6) | Axum |
| Storage (phase 6) | SQLite |

---

## 14. Risks

| Risk | Likelihood | Response |
|---|---|---|
| Scope creep into the stretch and deferred tiers | High | The core ends at phase 4. Nothing later starts until phase 4's criteria are met. |
| Verifier and toolchain friction slows the early phases | High | Phase 0 exists to absorb this. Explore with `bpftrace` first. |
| Attribution is subtly wrong in edge cases | Medium | Capture ownership at connect and accept only. Dedicated tests for each edge case in phase 2. |
| Kernel differences break probes on older kernels | Medium | Feature detection from the start. Exercise the VM matrix by phase 4 at the latest. |
| Byte accounting adds measurable overhead | Medium | Measure both approaches in phase 3 before choosing. |
| Event loss under connection churn | Medium | Counter maps for high-volume data, sized ring buffer, visible loss counters. |
| Kernel-side Rust is less documented than C for some hooks | Medium | Use the BCC and libbpf-tools C implementations as the reference for what to read and where. |
| DNS attribution is weaker than users expect | High, phase 5 | Confidence levels and documented limitations, not a pretence of certainty. |
| The name is already taken | Unknown | Check crates.io and GitHub before publishing. |

---

## 15. Open decisions

| Decision | Options | Needed by |
|---|---|---|
| Who writes which parts of the code | Developer writes all; assistant writes all; split with the developer on eBPF and correlation | Phase 0 |
| Probe style for function hooks | kprobes for the widest kernel support, or fentry for lower overhead on newer kernels, or both with detection | Phase 1 |
| Byte counter approach | Per-call accounting, or reading kernel totals | Phase 3 |
| Per-socket state storage | LRU hash map, or socket-local storage | Phase 2 |
| Minimum supported kernel | 5.8 as proposed, or higher to simplify | Phase 4 |
| Exact capability set | To be determined by testing | Phase 4 |
| Final name | Confirm `socklytics` is available | Before publishing |

---

## 16. References

In suggested reading order:

1. [Aya book](https://aya-rs.dev/book/) and [API reference](https://docs.rs/aya/latest/aya/) — the Rust eBPF foundation
2. [Linux kernel BPF documentation](https://docs.kernel.org/bpf/) — the underlying technology
3. [BCC](https://github.com/iovisor/bcc) — `tcpconnect`, `tcpaccept`, `tcplife`, `tcpretrans`, `tcprtt`, `tcptop` are the direct references for this project's hooks
4. [bpftrace](https://github.com/bpftrace/bpftrace) — for exploring hooks interactively
5. [Cilium Hubble](https://github.com/cilium/hubble) — a mature network observability architecture
6. [Prometheus exposition format](https://prometheus.io/docs/instrumenting/exposition_formats/) — for phase 6
