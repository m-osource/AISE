## XDP Asymmetric Defense System (Linux) + OpenBSD for L7 Protection with Two-Table Architecture (handshake, session), Privilege Separation and TLS Tarpit

## Contents

- [Initial Packets Inspection](#1-initial-packet-inspection)
- [Tcp Handshake Handling](#2-tcp-handshake-handling)
- [Session Greeting](#3-session-greeting)
- [The OpenBSD Architecture](#4-openbsd-architecture)
- [The Fash Path Promotion](#5-fast-path)
- [The List of the eBPF maps](#6-map-list)
- [Penalities Management](#7-penalities-management)
- [Closing Session Stage](#8-connection-closing)
- [Appendix A: The Linux Optimizations](#appendix-a-linux-environments)
- [Appendix B: Authentication Architecture Evolution](#appendix-b-architectural-evolution)
- [Architecture Resilience](#9-final-considerations-on-architectural-resilience)
- [Standards References and Bibliography](#standards-references-and-bibliography)
- [Licensing & Commercial Terms](#licensing-and-commercial-terms)

---

<a id="1-initial-packet-inspection"></a>
## 1. Initial Inspection, Dynamic Handshake Throttling and SYN Forwarding (BoxA:WAN)

On the external interface **BoxA:WAN**, in addition to standard header field validation, all incoming network traffic passes through an early-stage pipeline before any stateful processing:

* **Immutable Target Filtering via `.rodata` Static Constants (Cycle 0 Ingress Guard):**
  * **Early Drop Execution:** Local target IP addresses (`cfg_target_ip`) and allowed destination ports (`cfg_target_port`) are loaded as read-only kernel constants (`.rodata`) at eBPF initialization.
  * **Pre-Lookup Scuttling:** All incoming packets (whether `SYN`, `ACK`, `RST`, or arbitrary non-SYN floods) targeting unauthorized ports or unmapped IP destinations are dropped (`XDP_DROP`) immediately at the NIC driver layer prior to performing any hash-map lookup (`bpf_map_lookup_elem`).
  * **DoS, Port Scan & PF Offload Resiliency:** Eliminates memory allocation overhead, map lock contention, and CPU cache pollution from port scanners or volumetric noise, completely shielding OpenBSD's Packet Filter (PF) from processing unmapped traffic.
* **RTBH / FIB Reverse Lookup (Zero Maps):** XDP performs a Reverse Route Lookup via the helper function `bpf_fib_lookup()`, checking the route for the packet's source IP. If the source IP falls within a prefix advertised via BGP as `blackhole` or `unreachable`, the packet is instantly dropped (`XDP_DROP`).
* **Volumetric SYN-Flood Mitigation (`map_cpu_syn_stats`):** To shield the OpenBSD Gateway (**Box B**) from state-table saturation under volumetric L4 SYN-floods, **Box A** executes an early-stage probabilistic **Per-CPU Lockless Filter** at **Cycle 0** (XDP driver layer).
  * **Zero-Contention Design:** Eliminates cross-CPU lock contention and cache invalidation by operating on isolated `BPF_MAP_TYPE_PERCPU_ARRAY` maps. Each CPU core evaluates its local clock delta <i>&Delta;t</i> = <i>t</i><sub>current</sub> - <i>t</i><sub>last\_seen</sub> without atomic operations.
  * **User-Space Dynamic Scaling:** The User-Space Control Daemon (C++) calculates the per-CPU inter-arrival threshold <i>&Delta;t</i><sub>min\_cpu</sub> based on OpenBSD’s target capacity <i>R</i><sub>max</sub> and active NIC RSS queues <i>N</i><sub>cpu</sub>:

<div align="center">

\$`\Delta t_{\mathrm{min\_cpu}} = \frac{1.000.000.000 \times N_{\mathrm{cpu}}}{R_{\mathrm{max}}}`\$

</div>

* **Instantaneous Enforcement:** Thresholds are injected into eBPF `.rodata` at loader boot. If <i>&Delta;t</i> &lt; <i>&Delta;t</i><sub>min\_cpu</sub>, an in-register pseudo-random discriminator probabilistically drops packet bursts at Cycle 0, delivering a clean, rate-capped SYN stream to OpenBSD.
* **Tuple SYN Protection & DoS Mitigation Logic:** Incoming `SYN` packets are evaluated against `map_session_v4 / v6` using the client tuple/IP. The `until_when_ns` field serves as the single source of truth for both traffic enforcement and record lifecycle.
  * **Permanent Blacklist (`until_when_ns == 0`):** If the tuple exists with `until_when_ns == 0`, the `SYN` packet is unconditionally dropped (`XDP_DROP`).
  * **Timed Blacklist (`until_when_ns > 0`):** 
    * **Active / Unexpired (<i>t</i><sub>current</sub> &lt; <i>t</i><sub>until\_when\_ns</sub>):** The `SYN` packet is dropped (`XDP_DROP`). The WAN Garbage Collector is strictly prohibited from deleting the entry while the timestamp plus the Grace-Timeout (<i>t</i><sub>current</sub> &ge; until\_when\_ns + Grace\_Timeout) remains in the future.
    * **Expired (<i>t</i><sub>current</sub> &ge; until\_when\_ns + Grace\_Timeout):** XDP deletes the record from the map. Once removed, subsequent `SYN` packets matching this tuple pass the check and undergo `XDP_REDIRECT` toward the processing pipeline.
* **Individual Host IPs (`/32` or `/128`) anomalies mitigation (`map_mitigation_v4 / v6`) and Data Center Whitelist:**
  After consulted the Administrative/Data Center Whitelist LPM Trie map (`ip_whitelist_dc_v4 / v6`) to ensure that administrative address are not included, performs: 
  * **Hostile Host Filter:** Direct-access HASH control blocked administratively/cumulatively  (<i>t</i><sub>current</sub> &lt; until\_when\_ns) for a short time (hours/days) until the address is handled by BGP/RTBH layer. CIDR networks are delegated entirely to the BGP/RTBH layer.
  * **Stateless Dynamic Handshake Throttling:** To prevent socket exhaustion on OpenBSD and limit simultaneous or brute-force TCP handshake attacks from single IPs, XDP applies a **Token Bucket / Leaky Bucket** algorithm on the `pending_handshake_count` counter:
    * **Burst Capacity & Ordinary State (`pending_handshake_count < B_MAX`):** Allows an instantaneous burst of concurrent negotiations (e.g., $B_{MAX} = 10 \div 30$) from the same source IP. This prevents *Self-DoS* of legitimate clients behind the same NAT/corporate router following reboots or line failovers. SYN packets are forwarded at line rate (`XDP_REDIRECT`).
    * **Leaky Rate & Fast-Clear:** The handshake counter is refilled at a strict background rate (e.g., 30/minute) to constrain unauthenticated probes. As soon as the **Auth Verifier** (Control Plane) validates the connection and issues an `AUTH_OK` state promotion (`SESSION_GREETING` $\rightarrow$ `SESSION_ACTIVE`), the consumed token is **immediately refunded to the source IP's quota (*Fast-Clear*)**, allowing legitimate users to establish concurrent authenticated sessions without rate-limiting friction.
      * **Penalized State / Depleted Bucket (`pending_handshake_count >= B_MAX`):** Burst reserve exhaustion indicates an abnormal accumulation of incomplete sessions (e.g., SYN Flood, fast probes, or sequential brute-force). Subsequent SYN packets from the same IP are dropped directly at the network adapter level (`XDP_DROP`).
  * **SYN Rate Limiting:** If a client exceeds the threshold (`tokens`) the SYN packet is dropped (`XDP_DROP`). Otherwise, an incremental quota is applied and forwarded to OpenBSD via `XDP_REDIRECT`.

---

<a id="2-tcp-handshake-handling"></a>
## 2. TCP Handshake Recording and Slope Increment (BoxA:LAN)

Upon receiving the SYN-ACK packet issued by OpenBSD (BoxB) to the client:

* **Preemptive Inhibition:** XDP checks that the client IP is not present in `map_ip_trespass` or the tuple in `map_blacklist`.
* **Handshake Initialization:** XDP creates a record in the LRU map `map_handshake_v4 / v6` recording:
  * **Expected Sequence Number:** $Seq_{SYN-ACK} + 1$
  * **TCP Initial Window Size:** Window size declared by OpenBSD.
  * **Creation Timestamp (`created_at_ns`):** Generated via `bpf_ktime_get_ns()` to calculate the handshake timeout (e.g. 3-5 seconds).
  * **IP service port:** IP port where the service is listening.
* **Pending Handshake Counter Increment:** XDP atomically increments (`__sync_fetch_and_add`) the `pending_handshake_count` value and updates `last_syn_ack_ns` in the `map_mitigation_v4 / v6` map for the client IP, triggering dynamic throttling for subsequent SYNs from the same IP.

---

<a id="3-session-greeting"></a>
## 3. Validate First ACK, Pre-Authentication Limbo (`SESSION_GREETING`), and TLS Tarpit

Session management begins on the **BoxA:WAN** interface with handshake validation and continues, in the event of failure or cleanup, with interception of return traffic on the **BoxA:LAN** interface:

1. **Cycle 0 Static Ingress Guard (`.rodata` Destination Check):** Before executing any stateful operation or BPF map lookup (`map_session`, `map_handshake`), XDP performs an immediate, zero-cost Cycle 0 evaluation against read-only constants (`cfg_target_ip`, `cfg_target_port`) loaded into eBPF `.rodata`. Any incoming packet (whether `SYN`, `ACK`, `RST`, `PSH`, or arbitrary non-SYN flood) that does not match the local target destination IP and port is immediately dropped or bypassed (`XDP_DROP` / `XDP_PASS`) directly at the network driver layer. This eliminates BPF map lookup overhead, CPU register allocation, and cache-miss penalty under high-volumetric non-SYN packet floods.

2. **TCP Header Check, Cascade Lookup, and Handshake Promotion (BoxA:WAN):** Before inspecting **`map_handshake_v4 / v6`** and after passing the Cycle 0 `.rodata` destination check, XDP verifies the TCP ACK flag (ensuring SYN is clear). The packet checks **`map_session_v4 / v6`** first to protect active flows.
   * If missing from the table, XDP checks the payload length and if it doesn't contain an empty 0-byte data payload, it is dropped immediately (`XDP_DROP`) without querying **`map_handshake_v4 / v6`**, otherwise if the packet contains an empty 0-byte data payload, **`map_handshake_v4 / v6`** is queried. If the sequence number matches perfectly  $Seq_{SYN-ACK} + 1$:
     * The (IP, Port) tuple is not promoted directly to the Fast-Path, but inserted into the limbo (through the `SESSION_GREETING` status active on both cache lines) **through the creation of a new record into BPF Map `map_session_v4 / v6`** (structured as a Dual Cache Line to separate WAN read data from LAN window changes) with also the greeting timeout: `until_greet_when_ns` = `bpf_ktime_get_ns()` + $T_{timeout}$ and the copy of `seq_expected`,`window_size` and `ip_dstport` already present in **`map_handshake_v4 / v6`** with the involved fields that must meet the checks.
     * The entry is removed from **`map_handshake_v4 / v6`** and the packet is forwarded to the AI Security Gateway via `XDP_REDIRECT`.
   * Implicit Drop: Any non-SYN packet failing all map lookups and prerequisites is dropped instantly (`XDP_DROP`).

3. **In-Window Validation and Rate-Limiting Pre-Auth (BoxA:WAN):** Packets belonging the status `SESSION_GREETING` travel under strict rate-limiting and in-window checking. Simultaneously, the AI Security Gateway queries the native connection via kernel syscalls (`getpeername()` / `.peer_addr()`) to extract the exact `(IP, Port)` tuple guaranteed by the operating system and send it to the corresponding Auth Verifier Daemon before starting the TLS handshake process.

4. **SYN Protection / DoS Mitigation:** As explained at section 1 the existence of the tuple  in **`map_session_v4 /v6`** immediately involve the dropping of any additional or duplicate `SYN` packets coming from the same source IP and port, protecting the OpenBSD operative system from reconnection attempts or SYN-Floods.
   
5. **Hardened Anchor and Existence Probe (`AUTH_CK` / `AUTH_UN`) (BoxA:LAN):**
   * Before processing or attempting to verify any credentials (username/password/mTLS), the Auth Verifier Daemon sends a UDP `AUTH_CK` packet to XDP specifying the tuple extracted from the socket, to ensure that a regular Pre-Authentication (`SESSION_GREETING`) phase is actually in progress for that tuple, confirmed by the presence of the record and the receipt of `AUTH_UN`.
   * **Out-of-Band Communication and Stateless Nature (UDP Only):** The Auth Verifier operates exclusively on an asynchronous UDP channel in completely *stateless* mode. It does not retain session state in memory: once the single verification is complete, it instantly frees all local resources.
   * **Pre-Auth Binding and Replay Protection:** 
     Replay protection and single-use handshake validation are fully offloaded to the User-Space Linear Probe table via Pop-On-Read and kernel-verified `Worker_PID` binding, eliminating the need for in-map state counters:
     * **Tuple Missing or Active (`ENOENT` / `SESSION_ACTIVE`):** If the tuple is absent from `map_session_v4 / v6` or already promoted to `SESSION_ACTIVE`, XDP silently ignores the `AUTH_CK` request (`XDP_DROP`) without emitting an `AUTH_UN` packet.
     * **Valid Handshake State (`SESSION_GREETING`):** If the tuple matches an active `SESSION_GREETING` state (`until_greet_when_ns < bpf_ktime_get_ns()`), XDP records the kernel-verified `Worker_PID` into the eBPF session record and responds via `XDP_TX` with an `AUTH_UN` packet to confirm the staging phase.
     * **Replay Immunity (Pop-On-Read Enforcement):** Even if duplicate `AUTH_CK` or `AUTH_UN` control packets are replayed, state corruption is impossible. The Auth Verifier's atomic Pop-On-Read operation purges the Linear Probe slot upon the first `AUTH_OK` validation. Any subsequent promotion attempt matching the same `Worker_PID` fails instantly in User-Space without affecting active eBPF map states.
   * **Master Privilege Separation & Multi-Tier Blast Radius Isolation (OpenBSD Target Architecture):**
     * **Three-Level Architecture (Tiered Process Hierarchy):**
       * **Level 0 — Master Root Daemon (Privileged Key Custodian):** Holds root privileges, manages the primary process table via `waitpid()`, and is the only component authorized to generate and store TLS private keys in protected anonymous memory (`mmap` with `MAP_ANON | MAP_PRIVATE`, `madvise(MADV_DONTDUMP)`, and `mprotect`). It never manages network sockets or performs direct handshakes.
       * **Level 1 — Per-CPU Secondary Masters (Unprivileged Supervisor):** The Master Root spawns a Secondary Master for each CPU core. Each Secondary Master performs final privilege eviction via `setresuid(_sec_master)`, acting as a local, rootless supervisor to balance loads and manage the lifecycle of Task Workers (Level 2).
       * **Level 2 — Per-Task/Session Workers (1 PID per Instance):** The Secondary Master spawns a dedicated child process for each user session/task. Each Task Worker instantly enforces sandboxing with severely restricted syscalls via `pledge("stdio inet", NULL)` and full filesystem isolation via `unveil(NULL, NULL)`.
     * **In-Kernel Mapping via eBPF and Decoupled Sanitization (Zero-Trust Worker):**
       * **Pre-TLS & AUTH_OK Registration:**
         1. The Task Worker (Level 2) sends the initial tuple of `⟨Source_IP, Port, Worker_PID⟩` to the Auth Verifier (AV).
         2. Once authentication is complete, the AV sends the `AUTH_OK` signal to XDP, including the user's `PseudoUsername_Random`.
         3. XDP stores and updates the association directly in the `map_session` in eBPF (Kernel Space).
       * **Anomaly Management via BPF Query and Cleanup:**
         1. In the event of a crash or anomaly in the Task Worker (Level 2), the Secondary Master (Level 1) intercepts the critical PID via `waitpid()` and immediately forwards it to the service daemon (Auth Verifier Daemon-style).
         2. The service daemon queries the BPF Map of Linux sessions using the PID as a key to extract the `PseudoUsername_Random`. If a match is found, it scans the map and deletes all records associated with that same `PseudoUsername_Random` to instantly invalidate any other active sessions of the same user.
         3. The service daemon simultaneously updates the DB (MFA / Rate-Limit / Ban flags) and generates audit logs.
       * **Precautionary Key Rotation:** If the anomaly involves a memory crash or TLS channel error, the Master Root (Level 0) regenerates and rotates the TLS key in its protected memory for subsequent handshakes, leaving other legitimate sessions active on other PIDs unchanged.
     * **Progressive Implementation:**
       * **Basic Phase (MVP):** Simplified Master1/Master2/Worker model for conformance testing and protocol validation running on a Linux system.
       * **Hardening Phase (Target OpenBSD):** Activation of the 3-level hierarchy with `setresuid()` at Level 1, allocation of 1 PID per task at Level 2, isolated key storage in `mmap`/`mprotect`/`madvise` pages on the Master Root (Level 0), and final sandboxing via `pledge("stdio inet", NULL)` and `unveil(NULL, NULL)`.
   * **Enumeration & Brute-Force Inhibition (Failure to Detect `AUTH_UN` as an Attack Indicator):** If the `AUTH_UN` packet is not received following the `AUTH_CK` probe, the Auth Verifier classifies the event as an **ongoing attack or network anomaly**. The daemon immediately stops all processing without accessing the application database and without storing contexts. The `(IP, Port)` tuple is deterministically discarded at the network level by XDP.
   * *Note on Architectural Maturity:* At the current stage (MVP/Base), attack isolation occurs exclusively at the stateless network and process levels (Zero-DB). Updating the risk status to the Database (with policy persistence and garbage collection) is planned as a future evolution of the infrastructure.

6. **Incomplete TLS Handling / mTLS Failure (BoxA:LAN and TLS Tarpit):**
   * Upon negotiation failure in step 3 (or due to invalid TLS/mTLS), the native OpenBSD stack closes the socket and issues a `TCP RST` (via `SO_LINGER(0)`).
   * XDP intercepts the `TCP RST` on the **BoxA:LAN** interface, extracts the `(IP, Port)` tuple, and performs atomic sanitization:
     1. Deletes the `(IP, Port)` tuple from **`map_session_v4 / v6`** in status `SESSION_GREETING` via `bpf_map_delete_elem()`.
     2. **Only if deletion returns `0` (Success):** Atomically decrement (`__sync_fetch_and_sub`) the `pending_handshake_count` on **`map_pending_handshake`** and apply the silent **`XDP_DROP` of the `TCP RST`** before it can reach the WAN.
   * **Tarpit Effect:** The attacker is stuck waiting for a socket timeout, saturating its own resources, while OpenBSD and Box A have already freed memory and reset the local state without exposing error responses to the outside world.

---

<a id="4-openbsd-architecture"></a>
## 4. OpenBSD Architecture: Isolation, Multi-Tier Hierarchy, and Auth Verification

The architecture of the AI Security Gateway on OpenBSD is built upon strict **Privilege Separation (PrivSep)** principles, attack surface minimization, and deterministic three-tiered resource isolation. The Master Daemon orchestrates the environment and safeguards cryptographic secrets without ever coming into direct contact with untrusted network payload data.

```mermaid
flowchart TD
    L0["<b>LEVEL 0: MASTER ROOT DAEMON (root)</b><br/>Key Custodian / Process Orchestration / Zero Net"]

    AV["<b>Auth Verifier Daemon</b><br/>Database & Auth I/O"]
    SM0["<b>Secondary Master CPU 0</b><br/>Level 1: setresuid"]
    SM1["<b>Secondary Master CPU 1</b><br/>Level 1: setresuid"]

    W1["<b>Worker 1</b><br/>Level 2: 1 PID/Session<br/>pledge / unveil"]
    W2["<b>Worker 2</b><br/>Level 2: 1 PID/Session<br/>pledge / unveil"]
    W3["<b>Worker 3</b><br/>Level 2: 1 PID/Session<br/>pledge / unveil"]
    W4["<b>Worker 4</b><br/>Level 2: 1 PID/Session<br/>pledge / unveil"]

    L0 --> AV
    L0 --> SM0
    L0 --> SM1

    SM0 --> W1
    SM0 --> W2
    SM1 --> W3
    SM1 --> W4
```

### 4.1. Tiered Process Hierarchy

* **Level 0 — Master Root Daemon (Privileged Key Custodian):**
  * Holds `root` privileges, manages the primary process table via `waitpid()`, and acts as the sole component authorized to generate and store TLS private keys.
  * Keys reside in anonymous memory regions allocated via `mmap(2)` with `MAP_ANON | MAP_PRIVATE` flags, protected by `madvise(MADV_DONTDUMP)` (to prevent inclusion in core dumps), with access strictly restricted via `mprotect(2)` (`PROT_READ` exclusively during key rotation/generation, otherwise set to `PROT_NONE`).
  * Never handles network sockets, protocol parsing, or direct TLS handshakes.

* **Level 1 — Per-CPU Secondary Masters (Unprivileged Supervisors):**
  * The Master Root spawns a Secondary Master for each available CPU core, bound using process affinity (**CPU Core-Pinning**).
  * Each Secondary Master permanently drops privileges via `setresuid(_sec_master)` immediately upon initialization.
  * Operates as an unprivileged local supervisor to balance workloads, handling exclusively the creation (`fork`), termination, and supervision via `waitpid()` of child Level 2 processes.

* **Level 2 — Per-Task/Session Workers (1 PID per Instance & Extreme Sandboxing):**
  * Each Secondary Master spawns a dedicated child process for every individual user session or task (1 PID per instance).
  * The process inherits unprivileged status from Level 1 and immediately enforces native OpenBSD sandboxing:
    * **`unveil()`:** Complete filesystem isolation via an immediate `unveil(NULL, NULL)` lockdown, blocking all read/write disk access.
    * **`pledge()`:** Drastic reduction of allowed system calls via `pledge("stdio inet", NULL)`. Any attempt to execute unauthorized syscalls triggers an immediate process termination (`SIGABRT`/`SIGKILL`) by the OpenBSD kernel.

---

### 4.2. In-Kernel eBPF Mapping and Decoupled Remediation (Zero-Trust Worker)

In the event of an anomaly or compromise within a Task Worker (Level 2), the system enforces a passive containment model based on kernel status signals and asynchronous reconciliation:

1. **Pre-TLS & Initial Registration:**
   * The Task Worker (Level 2) transmits the initial tuple `⟨Source_IP, Port, Worker_PID⟩` to the **Auth Verifier (AV)**.
2. **Authentication & Session Update (`AUTH_OK`):**
   * Upon successful authentication, the AV sends the `AUTH_OK` signal to the XDP/eBPF module, including the user's `PseudoUsername_Random`.
   * XDP updates and stores this mapping directly inside the kernel-space eBPF `map_session`.
3. **Anomaly Handling via BPF Query and Cleanup:**
   * In case of a crash or exploit in a Task Worker (Level 2), the Secondary Master (Level 1) intercepts the critical PID via `waitpid()` and forwards it directly to a service daemon (modeled after the Auth Verifier Daemon).
   * The service daemon queries the Linux eBPF session map using the PID as the lookup key to extract the `PseudoUsername_Random`.
   * Upon match, it scans the BPF map and sequentially purges all records associated with that `PseudoUsername_Random`, instantly invalidating any other active sessions belonging to the same user.
   * Simultaneously, the daemon updates the identity database (enforcing MFA flags / Rate-Limiting / Ban) and generates audit logs completely decoupled from the fast-path data plane.
4. **Precautionary Key Rotation (Level 0):**
   * If the anomaly stems from a memory crash or a critical TLS channel fault, the Master Root (Level 0) regenerates and rotates the TLS key inside its protected memory for all subsequent handshakes, leaving active legitimate sessions on other PIDs undisturbed.

---

### 4.3. CPU Core-Pinning, Affinity, and Queue Mapping

* To eliminate context-switching overhead and avoid L1/L2 cache contention, each **Secondary Master (Level 1)** and its child **Task Workers (Level 2)** are bound to a specific CPU core using native kernel affinity primitives.
* Core allocation directly mirrors the Receive Side Scaling mapping on the network interface (**NIC Receive Side Scaling (RSS) Multi-Queue**), ensuring that packets for a given session are consistently processed on the same physical CPU core to preserve cache locality.

---

### 4.4. Progressive Implementation (Development Roadmap)

* **Phase 1 — Functional Architecture (Linux MVP):** Implementation of a simplified Master1/Master2/Worker model to validate network logic, the eBPF/XDP interface, and the authentication protocol within a coordinated Linux environment.
    * **Environment Compatibility (Generic XDP plus Receive Packet Steering (RPS)):** Enforcement of the `XDP_FLAGS_SKB_MODE` (Generic XDP) constant during early-stage testing to ensure seamless execution across virtualized development environments (VMs/containers) without requiring native hardware driver support.

* **Phase 2 — Hardening (Production OpenBSD Target):** Deployment of the 3-tiered hierarchy tailored to OpenBSD's security primitives, ensuring absolute privilege isolation and mitigation against side-channel attacks.
    * **Level 1 (Privilege Dropping):** Execution of `setresuid(_sec_master)` to strip root privileges immediately after binding to low-numbered network ports.
    * **Level 2 (Task Isolation):** Strict allocation of 1 PID per individual task to guarantee process boundaries and faults confinement.
    * **Level 0 (Isolated Key Storage):** Secure memory management for cryptographic material utilizing `mmap(..., MAP_CONCEAL)` to exclude sensitive pages from core dumps, `mprotect` for strict read/write access control, and `minherit(MAP_INHERIT_NONE)` to prevent secret leakage across `fork()` boundaries.
    * **Sandboxing Execution Order:** Final lock-down achieved by calling `unveil(NULL, NULL)` to completely strip file system visibility, followed by `pledge("stdio inet", NULL)` to restrict kernel subsystems. *Note: All memory protections and UID modifications are finalized prior to the pledge call to avoid runtime violations.*

---

### 4.5. TLS Handshake Security Trade-offs and Secret Management

The architecture delegates the entire TLS 1.3 Handshake to the unprivileged worker process of the **AI Security Gateway** (OpenBSD) to maximize I/O performance and eliminate latency overhead associated with asynchronous IPC to the Auth Verifier Daemon.

#### Comprehensive Security Analysis (Trade-offs)
* **Performance Advantage:** Minimal negotiation latency (0-RTT/1-RTT) handled in-memory on dedicated cores (Core N), significantly reducing I/O loop complexity.
* **Past Resilience (Perfect Forward Secrecy):** Thanks to mandatory TLS 1.3 (ECDHE), an event of RAM compromise inside a worker **does not compromise the confidentiality of past sessions**, whose symmetric keys are continuously scrubbed and overwritten via `zeroize`.
* **Accepted Risk (Future Active Compromise):** Extraction of the Server private key from worker RAM would allow an attacker to attempt Man-in-the-Middle (MitM) attacks on **future** connections until certificate revocation or rotation occurs.

#### Active Mitigation Measures
To reduce the window of potential abuse to the absolute theoretical minimum:
1. **Short-Lived Certificates:** Deployment of server certificates with aggressive automated rotation (e.g., 24–48 hours validity).
2. **Mutual TLS (mTLS):** Bidirectional cryptographic authentication; possession of the Server private key alone does not allow an attacker to impersonate an authorized client.
3. **Short-Lived Ephemeral mTLS:** Instead of relying on long-lived credentials, clients are issued short-lived ephemeral certificates (e.g., valid for 1 to 12 hours) dynamically provisioned via automated PKI toolchains (such as SPIFFE/SPIRE, HashiCorp Vault, or ACME). This eliminates the overhead of manual CRL/OCSP revocation; if an anomaly is detected, the Identity Authority simply denies certificate renewal, revoking access automatically upon expiration.
4. **Public Key Pinning (Anti-Hijack Defense):** The client application hardcodes the expected public key/fingerprint of the gateway. Even if an attacker hijacks BGP/DNS routes or misuses a compromised Public CA to issue a valid domain certificate, the client immediately drops the handshake because the pinned gateway key does not match.
5. **Restrictive Sandboxing (`pledge` / `unveil` + `zeroize`):** Total inhibition of process execution (`execve`) and filesystem dumps, combined with active `ZeroizeOnDrop` memory scrubbing for ephemeral session keys.

---

<a id="5-fast-path"></a>
## 5. Synchronous Fast-Path Promotion (`map_session`) via `AUTH_CK` / `AUTH_UN` / `AUTH_OK` Cycle

Promoting a session to the high-performance state is contingent upon cryptographic/application-layer validation and the completion of a bidirectional handshake cycle. At Ingress (**Cycle 0**), all incoming network traffic is strictly validated against read-only `.rodata` constants (`cfg_target_ip`, `cfg_target_port`) before executing any BPF map lookups. All network traffic that does **not** match active records in **`map_session_v4 / v6`** or pass early TCP handshake validation is immediately dropped (`XDP_DROP`), preserving CPU cache lines and preventing lookup overhead during volumetric non-SYN traffic floods.

The atomic promotion cycle progresses through three sequential phases:

1. **Existence Probe & Worker Binding (`AUTH_CK`):**
   Upon receiving an authentication request via local IPC from a worker process, the Auth Verifier (AV) Daemon holding the `(Client_IP, Client_Port)` tuple queries the kernel via `getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)` on the Unix Domain Socket Stream (UDSS) descriptor. This extracts the kernel-verified `Worker_PID`, completely bypassing self-reported credentials. The AV then transmits an `AUTH_CK` UDP packet containing `<Client_IP, Client_Port, Worker_PID>` over the dedicated control LAN to **BoxA:LAN** to query and bind the L4 connection state.
2. **Hardware Confirmation and Pre-Auth Validation (`AUTH_UN` via `XDP_TX`):** 
   * XDP intercepts `AUTH_CK` on the LAN side and verifies the tuple's presence in **`map_session_v4 / v6`** with status `SESSION_GREETING` and `until_greet_when_ns < bpf_ktime_get_ns()`.
   * If present, XDP records the `Worker_PID` into the eBPF session record and instantly responds to the Auth Verifier via `XDP_TX` with an `AUTH_UN` UDP packet.
   * **Pre-Auth Staging (Linear Probe Allocation):** Upon receiving `AUTH_UN`, the AV records the kernel-verified `Worker_PID` into an ultra-compact Linear Probe table.
   * **Negative Outcome:** If the tuple does not exist in eBPF (e.g., connection absent or already expired), XDP does not emit `AUTH_UN`. The Auth Verifier marks the credentials as invalid regardless, halts processing without wasting CPU cycles, and logs the anomaly.
3. **Final Fast-Path Promotion (`AUTH_OK`):** 
   Following an `AUTH_UN` confirmation, completion of the TLS/mTLS handshake, and subsequent L7 credential validation, the worker issues a second IPC containing only the application credentials. The Auth Verifier executes an atomic Pop-On-Read lookup on the Linear Probe using the kernel-verified `Worker_PID`:
   * **Pop-On-Read Validation:** The Auth Verifier extracts and immediately purges the slot matching `Worker_PID`. If the slot is empty execution terminates immediately.
   * **Token Transformation (0 $\rightarrow$ Linear Probe data offset `OID`):** Upon successful database validation, the Auth Verifier saves the client's logging information including the non-secret Username Identifier (where `UID` is 32-bit integer), and transmits an `AUTH_OK` UDP packet containing `<Client_IP, Client_Port, SID, UID, Worker_PID>` (where `SID` stands for a random Session Identifier generated by the Auth Verifier) to **BoxA:LAN**, returning the `SID` to the worker as well.
   * **Silent Interception:** XDP intercepts the `AUTH_OK` packet and silently consumes it (`XDP_DROP`).
   * **Atomic Promotion (`SESSION_ACTIVE`):** On Cache-Line 1, the `SESSION_GREETING` status is promoted to Fast-Path (`SESSION_GREETING` $\rightarrow$ `SESSION_ACTIVE`). On the WAN side, while XDP is in `SESSION_GREETING` on Cache-Line 0, receiving a valid TCP ACK triggers a lookup for `SESSION_ACTIVE` on Cache-Line 1 to promote the status on Cache-Line 0.
   * **SYN Protection / DoS Mitigation (BoxA:WAN):** The presence of an unexpired tuple in `map_session_v4 / v6` enforces immediate SYN-Flood protection at the WAN interface. Any incoming `SYN` matching an active block (`until_when_ns == 0` or `t_current < t_until_when_ns`) is dropped unconditionally (`XDP_DROP`) before state allocation or resource consumption can occur.
   * **Established Session Interception:** Any ongoing session traffic (including `ACK`, `PSH`, or `FIN` in either direction) matching an unexpired `until_when_ns` timestamp is dropped instantly at Layer 0 (`XDP_DROP`), cutting off active streams without processing payload or updating session state.
   * **Counter Update:** XDP atomically decrements (`__sync_fetch_and_sub`) the `pending_handshake_count` metric on **`map_pending_handshake`**.
   * **Line-Rate Forwarding:** From this moment forward, session traffic travels at line-rate on the Fast-Path WAN $\rightarrow$ LAN pipeline, protected by TCP window consistency checks.

---

### 5.1. State Ownership, Memory Isolation, and Linear Probe Architecture

To uphold strict process isolation and guarantee zero memory leak in User-Space, the management of the staging state relies on the Single Owner model and OS-level process mechanics:

1. **Single Owner Principle & Secure UDSS Coordination:**
   * **AV Private Memory Ownership:** The `LinearProbe` structure resides exclusively within the private virtual address space of the Auth Verifier (AV) daemon. There is no shared memory (`mmap`), entirely eliminating multi-process synchronization overhead and avoiding the operational constraints associated with `minherit(2)`.
   * **Worker Isolation:** Worker processes run in complete isolation with zero visibility into or access to the state tables.
   * **Lifecycle Notification via UDSS:** The Master process monitors worker lifecycles via `SIGCHLD` and `waitpid()`. Upon detecting a terminated worker, the Master transmits the corresponding process identifier to the AV over a secure **Unix Domain Socket Stream (UDSS)**.
   * **Kernel-Enforced Trust (`getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)`):** The AV verifies every incoming teardown command at the kernel level using `getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)`, ensuring that the peer PID strictly matches the authorized Master process before executing any state modification.

2. **Ultra-Compact Slot Layout (64-bit):** Each slot in the Linear Probe table occupies exactly 8 bytes (64 bits): `<Worker_PID: i32, OID: u32>`.

3. **Array Sizing and Load Factor ($\alpha \le 0.5$):**
   To guarantee true $O(1)$ lookup and deletion without collision clustering, the table is pre-allocated at launch:
   * **Table Size = $2 \times \text{MAX\_WORKERS}$**
   * **For 10,000 concurrent workers, the table requires only 160 KB, residing continuously inside CPU L2/L3 cache lines.**

4. **Deterministic $O(1)$ Garbage Collection & Worker Crash Cleanup:**
   If a worker process crashes or is terminated abruptly (e.g., via OpenBSD `pledge` sandboxing violation) during the authentication staging phase:
   * **The OpenBSD kernel delivers a `SIGCHLD` signal to the Master process.**
   * **The Master invokes `waitpid()` to retrieve the `dead_pid`.**
   * **The Master forwards the `dead_pid` to the AV over the secure UDSS channel.**
   * **The AV authenticates the Master via `getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)`, retrieves the associated client connection tuple (`Client_IP, Client_Port`) linked to the `dead_pid` from its private `LinearProbe`, and atomically purges the slot.**
   * **Proactive State Invalidation:** The AV immediately transmits a teardown notification to Box A to invalidate the unpromoted `SESSION_GREETING` entry instantly. 
   * **Graceful Fallback:** If the teardown notification is dropped, Box A's entry decays naturally upon expiration of `until_greet_when_ns` (while transport-level failures are independently intercepted via the TCP RST Tarpit mechanism defined in Section 3).

---

### 5.2. Fast-Path Specifications, UDP-Driven Teardown, and Race Condition Mitigation

* **Rate-Limiting Exemption for Authenticated Clients:** Clients present in `map_session` travel at full line-rate without undergoing frequency checks or token counting, ensuring maximum throughput.
* **In-Window Validation on XDP (RFC 793):** Every incoming data/ACK packet must comply with the TCP window acceptability rule:

$$SEG.SEQ \ge \text{Expected} \quad \text{AND} \quad SEG.SEQ < \text{Expected} + \text{Window\_Size}$$

  Packets falling outside this range are dropped at ingress (`XDP_DROP`), protecting OpenBSD from out-of-window ACK Flood attacks.
* **Resilience to Blind Sequence Attacks:** If an attacker sends packets with randomized sequence numbers spoofing an active client, XDP drops them on the first CPU cycle. The client's entry in `map_session` **remains unaltered and unpurged**, safeguarding legitimate connections from forced disconnections.
* **Resilience to Slowloris Attacks and Sandbox Isolation:** 
  * **TLS Failure Tarpit (AI Security Gateway):** If the TLS/mTLS negotiation fails prior to authentication, the AI Security Gateway closes the socket by issuing a `TCP RST`. XDP on **BoxA:LAN** intercepts the `TCP RST`, purges the session from `map_session_v4 / v6`, decrements `pending_handshake_count`, and due to the `SESSION_GREETING` status, executes a **silent `XDP_DROP` of the `TCP RST`** toward the peer. The attacker remains stalled waiting for a timeout (Tarpit), while OpenBSD and Box A have already cleared their local state.
  * **Auth Failure & Sandbox Defense (Auth Verifier Daemon):** If the TLS handshake succeeds but L7 authentication fails, teardown is delegated to the **Auth Verifier Daemon**. It sends a `TEARDOWN` UDP packet over the LAN network to **BoxA:LAN** to promote (if necessary) the tuple into `map_blacklist_v4 / v6` and clear the BPF state. The UDP packet is strictly for internal control plane use (never forwarded to the WAN by XDP), rendering any tampering attempt by a compromised worker futile.
* **Timestamp Optimization (1Hz Throttling):** To eliminate unnecessary memory I/O on high-throughput flows, XDP updates the `last_seen_ns` field of a session only if at least 1 second has elapsed since the previous update.
* **LAN-Side Window Updates:** Response packets sent from OpenBSD back to the client update the TCP window size (`window_size`) inside the second cache line of the session structure without invalidating the cache line used by the WAN Fast-Path.
* **Selective Handling and Bidirectional Synchronization of Closure (`RST`/`FIN`):**
  * **Unauthenticated Sessions (`map_session_v4 / v6` with `SESSION_GREETING`):** XDP intercepts `RST` packets generated by OpenBSD and drops them (`XDP_DROP`). The termination of an unvalidated session is managed via a *silent-drop* model, ensuring complete Gateway stealth and preventing information leakage during perimeter scans.
  * **Authenticated Sessions (`map_session_v4 / v6` with valid `SESSION_ACTIVE`):**
    * **Immediate Termination via `RST`:** Receiving an `RST` packet (from LAN or WAN) triggers immediate forwarding (`XDP_REDIRECT`) to inform the remote peer, alongside an instantaneous atomic removal of the entry from the BPF map (`bpf_map_delete_elem`), freeing resources immediately.
    * **Phased `FIN` Termination (`SESSION_CLOSING`):** Upon the passage of the first `FIN` packet (from either direction, LAN or WAN), the session state on that specific Cache Line transitions from `SESSION_ACTIVE` to `SESSION_CLOSING`.
      * **Instant Purge on ACK (RFC 793/9293 Compliance):** The simultaneous presence of `SESSION_CLOSING` on both Cache Lines attests to the completion of the bidirectional 4-way teardown handshake in full compliance with TCP standards. This authorizes either XDP pipeline/process (LAN or WAN) to instantly purge the session from the BPF map (`bpf_map_delete_elem`) upon receiving the subsequent `ACK` packet.
      * **Garbage Collector Fallback:** Should teardown fail to complete with the final ACK (e.g., due to packet loss), even a single-sided `SESSION_CLOSING` state enables the Garbage Collector to reclaim the session and its blacklist entry upon the expiration of a reduced *Grace-Timeout* (2–5s).

---

### 5.3. Sanctions and Immediate Termination (`TEARDOWN`)

Upon receiving a `TEARDOWN` UDP packet (credential failure, L7 anomalies, or policy enforcement):
1. XDP extracts the target tuple `(Client_IP, Client_Port)` from the control payload.
2. It performs an atomic lookup/update on **`map_session_v4 / v6`** to transition the session state to blacklisted by setting `until_when_ns` (**`map_ip_trespass`** if the host is a repeat offender or `t_current + t_duration_ns` for timed eviction).
3. **Atomic State & Counter Management (Single Source of Truth):**
   * **If session is active/pending:** XDP updates `until_when_ns` to enforce immediate bidirectional dropping (`XDP_DROP`). If the session was still in the handshake phase, it atomically decrements `pending_handshake_count` on **`map_pending_handshake`**.
   * **If entry is already blacklisted or absent:** If `until_when_ns` is already active or the entry was previously cleaned up, XDP aborts execution without modifying global counters, mathematically eliminating any risk of a *double-decrement*.
4. XDP executes a silent **`XDP_DROP`** on the `TEARDOWN` UDP packet.

---

<a id="6-map-list"></a>
## 6. BPF Map Matrix (Box A)

| Map / Table | BPF Type | Architecture & Operational Purpose | Eviction & Lifecycle |
| :--- | :--- | :--- | :--- |
| **`map_handshake`** | `BPF_MAP_TYPE_LRU_HASH` | Temporary TCP completion tracking (SYN-ACK $\rightarrow$ ACK). | Fast expiration (3–5s) or cleanup via garbage collector. |
| **`map_session`** | `BPF_MAP_TYPE_HASH` | Unified session & dynamic blacklist table using until_when_ns enforcement. | Updated on AUTH_OK/TEARDOWN; cleared by user-space GC, expired until_when_ns, or inline cleanup. |
| **`map_net_whitelist_dc`** | `BPF_MAP_TYPE_LPM_TRIE` | Data center network address and CIDR map. | Updated via User Space program. |
| **`map_mitigation`** | `BPF_MAP_TYPE_LRU_HASH` | `Client_IP` → `struct mitigation_value` | Unified IP tracking for transient trespass escalation, token-bucket SYN rate-limiting, and pending handshakes. Enforces dynamic local bans to bridge traffic until upstream RTBH propagation takes effect. |
| **`map_cpu_syn_stats`** | `BPF_MAP_TYPE_PERCPU_ARRAY` | `u32 (Index)` → `struct syn_stats` | Low-latency per-CPU array providing instant local metrics for volumetric SYN DDoS drop at Cycle 0 without cross-CPU lock contention or cache invalidation. |

---

### 6.1. Session Map Memory Layout & Optimization (`map_session_v4 / v6`)
* **Cache Line 1 Hot-Path Alignment:** The session entry structure packs critical validation metadata into the first 64-byte boundary to guarantee single-line CPU cache fetch during XDP execution.
* **Explicit Destination Port Tracking (`ip_dstport`):** Stores the targeted destination port alongside the TCP `window_size`. This binds the staging state strictly to the intended destination service, preventing cross-port hijacking or unauthorized session inheritance across local endpoints.
* **Multi-Attribute Staging Verification:** During packet processing, the fast-path matches the 5-tuple, `ip_dstport`, and `window_size` in unison before considering any state transition valid.

---

<a id="7-penalities-management"></a>
## 7. Timestamp Semantics, L7 Penalty Management, and Dynamic Population

The architecture decouples timer management depending on the execution context and the application layer involved:

---

### 7.1. Time Field Semantics (`_ns`)
* **`created_at_ns` (`map_handshake`):** Absolute timestamp marking when OpenBSD issued the SYN-ACK packet. Used to enforce the handshake completion TTL (e.g., 3–5 seconds).
* **`last_seen_ns` (`map_session`):** Timestamp of the last valid packet transmitted on the fast path by the authenticated client (updated at a maximum throttling rate of 1Hz). Determines the hard idle timeout and termination grace period.
* **`until_when_ns` (`map_session_v4 / v6` and `map_mitigation_v4 / v6`):** Absolute future timestamp defining the active drop window. Every packet from the associated IP/tuple is dropped until <i>t</i><sub>current</sub> &gt; `until\_when\_ns`.

---

### 7.2. Immediate L7 Penalties and Atomic Purging via UDP Teardown
When the AI Security Gateway detects a Layer 7 infraction (e.g., protocol violation, malicious payload, or application exploit):
1. The application layer dispatches a local UDP Teardown message containing the client tuple and penalty duration ($T_{\text{infraction}}$).
2. XDP intercepts the local teardown packet and purges the corresponding entry from `map_handshake` (if present).
3. XDP checks `map_net_whitelist_dc_v4/v6`. If the client IP is not whitelisted, XDP sets the tuple's `until_when_ns` inside `map_session_v4 / v6`:

<div align="center">

\$`\mathrm{until\_when\_ns} = \mathrm{bpf\_ktime\_get\_ns}() + t_{\text{infraction}}`\$

</div>

4. XDP drops the local control packet (`XDP_DROP`). The duration $T_{\text{infraction}}$ is dynamically set based on the L7 anomaly score.

---

### 7.3. Recidivism Logic and Cumulative Population (`map_mitigation_v4 / v6`)
The `until_when_ns` field in `map_mitigation_v4 / v6` is updated and managed by the **User-Space Control Daemon**:
1. **Event Inspection:** The daemon continuously reads active session penalties (\$`\mathrm{until\_when\_ns} > 0`\$) across `map_session_v4 / v6` to track infraction frequency and concurrency per source host.
2. **Cumulative Penalty Calculation:** When an IP accumulates multiple L3/L4 or L7 infractions within the observation window, the daemon calculates a progressive ban:
  
<div align="center">

$$t_{\text{trespass}} = \left( \sum_{i=1}^{k} \mathrm{infraction\_i} \right) \times \text{Factor}_{\text{recidiva}}$$

</div>

4. **Escalation to Mitigation Map:** If $t_{\text{trespass}}$ crosses the recidivism threshold, the daemon writes the host IP (`/32` or `/128`) into `map_mitigation_v4 / v6` with an extended expiration timestamp (`until_when_ns` spanning hours or days). This blocks subsequent TCP handshakes before traffic reaches the OpenBSD network stack.

---

<a id="8-connection-closing"></a>
## 8. L7 UDP Teardown, In-Kernel TCP Lifecycle (RFC 793/9293), and User-Space Garbage Collector

Session memory cleanup and life-cycle management on BoxA are governed by a decoupled three-tiered protection mechanism:

1. **Active Teardown via Internal UDP (L7 Penalty and Contextual Flush):** 
   When the AI Security Gateway application on OpenBSD detects a Layer 7 infraction or requests the immediate termination of a client, it transmits a control UDP packet to **BoxA:LAN** containing the session tuple and penalty duration ($t_{infraction}$). In the case of an IP-Level Teardown, it also sends an out-of-band notification to the Datacenter to insert the IP into RTBH. After ensuring the IP is not present in `map_net_whitelist_dc_v4 / v6`, the XDP program intercepts the message and performs an atomic cleanup:
   * **Session-Level Teardown (Targeted Tuple Flush):**
     * Deletes the entry from `map_handshake_v4 / v6` (if a tuple is still present).
     * Populates the penalty in `map_session_v4 / v6` by calculating the future expiration timestamp (`until_when_ns`).
     * Drops the command packet (`XDP_DROP`) to prevent it from traversing the Linux network stack.
   * **IP-Level Teardown (Immediate Trespass & Multi-Session Flush):**
      * Populates `until_when_ns` directly inside `map_mitigation_v4 / v6` with an extended penalty duration ($t_{trespass}$), bypassing user-space escalation cycles for immediate threat containment.
      * Purges all active session entries associated with the client IP across `map_session_v4 / v6` and clears any pending records in `map_handshake_v4 / v6` (if a tuple is still present).
     * Drops the command packet (`XDP_DROP`) to prevent it from traversing the Linux network stack.

2. **In-Kernel TCP Teardown & State-Machine (`SESSION_CLOSING`):** 
   In compliance with RFC 793/9293, authenticated session closures are handled in real time directly on the XDP Fast-Path:
   * **Direct Forwarding (`RST`):** Incoming `RST` packets trigger immediate forwarding (`XDP_REDIRECT`) and instantaneous atomic deletion of the session from the BPF map (`bpf_map_delete_elem`).
   * **Phased `FIN` Closure:** Upon encountering the first `FIN` packet, the session state transitions to `SESSION_CLOSING`. Once the matching `FIN` from the opposite direction and the final confirming ACK pass through, XDP instantly purges the session from `map_session` and its corresponding entry in `map_blacklist` (if set with `until_when_ns == 0`), eliminating LAN UDP messaging overhead entirely.
   
3. **User-Space Garbage Collector (Linux Daemon on BoxA):** 
   A user-space daemon periodically scans and inspects the eBPF maps via the `bpf()` system call as a failsafe mechanism to handle abnormal disconnects, edge-case timeouts, and session map hygiene:
   * **In `map_handshake_v4 / v6`:** Removes pending handshake sessions whose creation time (`created_at_ns`) exceeds the completion TTL (3–5 seconds).
   * **In `map_session_v4 / v6` (Incomplete Teardowns & RFC Fallback):**
     * **Limbo Rules (`SESSION_GREETING`):** Purges pending authentication records whose timestamp exceeds the predefined session threshold plus the Garbage Collector Grace-Timeout (60–120 seconds + 5–10 seconds Grace-Timeout).
     * **`SESSION_CLOSING`:** Intervenes if a `FIN` teardown remains stuck without receiving the final `ACK` (e.g., due to packet loss), cleaning up the session and its transient drop rule upon expiration of a reduced Grace-Timeout (2–5 seconds). It also purges orphaned sessions exceeding the idle hard timeout based on `last_seen_ns`.
     * **Active / Expired State Rules:** Cleans up session entries based on their operational context:
       * **Active Session Shields (`until_when_ns == 0`):** Retained indefinitely for the active duration of the connection; cleaned up exclusively upon TCP session termination (`FIN`/`RST`), or `last_seen_ns` hard timeout expiration.
     * **Punitive / Hard Bans (`0 < until\_when\_ns < UINT64\_MAX`):** Removes temporary session penalties only after their expiration timestamp (`until_when_ns`) has completely elapsed plus the required Grace-Timeout (<i>t</i><sub>current</sub> &ge; until\_when\_ns + Grace\_Timeout).
   * **In `map_mitigation_v4 / v6` (Zero GC Overhead):** 
     * **No active GC deletion sweeps.** Memory reclamation and host eviction are handled entirely in-kernel via the `BPF_MAP_TYPE_LRU_HASH` native replacement policy when capacity is reached. Expired bans (<i>t</i><sub>current</sub> &gt; until\_when\_ns) auto-pass in XDP fast path without requiring user-space map mutations.

---

<a id="appendix-a-linux-environments"></a>
## Appendix A: Scalable Architecture for Target Linux Environments (eBPF/XDP & NUMA)

While OpenBSD serves as the primary deployment target for native isolation via `pledge`/`unveil`, the alternative variant for Linux environments is designed to maximize throughput on high-density multi-socket systems by leveraging NUMA separation between packet handling and AI inference.

```mermaid
flowchart TD
    subgraph NUMA_0["NUMA NODE 0: Network & Fast-Path"]
        NIC["NIC PCIe"] --> XDP["XDP / eBPF Driver"]
    end

    subgraph NUMA_1["NUMA NODE 1: Compute & AI Engine"]
        GK["Gatekeeper Process"]
        AI["AI Inferer Engine"]
    end

    XDP <-->|RingBuffer / BPF Maps| GK
    XDP <-->|RingBuffer / BPF Maps| AI
```

1. **NUMA Topological Separation (Cache Thrashing Prevention):**
   * **NUMA Node 0 (Network Fast-Path):** Dedicated exclusively to the Network Interface Card (PCIe NIC), hardware RSS queues, and XDP/eBPF program execution. Keeps session tables warm inside L1/L2/L3 caches of CPU cores reserved strictly for network I/O.
   * **NUMA Node 1 (Compute & AI Logic):** Reserved for heavy payload processing handled by the **AI Inferer Engine** and **Gatekeeper** components. Cross-socket physical isolation prevents L3 cache invalidation caused by loading ML models onto network-dedicated cores.
   * **NUMA-Aware Map Allocation:** To prevent cross-socket latency, all pinned eBPF maps must be explicitly instantiated within NUMA Node 0 memory banks. The AI Inferer Engine on Node 1 interacts with these maps via standard cross-socket links, preserving the sub-microsecond determinism of the Node 0 network fast-path.
   * **Programmatic NUMA Enforcement:** To guarantee that pinned eBPF maps are physically instantiated within NUMA Node 0 memory banks, the C++ user-space orchestrator leverages native kernel APIs. It enforces strict memory and thread affinity by utilizing the `BPF_F_NUMA_NODE` flag via `libbpf` during map initialization, combined with `libnuma` (`numa_sched_setaffinity`) to bind the loader daemon to Node 0 CPU cores. This eliminates external runtime orchestration dependencies (such as `numactl`) and guarantees that high-frequency network interactions completely bypass cross-socket Inter-Connect traversal.

2. **In-Kernel Packet Steering & Hardware IRQ Alignment (`SO_ATTACH_REUSEPORT_EBPF`):**
   * **In-Kernel Connection Steering:** Once incoming traffic from OpenBSD is processed through the standard Linux network stack on the dedicated fiber interface, socket selection utilizes an eBPF program attached via `SO_ATTACH_REUSEPORT_EBPF` (using the `BPF_PROG_TYPE_SK_REUSEPORT` infrastructure). This allows the kernel to steer incoming `SYN` packets directly to the localized worker thread of the **Gatekeeper**, bypassing traditional user-space connection locks.
   * **Cross-NUMA Map Interoperability:** In the event that user-space programs residing on a different NUMA node need to interact with kernel-level states, the system leverages pinned eBPF maps to bridge the topological boundary. To achieve sub-microsecond retrieval efficiency, the in-kernel steering program calls the `bpf_get_numa_node_id()` helper to dynamically select local socket lookup tables (`BPF_MAP_TYPE_REUSEPORT_SOCKARRAY`) relative to the executing CPU core, while cross-node user-space threads safely query the shared pinned maps over the standard interconnect.
   * **Hardware IRQ Affinity Optimization:** To maximize throughput on the non-XDP fiber interface, hardware Interrupt Requests (IRQs) are explicitly bound to the specific NUMA node managing the target application layer. By configuring `/proc/irq/{IRQ}/smp_affinity_list`, the hardware network descriptor ring processing matches the exact CPU cores where the **Gatekeeper** threads reside. This prevents expensive context switches and inter-socket Inter-Connect thrashing during heavy packet ingestion.
   * **AI Compute Execution Constraints:** To mirror the network isolation plane, the heavy compute workload handled by the **AI Inferer Engine** must be strictly confined to **NUMA Node 1** hardware blocks. When initializing the inference engine (e.g., executing the `mistralrs` binary), the runtime environment enforces total isolation from the network processing cores via `numactl`:
     ```bash
     numactl --membind=1 --cpunodebind=1 ./mistralrs --port 8080 --model-id /path/to/model
     ```
     This execution constraint guarantees that the high-density matrix multiplications and large language model (LLM) weights reside entirely within Node 1 RAM banks, ensuring that compute spikes never induce hardware memory bus contention or cache pollution on the Node 0 network gateway.

3. **Process Hardening and Defense-in-Depth:**
   * **Total Capability Dropping:** Because Linux Capabilities do not constitute an isolated security boundary against kernel exploits, Gatekeeper and Inferer processes drop their entire capability sets immediately after initial port binding and eBPF map attachment.
   * **Seccomp-BPF Filtering (Flexible / Progressive):** Syscall filtering via `seccomp-bpf` is designed with modularity in mind. During development or integration phases, the filter can operate in *Audit* mode (`SECCOMP_RET_LOG`) to log necessary syscalls without interrupting execution, or be managed via dynamic profiles using `libseccomp` to easily accommodate runtime changes.
   * **`PR_SET_NO_NEW_PRIVS`:** Enforces the `prctl` directive to prevent child or executed binaries from re-acquiring privileges or elevated capabilities.

4. **High-Performance Communication (`BPF_MAP_TYPE_RINGBUF`):**
   * Event and metric exchanges between kernel space (XDP) and user-space components (Gatekeeper/Inferer) leverage **BPF Ring Buffers**, offering lockless shared memory, reduced memory overhead, and guaranteed FIFO ordering for telemetry events.

---

<a id="appendix-b-architectural-evolution"></a>
## Appendix B: Architectural Evolution & Design Decisions (From Shared Memory to Single Owner UDSS)

This appendix documents the chronological evolution and trade-offs considered during the design of the AISE state management and authentication architecture, highlighting the rationale behind the final production design.

1. **The Multi-Process Shared Memory Exploration (`mmap` + `minherit`):** Initially, the architecture evaluated a multi-process shared-memory model to manage the `LinearProbe` structure:
   * **Mechanism:** The Master process allocated the shared memory region via `mmap(..., MAP_SHARED | MAP_ANON, -1, 0)`, passing access to the Auth Verifier (AV). 
   * **Security Hardening via OpenBSD:** To protect the memory from worker processes, the design leveraged OpenBSD’s `minherit(ptr, size, MAP_INHERIT_NONE)` to strip inheritance for subsequently spawned processes.

2. **Limitations and Architectural Pivot (`MAP_INHERIT_NONE` Constraints):** While `minherit(2)` offered a clever kernel-level isolation mechanism, deep architectural analysis revealed a fatal flaw:
   * **Compromised Master Operations:** Applying `MAP_INHERIT_NONE` would have fundamentally compromised or restricted memory access for subsequent operations and process management required by the Master itself, making a clean shared-memory coordination model unfeasible.
   * **Persistent Synchronization Overhead:** Even ignoring inheritance constraints, retaining shared memory would still require complex multi-process synchronization primitives, atomic locks, and race-condition handling between the Master and the AV.

3. **Phase 2: The Final Single Owner + UDSS Model (Production Architecture):** To achieve absolute simplicity, eliminate multi-process synchronization overhead, and enforce strict privilege separation, the architecture matured into its final form:
   * **Single Owner Principle:** The `LinearProbe` resides entirely and exclusively within the private virtual memory space of the Auth Verifier (AV) daemon. There is zero shared memory.
   * **Unix Domain Socket Stream (UDSS) for IPC:** State teardown notifications and lifecycle events are communicated from the Master to the AV via a secure local `SOCK_STREAM` Unix Domain Socket.
   * **Kernel-Enforced Trust (`getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)`):** Rather than relying on self-reported identifiers, the AV leverages OpenBSD's `getsockopt(..., SOL_SOCKET, SO_PEERCRED, ...)` to query the kernel upon every incoming UDSS connection, validating that the peer PID strictly matches the authorized Master process.

**Conclusion:** This transition successfully decoupled the processes, eliminated shared-memory concurrency bugs, avoided the operational traps of `minherit`, and leveraged OpenBSD's native kernel primitives to establish a robust, highly secure authentication pipeline.

---

<a id="9-final-considerations-on-architectural-resilience"></a>
## 9. Final Considerations on Architectural Resilience

* **Minimal Hardware Overhead:** Eliminating BPF maps for RTBH (delegated directly to the system FIB) and compacting IPv4 keys to 6 bytes maximizes data density and hit ratios across CPU L1/L2 caches.
* **Complete OpenBSD Isolation:** Enforcing blacklist and trespass drops during both the incoming `SYN` phase on WAN and the returning `SYN-ACK` phase on LAN prevents TCP stack saturation on OpenBSD.
* **Decoupled and Stateless Authentication (Blind Verification):** 
  The Auth Verifier Daemon manages user-space authentication independently in a fully stateless manner. If the `AUTH_CK` UDP probe fails to receive the `AUTH_UN` hardware confirmation from XDP (i.e., non-existent or purged tuple in `map_session_v4 / v6`), the daemon triggers an immediate failure without hitting the database or consuming CPU cycles. No process restarts or memory rotations are required for single authentication failures, as stream cleanup occurs directly at the hardware/eBPF layer:
  * **Incomplete TLS Shutdown:** Handled silently by the **TLS Tarpit** mechanism via `XDP_DROP` of the `TCP RST` induced by `SO_LINGER(0)`.
  * **Explicit Promotion or Penalty:** Synchronized with XDP via control UDP packets intercepted and consumed at Cycle 0, keeping BPF maps clean and immune to internal injection.
* **Targeted DoS and Hijacking Resistance:** Exempting successfully authenticated flows from aggressive rate-limiting checks—combined with strict TCP window validation (RFC 793)—guarantees maximum throughput for legitimate clients while ensuring complete immunity to de-authentication attempts via spoofed garbage packets.
* **Peripheral Routing and Whitelist Integrity Guarantee:**
  * **PF Offload & Flooding Prevention:** Scuttling non-whitelisted or unexpected traffic at Cycle 0 on Box A prevents packet floods from reaching OpenBSD's Packet Filter (PF) state table and network stack, preserving CPU and memory resources on Box B.
  * **Cross-Port Isolation:** Even if a packet matches a valid active source tuple, an altered destination port invalidates the fast-path check, making remote bypass of the Whitelist mathematically impossible.

---

<a id="standards-references-and-bibliography"></a>
## Standards References and Bibliography

* **IETF RFC 793** - *Transmission Control Protocol*: Core standard for Sequence Number validation (TCP Window Validation). Link: [https://datatracker.ietf.org/doc/rfc793/](https://datatracker.ietf.org/doc/rfc793/)
* **IETF RFC 5961** - *Improving TCP's Robustness to Blind In-Window Attacks*: Specifications on native TCP kernel defenses against spoofed RST/DATA packets. Link: [https://datatracker.ietf.org/doc/rfc5961/](https://datatracker.ietf.org/doc/rfc5961/)
* **IETF RFC 7323** - *TCP Extensions for High Performance*: Mathematical comparison algorithms for sequence numbers subject to modulo $2^{32}$ wraparound. Link: [https://datatracker.ietf.org/doc/rfc7323/](https://datatracker.ietf.org/doc/rfc7323/)
* **OpenBSD PF Manual (pf.conf)**: Documentation on OpenBSD network stack behavior regarding kernel-space packet processing and filtering. Link: [https://man.openbsd.org/pf.conf.5](https://man.openbsd.org/pf.conf.5)

---

<a id="licensing-and-commercial-terms"></a>
## Licensing & Commercial Terms

Copyright (c) 2026 Marco Giuseppe Spiga (<workwheat09@gmail.com>).

### 1. Architectural Specification & Documentation
The conceptual architecture, threat models, network flows, and design specifications in this repository are licensed under the **[Creative Commons Attribution-NonCommercial 4.0 International License (CC BY-NC 4.0)](https://creativecommons.org/licenses/by-nc/4.0/)**.

* **Educational & Personal Use:** Completely free to study, share, and adapt for non-commercial research with proper attribution to the author.
* **Non-Commercial Restriction:** May not be used for commercial product implementations, paid services, or proprietary deployments without explicit authorization.

### 2. Source Code & Reference Implementations
All software components, eBPF/XDP drivers (Restricted C), OpenBSD integration scripts, and user-space control daemons (C++/Rust) are licensed under the **[GNU General Public License v3.0 (GPLv3)](https://www.gnu.org/licenses/gpl-3.0.html)**.

* **Open-Source Reciprocity:** Any party modifying or building upon this software must keep their derivative works fully open-source under GPLv3.

### Commercial Licensing & Consulting Inquiries
For commercial licensing, enterprise deployment rights, proprietary integrations, or consulting opportunities, please contact the author directly:

* **Author:** Marco Giuseppe Spiga
* **Email:** [workwheat09@gmail.com](mailto:workwheat09@gmail.com)

---

*Extended security modeling, technical documentation formatting, and diagram layout refined in collaboration with **Gemini** (Google AI Systems).*
