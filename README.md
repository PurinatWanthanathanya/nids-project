🌐 **Languages:** [English](README.md) | [ภาษาไทย](README.th.md)

# 🛡️ Rule-Based Network Intrusion Detection System (NIDS)

A real-time Network Intrusion Detection System built with **Python (Scapy)** on a **Multi-threaded Double-Queue Pipeline** architecture. Detection rules are mapped to the **MITRE ATT&CK Framework**, backed by **SQLite (WAL Mode)**, real-time **Telegram Bot API** alerting, and a **Secured Flask SOC Dashboard**.

> **Disclaimer:** This project is developed strictly for educational purposes and security engineering research within an isolated network environment (VirtualBox Host-Only Lab).

---

## 1. System Demo & Screenshots

### Secured Flask SOC Dashboard (Real-time Alert Monitoring)
![Secured Flask SOC Dashboard - Live Detections](docs/dashboard-sniffed.png)

### Live Attack Simulation & Empirical Benchmark (Kali Linux vs. Ubuntu Sensor)
![Live Attack Simulation](docs/live_benchmark.jpg)

<details>
<summary>🔍 View Initial Baseline Dashboard State</summary>
<br>

![Secured Flask SOC Dashboard Baseline](docs/dashboard.png)
</details>

---

## 2. System Architecture (Double-Queue Pipeline)

Designed using a 3-thread Producer–Consumer pattern to mitigate Python GIL bottlenecks and prevent database writes or HTTP alert requests from blocking live packet capture:

```text
[Network Interface (BPF: "tcp or arp", store=False)]
        │
        ▼
[1. Sniffer Thread] ──(put_nowait)──► [PacketQueue (maxsize=2000 + Drop Counter)]
                                                │
                                                ▼
[2. Analyzer Thread] ◄──(config.yaml)── [Logical Clock (pkt.time) & Bounded RAM State]
        │
        └──(put_nowait)──► [EventQueue (maxsize=500)]
                                    │
                                    ▼
[3. Worker Thread] ──► (1) Write-First to SQLite (WAL Mode: data/nids_events.db)
                   ──► (2) Cooldown Filter: Key = (src_ip, attack_type)
                   ──► (3) Telegram Bot API Alert (Timeout = 5.0s)

[Secured Flask Dashboard] ◄──(Concurrent Read via WAL)── [SQLite Database]
```

---

## 3. MITRE ATT&CK Mapping & Detection Rules

| Attack Technique | MITRE ATT&CK ID | Detection Mechanism |
| :--- | :--- | :--- |
| **TCP SYN Port Scan** | `T1046` (Network Service Discovery) | Tracks unique destination ports from TCP SYN packets (without ACK) per source IP within a 5s sliding window; triggers when exceeding 15 ports. |
| **TCP SYN Flood** | `T1499.001` (OS Exhaustion Flood) | Monitors unacknowledged SYN ratio (`unacked_ratio >= 0.8`) at both per-source IP (`>= 50 SYNs/s`) and per-destination aggregate (`>= 100 SYNs/s`) levels to detect `hping3 --rand-source`. |
| **ARP Cache Poisoning** | `T1557.002` (ARP Cache Poisoning) | Validates ARP Reply packets (`op=2`) against a static `trusted_hosts` whitelist and a dynamically learned IP-to-MAC baseline; alerts immediately on MAC address mismatch. |

---

## 4. Empirical Lab Benchmark Results

Evaluated in an isolated VirtualBox Host-Only Lab (`192.168.56.0/24`):
* **Attacker VM:** Kali Linux (`192.168.56.103`, 2 vCPU, 2 GB RAM) executing `benchmark_lab.py` for benign traffic baselines and 20 live attack runs per technique.
* **Target & Sensor VM:** Ubuntu Server (`192.168.56.102`, 2 vCPU, 2 GB RAM, Interface `enp0s3`).

| Metric / Attack Type | MITRE ID | Detection Rate (20 Runs) | Avg Detection Latency | False Positives (Benign Session) |
| :--- | :--- | :---: | :---: | :---: |
| **Benign Traffic Baseline** (`ping`, normal SYN) | N/A | N/A | N/A | `0 alerts` (10.4s session) |
| **TCP SYN Port Scan** (`nmap -sS -p 1-25`) | `T1046` | **20 / 20 (100%)** | `2.164 s` | `0` |
| **TCP SYN Flood** (120 SYNs burst) | `T1499.001` | **20 / 20 (100%)** | `0.099 s` | `0` |
| **ARP Cache Poisoning** (Spoofed ARP Reply) | `T1557.002` | **20 / 20 (100%)** | `0.056 s` | `0` |

---

## 5. Security Hardening & Engineering Highlights

* **Deterministic Logical Clock (`pkt.time`):** Evaluates sliding windows using packet timestamps directly, enabling 100% deterministic automated PCAP replay regression testing via `pytest` in CI.
* **Bounded In-Memory State Protection:** Enforces `max_state_entries: 10000` with periodic eviction every 10 seconds to defend the NIDS against memory exhaustion attacks (e.g., `--rand-source` floods).
* **Container Least Privilege:** Runs in Docker using `cap_add: [NET_RAW, NET_ADMIN]` instead of `privileged: true`.
* **Authenticated SOC Dashboard:** Protected by HTTP Basic Auth verified via `werkzeug.security` password hashing with `debug=False`.
* **Automated DevSecOps Pipeline (CI/CD):** Integrates SAST (`Bandit`), regression testing (`Pytest`), container vulnerability scanning (`Trivy`), and automated publishing to GHCR.

---

## 6. DevSecOps CI/CD Pipeline (`.github/workflows/CICD.yml`)

Automated end-to-end GitHub Actions workflow ensuring code quality and container security before deployment:

```mermaid
flowchart LR
    Push["Git Push / PR<br/>(main / master)"] --> CI["1. CI Stage<br/>(Test & SAST)"]
    
    subgraph Stage1["1. Continuous Integration (CI)"]
        SAST["SAST Scan<br/>(Bandit -r src/ -ll)"]
        PCAP["Synthetic PCAP Tests<br/>(Pytest 6/6 Passed)"]
    end

    CI --> SAST
    CI --> PCAP

    PCAP --> Gate{"Push to main?"}
    Gate -->|Yes| CD["2. CD Stage<br/>(Delivery to GHCR)"]
    Gate -->|"No (PR)"| Done["Complete (PR Check Passed)"]

    subgraph Stage2["2. Continuous Delivery (CD)"]
        DockerBuild["Docker Build<br/>(ghcr.io/repo:latest)"]
        Trivy["Container Scan<br/>(Trivy CRITICAL/HIGH)"]
        GHCR["Push to Registry<br/>(GitHub Container Registry)"]
        
        DockerBuild --> Trivy --> GHCR
    end

    CD --> DockerBuild
```

### Pipeline Stages
#### 1. Continuous Integration (`ci-test-and-sast`)
   * **Trigger:** Runs on every `push` or `pull_request` to `main` or `master`.
   * **SAST (`Bandit`):** 
      * Executes `bandit -r src/ -ll` to detect security issues (e.g., insecure hashes, hardcoded secrets, unsanitized calls).
   * **Synthetic PCAP Regression Testing:** 
    * Generates 5 synthetic PCAP scenarios via `scripts/generate_pcaps.py` 
     * runs `pytest -v` to verify all 3 detection rules and memory ceiling protections.

#### 2. Continuous Delivery (`cd-build-and-publish`)
   * **Trigger:** Runs automatically upon merge/push to `main` or `master` (only after CI passes 100%).
   * **Automated Container Build:** 
    * Builds Docker images for the NIDS sensor and SOC dashboard.
   * **Container Vulnerability Scanning (`Trivy`):** 
    * Scans OS packages and application dependencies, failing the pipeline on `CRITICAL` or `HIGH` vulnerabilities.
   * **Registry Delivery (GHCR):** 
    * Authenticates via `secrets.GITHUB_TOKEN` and pushes hardened images to GitHub Container Registry (`ghcr.io`).

---

## 7. Known Limitations & Threat Model Assumptions

1. **Low-and-Slow Port Scans:** Heavily throttled scans (e.g., `nmap -T0` or `-T1` exceeding `window_sec: 5`) can evade the current sliding-window threshold.
2. **ARP Learning Phase Assumption:** Assumes the network is free of ARP spoofing during the initial `learning_duration_sec` window (mitigated by defining static `trusted_hosts` for gateways and critical assets in `config.yaml`).
3. **User-Space Packet Capture Ceiling:** Because Scapy operates in Python user-space, it is suited for small-to-medium networks or prototyping. Multi-gigabit environments require kernel/eBPF or C/C++ engines (e.g., Suricata, Zeek).

---

## 8. Quick Start

### Run Unit & PCAP Regression Tests
```bash
pip install -r requirements.txt
python scripts/generate_pcaps.py
pytest -v
```

### Run Live Sensor & Secured Dashboard
```bash
# 1. Start Secured Dashboard (Accessible at http://<SENSOR_IP>:5000)
python3 src/dashboard.py --host 0.0.0.0 --port 5000

# 2. Start Live Packet Sniffer (Requires root / NET_RAW capability)
sudo ./venv/bin/python3 src/sniffer.py --iface enp0s3
```

### Run with Docker Compose (Linux Host)
```bash
docker compose up --build -d
```

---

## 9. Full Documentation Guides

* 📖 **[Lab Setup & Deployment Guide](docs/setup.md)**: Step-by-step instructions for VM networking, virtual environments, root privileges, and Kali Linux benchmark execution.
* 🧠 **[Understanding Code & Architecture](docs/understanding%20code.md)**: Deep dive into detection algorithms, double-queue pipeline mechanics, memory management, and configuration files.