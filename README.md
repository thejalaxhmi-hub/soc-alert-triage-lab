# 🛡️ SOC Alert Triage Lab

> **Documented SOC workflows, Linux log analysis, Wireshark packet analysis & incident response procedures**

![SOC](https://img.shields.io/badge/SOC-Operations-1679A7?style=flat)
![Linux](https://img.shields.io/badge/Linux-Log_Analysis-FCC624?style=flat&logo=linux&logoColor=black)
![Wireshark](https://img.shields.io/badge/Wireshark-Packet_Analysis-1679A7?style=flat&logo=wireshark&logoColor=white)
![Kali](https://img.shields.io/badge/Kali_Linux-557C94?style=flat&logo=kalilinux&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active-1D9E75?style=flat)
![Certified](https://img.shields.io/badge/Offenso-Certified_SOC_Analyst-E2532A?style=flat)

---

## 📌 Overview

A practical, documented reference lab built from hands-on training at **Offenso Hacker Academy** (Oct 2025 – Jan 2026) as part of the **Offenso Certified SOC Analyst** programme. This repository captures real SOC workflows, Linux-based threat detection techniques, network packet analysis procedures, and structured incident response playbooks.

This is not a theoretical exercise — every workflow, command, and procedure here was practised in **live Linux-based SOC lab environments** under real alert scenarios.

> 💼 Intended as both a personal reference and a portfolio demonstration of SOC analyst competency for security operations roles.

---

## 🎯 What This Lab Covers

| Area | Topics |
|---|---|
| 🔔 Alert Triage | Alert classification, prioritisation, false positive identification |
| 🐧 Linux Log Analysis | `/var/log` analysis, `grep`, `awk`, `journalctl`, `syslog` |
| 🌐 Network Analysis | Wireshark filters, PCAP inspection, Nmap scanning, anomaly detection |
| 🚨 Incident Response | Detection → containment → eradication → recovery → documentation |
| 🔧 Tools | Wireshark · Nmap · Metasploit · Kali Linux · SIEM concepts |

---

## 📁 Repository Structure

```
soc-alert-triage-lab/
│
├── 01-alert-triage/
│   ├── alert-classification-guide.md     # How to classify & prioritise alerts
│   ├── false-positive-checklist.md       # Common false positive patterns
│   └── triage-decision-flowchart.md      # Step-by-step triage decision tree
│
├── 02-linux-log-analysis/
│   ├── log-locations-reference.md        # Key log files & what they contain
│   ├── grep-awk-commands.md              # Essential log parsing commands
│   ├── auth-log-analysis.md             # Detecting brute force & privilege escalation
│   ├── syslog-patterns.md               # Suspicious syslog entries & meanings
│   └── sample-logs/                     # Anonymised sample log extracts
│
├── 03-wireshark-packet-analysis/
│   ├── display-filters-reference.md      # Wireshark filter cheatsheet
│   ├── suspicious-traffic-patterns.md    # What anomalous traffic looks like
│   ├── protocol-analysis-notes.md        # TCP · UDP · DNS · HTTP/S · ICMP
│   └── pcap-analysis-workflow.md         # Step-by-step PCAP investigation
│
├── 04-nmap-scanning/
│   ├── nmap-command-reference.md         # Common Nmap scan types
│   ├── scan-output-interpretation.md     # Reading & acting on Nmap results
│   └── vulnerability-assessment-notes.md
│
├── 05-incident-response/
│   ├── ir-playbook-template.md           # Full IR cycle template
│   ├── detection-phase.md               # Identifying the incident
│   ├── containment-phase.md             # Isolating affected systems
│   ├── eradication-recovery.md          # Removing threat & restoring
│   ├── post-incident-documentation.md   # Writing the incident report
│   └── sample-reports/                  # Anonymised sample IR reports
│
├── 06-tools-reference/
│   ├── kali-linux-tools.md              # SOC-relevant Kali tools overview
│   ├── metasploit-lab-notes.md          # Vulnerability assessment exercises
│   └── siem-concepts.md                # SIEM architecture & alert logic
│
└── README.md
```

---

## 🔔 Section 1 — Alert Triage

### Alert Severity Classification

```
CRITICAL  ── Active breach, data exfiltration, ransomware detected
    │
HIGH      ── Confirmed malicious activity, privilege escalation, C2 traffic
    │
MEDIUM    ── Suspicious behaviour, policy violation, anomalous login
    │
LOW       ── Informational, known scanner, expected automation noise
    │
FALSE POS ── Benign trigger — document & tune detection rule
```

### Triage Decision Workflow

```
Alert Received
      │
      ▼
Is the source IP known malicious?  ──YES──▶  Escalate immediately (HIGH/CRITICAL)
      │ NO
      ▼
Is activity outside business hours?  ──YES──▶  Flag for investigation (MEDIUM+)
      │ NO
      ▼
Does it match known false positive patterns?  ──YES──▶  Document & close
      │ NO
      ▼
Is there lateral movement or data access?  ──YES──▶  Escalate (CRITICAL)
      │ NO
      ▼
Assign LOW/MEDIUM, investigate further, document findings
```

### Key Triage Questions

1. What triggered the alert? (rule name, signature, threshold)
2. What is the affected asset? (IP, hostname, user account)
3. Is this isolated or part of a pattern?
4. Has this source or behaviour been seen before?
5. What is the potential business impact?

---

## 🐧 Section 2 — Linux Log Analysis

### Critical Log File Locations

| Log File | Location | Contains |
|---|---|---|
| Authentication | `/var/log/auth.log` | SSH logins, sudo usage, failed auths |
| System messages | `/var/log/syslog` | General system events |
| Kernel messages | `/var/log/kern.log` | Kernel-level events, hardware |
| Application logs | `/var/log/<app>/` | App-specific errors and events |
| Login records | `/var/log/wtmp` | All login/logout history |
| Failed logins | `/var/log/btmp` | Failed login attempts |
| Journal | `journalctl` | Systemd unified journal |

### Essential Log Analysis Commands

```bash
# View last 100 lines of auth log live
tail -f -n 100 /var/log/auth.log

# Find all failed SSH login attempts
grep "Failed password" /var/log/auth.log

# Count failed logins per IP (brute force detection)
grep "Failed password" /var/log/auth.log | awk '{print $11}' | sort | uniq -c | sort -rn

# Find successful logins after multiple failures (compromise indicator)
grep "Accepted password" /var/log/auth.log

# Check for privilege escalation attempts
grep "sudo" /var/log/auth.log | grep -v "session opened"

# Find all unique IPs that attempted login
grep "Invalid user" /var/log/auth.log | awk '{print $10}' | sort -u

# View systemd journal for a specific service
journalctl -u ssh --since "1 hour ago"

# Search syslog for critical errors in last 24h
journalctl --since "24 hours ago" -p err
```

### Suspicious Patterns to Watch

```
⚠ Multiple failed logins from same IP      → Brute force attack
⚠ Login at unusual hours (2AM–5AM)         → Account compromise
⚠ New user created unexpectedly            → Backdoor creation
⚠ sudo access by non-admin user            → Privilege escalation
⚠ crontab modification in auth log         → Persistence mechanism
⚠ SSH login from foreign country           → Credential theft
⚠ /etc/passwd or /etc/shadow accessed      → Credential dumping
```

---

## 🌐 Section 3 — Wireshark Packet Analysis

### Essential Display Filters

```wireshark
# Filter by IP address
ip.addr == 192.168.1.100

# Filter traffic between two hosts
ip.src == 10.0.0.5 && ip.dst == 10.0.0.1

# Show only HTTP traffic
http

# Show DNS queries only
dns

# Detect port scans (many SYN, no SYN-ACK)
tcp.flags.syn == 1 && tcp.flags.ack == 0

# Find failed TCP connections (RST flag)
tcp.flags.reset == 1

# Filter by port number
tcp.port == 4444

# Show ICMP (ping) traffic
icmp

# Detect large data transfers (potential exfiltration)
tcp.len > 1000

# Show HTTP POST requests only (credential submission)
http.request.method == "POST"

# Filter suspicious DNS (long subdomains — DNS tunnelling)
dns.qry.name contains "."
```

### PCAP Investigation Workflow

```
Step 1 → Open PCAP in Wireshark
Step 2 → Statistics > Conversations — identify top talkers
Step 3 → Statistics > Protocol Hierarchy — see traffic breakdown
Step 4 → Apply ip.addr filter for suspicious hosts
Step 5 → Follow TCP Stream on flagged connections
Step 6 → Export HTTP objects if web traffic present
Step 7 → Check DNS queries for suspicious domains
Step 8 → Document findings with timestamps & packet numbers
```

### Suspicious Traffic Indicators

```
🔴 SYN flood with no completions          → Port scan / DoS
🔴 Beaconing (regular interval requests)  → C2 communication
🔴 Large outbound data to unknown IP      → Data exfiltration
🔴 DNS requests to random subdomains      → DNS tunnelling
🔴 Traffic on non-standard ports          → Covert channel
🔴 Cleartext credentials in HTTP/FTP      → Credential exposure
🔴 ICMP packets with large payloads       → ICMP tunnelling
```

---

## 🚨 Section 4 — Incident Response Playbook

### The IR Cycle

```
┌─────────────────────────────────────────────────────┐
│                                                     │
│   PREPARATION → DETECTION → CONTAINMENT             │
│        ↑                          │                 │
│        │                          ▼                 │
│   LESSONS ←── RECOVERY ←── ERADICATION             │
│   LEARNED                                           │
│                                                     │
└─────────────────────────────────────────────────────┘
```

### Phase 1 — Detection & Identification

```
□ Receive and acknowledge alert
□ Confirm the alert is not a false positive
□ Identify affected system(s) — IP, hostname, user
□ Determine alert severity (CRITICAL / HIGH / MEDIUM / LOW)
□ Log initial timestamp and detection method
□ Notify relevant team / escalate if HIGH or CRITICAL
□ Begin incident ticket / documentation
```

### Phase 2 — Containment

```
□ Isolate affected system from network (if warranted)
□ Disable compromised user account
□ Block malicious IP at firewall / WAF
□ Preserve volatile data — RAM dump, running processes, netstat
□ Do NOT power off (preserves forensic evidence in memory)
□ Capture system state: ps aux | netstat -anp | who
□ Document every action with timestamp
```

### Phase 3 — Eradication

```
□ Identify root cause — how did the attacker get in?
□ Remove malicious files, scripts, or backdoors
□ Patch exploited vulnerability
□ Reset all compromised credentials
□ Scan system with updated AV / EDR
□ Review and harden firewall rules
```

### Phase 4 — Recovery

```
□ Restore system from clean backup (if corrupted)
□ Re-enable services and accounts carefully
□ Monitor system closely for 24–72 hours post-recovery
□ Verify system integrity — file hashes, config checks
□ Confirm business operations restored
```

### Phase 5 — Post-Incident Documentation

```
□ Write full incident report (see template below)
□ Record timeline from detection to resolution
□ Document IOCs (Indicators of Compromise)
□ Update detection rules to prevent recurrence
□ Conduct lessons-learned review
□ Archive report with case ID and timestamps
```

### Incident Report Template

```
═══════════════════════════════════════════
INCIDENT REPORT
═══════════════════════════════════════════
Case ID        : IR-2025-001
Date Detected  : YYYY-MM-DD HH:MM UTC
Severity       : HIGH / MEDIUM / LOW / CRITICAL
Analyst        : Thejalakshmi AK
Status         : Resolved / Under Investigation
───────────────────────────────────────────
SUMMARY
Brief description of what occurred.

AFFECTED SYSTEMS
- Hostname / IP:
- User Account:
- Service:

TIMELINE
HH:MM  Alert triggered by [rule/tool]
HH:MM  Analyst began investigation
HH:MM  Containment action taken
HH:MM  Incident resolved

INDICATORS OF COMPROMISE (IOCs)
- Malicious IP:
- File hash (MD5/SHA256):
- Malicious domain:

ROOT CAUSE
How the incident occurred.

ACTIONS TAKEN
What was done to contain and resolve.

RECOMMENDATIONS
How to prevent recurrence.
═══════════════════════════════════════════
```

---

## 🔧 Tools Reference

| Tool | Use in SOC |
|---|---|
| Wireshark | Packet capture & deep protocol inspection |
| Nmap | Network discovery & port scanning |
| Metasploit | Vulnerability assessment in lab environments |
| Kali Linux | SOC analysis & security testing platform |
| `grep` / `awk` / `sed` | Linux log parsing & pattern extraction |
| `journalctl` | Systemd log investigation |
| `netstat` / `ss` | Active connection monitoring |
| `ps aux` | Running process inspection |
| `find` / `locate` | File system forensics |

---

## 🎓 Training & Certification

**Offenso Certified SOC Analyst**
Offenso Hacker Academy · Oct 2025 – Jan 2026

Topics covered:
- SOC fundamentals & blue team operations
- Security lab machine exercises
- Network analysis & threat detection
- Alert triage & incident response workflows
- Linux-based SOC environment operations

---

## 🔍 Forensics Connection

SOC operations and digital forensics share the same investigative mindset:

- **Evidence preservation** — contain without destroying volatile data
- **Chain of custody** — every action timestamped and documented
- **Pattern recognition** — correlating log events across systems
- **Root cause analysis** — tracing back to the initial compromise point
- **Reproducible reporting** — findings documented for legal or HR use

Skills demonstrated: `SOC operations` · `Linux administration` · `network forensics` · `incident documentation` · `threat detection`

---

## 👩‍💻 Author

**Thejalakshmi AK**
Cyber Forensics Graduate | SOC Analyst Trainee | Kerala, India

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0077B5?style=flat&logo=linkedin)](https://linkedin.com/in/theja-lakshmi-1b4447362)
[![Email](https://img.shields.io/badge/Email-Contact-D14836?style=flat&logo=gmail&logoColor=white)](mailto:thejalaxhmi@gmail.com)
[![GitHub](https://img.shields.io/badge/GitHub-thejalakshmi-181717?style=flat&logo=github)](https://github.com/thejalakshmi)

---

## 📄 License

This repository is open source under the [MIT License](LICENSE).

> ⚠️ All log samples, IP addresses, and incident reports in this repo are anonymised or synthetic. No real organisational data is included.

---

<p align="center">Built with 🛡️ blue team dedication · Kerala, India</p>
