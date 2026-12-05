# Linux, Security Tools and Reconnaissance

Coursework on Linux fundamentals, reconnaissance and security tools.

> **Status:** lab results are to be added after the exercises are run.

## Objectives
- Linux files, permissions, users, groups and processes
- Passive and active reconnaissance, DNS and network enumeration
- Nmap, Wireshark, Burp Suite and OWASP ZAP
- A controlled reconnaissance lab with documented findings

## Scope and ethics
All testing is limited to virtual machines I own, on an isolated host-only or internal network.

## Lab setup
| Item | Details |
|---|---|
| Hypervisor | _to fill_ |
| Analysis VM | _to fill_ |
| Target VM | _to fill_ |
| Network mode | _to fill_ |
| IP range in scope | _to fill_ |

## Exercises

Replace `TARGET_IP` and `SUBNET` with your lab values.

### 1. Linux basics
```bash
pwd; ls -la; id; groups; ps aux | head
touch demo.txt; chmod 640 demo.txt; ls -l demo.txt
```
**Output and observations:** _to fill_

### 2. Passive reconnaissance
Uses the reserved documentation domain `example.com`.
```bash
whois example.com
dig example.com NS
```
**Output and observations:** _to fill_

### 3. Host and service discovery
```bash
nmap -sn SUBNET
nmap -sV -oN nmap-results.txt TARGET_IP
```
**Output and observations:** _to fill_

### 4. Traffic analysis (Wireshark)
Capture on the lab interface while scanning. Try the filters `tcp`, `dns` and `http`.

**Observations:** _to fill_

### 5. Web inspection (Burp Suite or OWASP ZAP)
Browse the target web application through the proxy and review requests and responses.

**Observations:** _to fill_

## Findings
| # | Finding | Evidence | Risk | Recommendation |
|---|---|---|---|---|
| 1 | _to fill_ | | | |

## Conclusion
_to fill_
