---
title: Lab Environment
---

# Lab Environment

Where every lab's data came from and what it ran on. I'm explicit about this because a detection is only as credible as the data it was tested against.

---

## Data Sources by Lab

| Lab | Data | Where it came from | Analyzed in | Real or simulated |
| :--- | :--- | :--- | :--- | :--- |
| [01 Process Auditing](../investigations/lab-01-windows-process.md) | Windows Security log (4688) | My workstation, `DESKTOP-2UVTUII`, with process auditing enabled | Event Viewer | Real, benign baseline |
| [02 Network Traffic](../investigations/lab-02-network-traffic.md) | PCAP (`http.cap`) | Public Wireshark sample capture | Wireshark | Real capture, public sample |
| [03 LSASS Dumping](../investigations/lab-03-splunk-lsass.md) | Sysmon XML, 7,974 events | Splunk Attack Range telemetry: two domain controllers attacked with Atomic Red Team T1003.001 | Splunk Enterprise (SPL) | Real attack telemetry |
| [04 Phishing](../investigations/lab-04-phishing-analysis.md) | Email headers and bodies | TryHackMe Phishing Analysis module samples | Manual header analysis, CyberChef | Real phishing samples, training set |
| [05 Brute Force](../investigations/lab-05-sentinel-bruteforce.md) | Windows Security log (4625) and a hand-built dataset | My workstation, plus a `datatable` I wrote | Azure Data Explorer (KQL), Event Viewer | Logic tested on simulated data, plus one real local test |
| [06 IOC Enrichment](../investigations/lab-06-python-enrichment.md) | Indicators from Labs 03 to 05, plus two controls | VirusTotal and AbuseIPDB APIs | Python | Live API results; unit tests use fake responses |
| [07 AD Brute Force](../investigations/lab-07-ad-bruteforce.md) | Windows Security log (4625, 4624) | Windows Server 2022 domain controller I built in VirtualBox (`lab.local`) | PowerShell, Event Viewer | Real domain telemetry, full attack chain |
| [08 Kerberoasting](../investigations/lab-08-kerberoasting.md) | Windows Security log (4769) | Same `lab.local` domain controller | PowerShell, Event Viewer | Real domain telemetry, RC4 ticket requests |
| [09 Compromised IAM Key](../investigations/lab-09-aws-iam-compromise.md) | AWS CloudTrail (management + S3 data events) | My own AWS account (`us-east-2`) | AWS CLI in CloudShell, `jq` | Real cloud telemetry, full breach chain |
| [10 Automated IR](../investigations/lab-10-aws-automated-ir.md) | AWS CloudTrail → EventBridge events | My own AWS account (`us-east-2`) | EventBridge, Lambda (Python), CloudWatch Logs | Real auto-containment pipeline |
| [11 AI Workload](../investigations/lab-11-aws-llm-security.md) | CloudWatch Logs (prompts and responses) | My own AWS account (`us-east-2`) | CloudWatch filters, metric filter, alarm | Real AWS logging and alarm; **simulated** model |

Raw evidence for Labs 02 and 03, and the Lab 06 report, is in the repo's [`evidence/`](https://github.com/DesiKick/soc-analyst-portfolio/tree/main/evidence) folder.

---

## How the Data Flows

| Stage | Labs 01 and 05 | Lab 02 | Lab 03 | Lab 04 |
| :--- | :--- | :--- | :--- | :--- |
| **Source** | My workstation | Public PCAP | Attack Range domain controllers | TryHackMe samples |
| **Data** | Windows Security log | Network packets | Sysmon (raw XML) | Email headers and bodies |
| **Analyzed in** | Event Viewer, Azure Data Explorer (KQL) | Wireshark | Splunk, with `rex` field extraction | Header analysis, CyberChef |
| **Output** | Write-up and detection rule | Write-up and detection logic | Write-up and validated detection | Write-up and IOC block list |

Detection rules from the labs are saved in the repo's [`detections/`](https://github.com/DesiKick/soc-analyst-portfolio/tree/main/detections) folder.

---

## Logging I Turn On First

These settings decide what an investigation can see. On any new Windows host I check them first:

| Setting | Why |
| :--- | :--- |
| Audit Process Creation (Success) | Produces Event ID 4688 for every new process |
| Include command line in process creation events | Without it, 4688 shows `powershell.exe` but not what it ran |
| Audit Logon (Success and Failure) | Produces 4624 and 4625 for brute force and lateral movement work |
| PowerShell Script Block Logging | Produces Event ID 4104 with the deobfuscated script content |
| Sysmon with a community config | Adds hashes, network connections (3), process access (10), file creation (11), and DNS (22) |

---

## Where This Is Going

Labs 07 and 08 ran on a single domain controller on one PC, so the attacker and the target were the same machine. My [Enterprise Home Lab](../home-lab/index.md) fixes that with separate network zones, a dedicated attacker laptop, and network monitoring between them.
