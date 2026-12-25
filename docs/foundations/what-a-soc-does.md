---
title: What a SOC Analyst Does
---

# What a SOC Analyst Does

This page explains my job in plain English, for anyone reading this portfolio, technical or not.

---

## The Short Version

A **Security Operations Center (SOC)** is the team that watches over a company's computers, networks, and accounts around the clock, looking for signs of an attack.

Think of a large office building. It has cameras in every hallway, badge readers on every door, and alarms on the windows. Someone has to sit in the security room, watch those feeds, and decide which alarms are real. **A SOC analyst is that person for the company's digital building.**

Every day, security tools generate alerts: "someone failed to log in 40 times," "a program tried to read passwords from memory," "an employee clicked a link in a suspicious email." Most alerts turn out to be harmless. My job is to quickly and correctly separate the real attacks from the noise, stop the real ones before they cause damage, and make the alarms smarter so they cry wolf less often.

---

## How an Alert Becomes a Decision

<div class="flow">
  <div><strong>1. Detect</strong><span>A tool raises an alert</span></div>
  <div><strong>2. Triage</strong><span>Is it real? How serious?</span></div>
  <div><strong>3. Investigate</strong><span>What happened, to whom, and how?</span></div>
  <div><strong>4. Respond</strong><span>Contain, remove, recover, report</span></div>
  <div><strong>5. Improve</strong><span>Tune the rule, close the gap</span></div>
</div>

1. **Detect.** A security tool spots something matching a known pattern of attack and raises an alert.
2. **Triage.** I decide quickly whether it is real and how urgent it is. Many alerts are closed here as harmless, with a written reason.
3. **Investigate.** For anything that might be real, I pull the logs, follow the trail, and reconstruct exactly what happened, in order.
4. **Respond.** If it is an attack, I contain it: disable the stolen account, isolate the infected computer, block the attacker's address. Serious cases are escalated to the incident response team.
5. **Improve.** Every alert teaches something. If the alarm was wrong, I fix the rule. If an attack slipped through, I write a new rule so it gets caught next time.

My method for steps 2 to 4 is written out in [How I Triage an Alert](triage-method.md).

---

## The Tools, Explained Simply

| Tool | What it is | Building analogy | What I use |
| :--- | :--- | :--- | :--- |
| **SIEM** (Security Information and Event Management) | A central search engine that collects logs from every computer, server, and app | The security room where every camera feed is recorded and searchable | Splunk at work; Splunk and Azure Data Explorer in my labs |
| **EDR** (Endpoint Detection and Response) | Software on each computer that watches what programs do, and can isolate a machine | A guard stationed in every office | CrowdStrike Falcon |
| **SOAR** (Security Orchestration, Automation and Response) | Automation that handles repetitive steps, like looking up a suspicious address | A checklist robot that does the routine paperwork | Splunk SOAR, Python |
| **Email security gateway** | Filters incoming email for phishing and malware | The mailroom that screens packages | Mimecast, used at RTCS |
| **Threat intelligence** | Shared knowledge about known bad addresses, files, and attacker techniques | A list of known troublemakers shared between buildings | VirusTotal, MITRE ATT&CK |

---

## Who Does What in a SOC

| Role | Focus | In the building analogy |
| :--- | :--- | :--- |
| **Tier 1 analyst** | Watches the alert queue, triages, closes harmless alerts, escalates real ones | Watches the camera feeds |
| **Tier 2 analyst** | Deep investigations, builds timelines, leads containment | Investigates the break-in |
| **Tier 3 / threat hunter** | Proactively searches for attackers no alert has caught yet | Walks the halls looking for anything off |
| **Detection engineer** | Writes and tunes the rules that create alerts | Decides where cameras and alarms go |
| **Incident responder** | Takes over confirmed, serious incidents end to end | The emergency response team |

My work spans triage, investigation, and detection engineering.

---

## My Day to Day

This is what my incident response work at RTCS client sites involved (2021 to 2025).

| Activity | What it involves | Tools |
| :--- | :--- | :--- |
| **Incident ownership** | Taking an incident from first alert to closure: scoping how far it spread, containing it, and halting ransomware | CrowdStrike Falcon (EDR, NG-SIEM), SentinelOne |
| **Threat hunting** | Fleet-wide IOC scans and hunting queries to find every affected machine, not just the one that alerted | CQL, KQL |
| **Phishing and identity** | Tracing malicious link clicks, revoking hijacked sessions and MFA factors, and purging the campaign from every mailbox | Mimecast, Okta |
| **Forensics** | Imaging disks without altering evidence and collecting host, network, and cloud logs to rebuild the attack timeline | FTK, AWS, Azure, GCP, Wiz |
| **Detection tuning** | Hardening EDR policies after an incident so real attacks stand out and harmless activity stops firing alarms | CrowdStrike Falcon, SentinelOne |
| **Recovery** | Rebuilding systems clean, patching, hardening, and restoring backups, then confirming they are safe before going back into production | Hyper-V, backups, RMM |

Since 2025 I've extended this into cloud incident response and automation: rebuilding AWS breaches from CloudTrail and building SOAR-style pipelines that contain a stolen key without waiting for an analyst ([Lab 09](../investigations/lab-09-aws-iam-compromise.md), [Lab 10](../investigations/lab-10-aws-automated-ir.md)).

---

## How Success Is Measured

| Measure | Plain meaning | Why it matters |
| :--- | :--- | :--- |
| **MTTD** (mean time to detect) | How long an attacker is inside before we notice | Less time inside means less damage |
| **MTTR** (mean time to respond) | How long from noticing to containing | Faster containment stops the spread |
| **False positive rate** | How often an alarm fires on something harmless | Too many false alarms bury the real ones |
| **Coverage** | How many known attack techniques we can detect | Gaps are where attackers get through. See my [ATT&CK Coverage Map](attack-coverage.md) |

---

## How the Labs Prove This

Each lab in this portfolio is one slice of the work above, documented the way I would in a real ticket:

| Lab | Part of the job it shows |
| :--- | :--- |
| [01 Process Auditing](../investigations/lab-01-windows-process.md) | Setting up the logging that every investigation depends on |
| [02 Network Traffic](../investigations/lab-02-network-traffic.md) | Investigating with network recordings when computer logs are missing |
| [03 LSASS Credential Dumping](../investigations/lab-03-splunk-lsass.md) | A full threat hunt: investigation, timeline, verdict, and a tested detection |
| [04 Phishing](../investigations/lab-04-phishing-analysis.md) | Triaging the most common attack: malicious email |
| [05 Brute Force](../investigations/lab-05-sentinel-bruteforce.md) | Writing and testing detection logic, and finding its blind spots |
| [06 IOC Enrichment](../investigations/lab-06-python-enrichment.md) | Automating a repetitive triage step, with tests |
| [07 AD Brute Force](../investigations/lab-07-ad-bruteforce.md) | Building a domain and confirming an attack in its real logs |
| [08 Kerberoasting](../investigations/lab-08-kerberoasting.md) | Catching a quiet identity attack by its one visible sign |
| [09 AWS Key Compromise](../investigations/lab-09-aws-iam-compromise.md) | Investigating and containing a cloud breach end to end |
| [10 Automated IR](../investigations/lab-10-aws-automated-ir.md) | Containing a high-confidence threat automatically |
| [11 AI Workload](../investigations/lab-11-aws-llm-security.md) | Monitoring a new kind of system with the same detection method |

New to the terms? The [Glossary](glossary.md) explains every one in plain English.

---

## Where I'm Growing

| Timeframe | Goal |
| :--- | :--- |
| **Now** | Building Phase 1 of my [enterprise home lab](../home-lab/index.md) |
| **Next labs** | Send Active Directory logs to Microsoft Sentinel, hunt command-and-control beacons with Zeek, and hunt endpoint persistence with Sysmon |
| **Skills I'm deepening** | Detection engineering (writing and testing rules across Splunk, Sentinel, and Sigma), cloud and identity security (Entra ID sign-in attacks), and incident response leadership |
| **Where that leads** | Senior SOC and incident response work, where I can own investigations end to end and build the detections the rest of the team relies on |
