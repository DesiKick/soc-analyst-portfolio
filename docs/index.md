---
title: SOC Analyst Portfolio
hide:
  - navigation
  - toc
---

<div class="hero" markdown>

# Mian Talha Nayyar

<p class="tagline">SOC Analyst &bull; Incident Response &bull; Detection Engineering &bull; Cloud Security (AWS)</p>

<p class="lead">
Hands-on lab investigations built from raw telemetry. Each one goes from logs, packets, or headers to a verdict and a detection, with screenshots or raw data so you can check my work. Nearly 4 years of hands-on incident response, ransomware recovery, and endpoint and cloud defense across US enterprise client sites, now extending into AWS cloud incident response and SOAR automation.
</p>

[:material-file-account: Resume (PDF)](assets/files/Mian_Talha_Nayyar_Resume.pdf){ .md-button .md-button--primary }
[:material-file-document: Cover Letter (PDF)](assets/files/Mian_Talha_Nayyar_Cover_Letter.pdf){ .md-button }
[:material-server-network: Home Lab](home-lab/index.md){ .md-button }
[:material-folder-search: Browse Investigations](investigations/index.md){ .md-button }
[:fontawesome-brands-linkedin: LinkedIn](https://www.linkedin.com/in/mian-nayyar){ .md-button }
[:material-email: Email Me](mailto:talha397@gmail.com){ .md-button }

</div>

<div class="stats">
  <div><strong>11</strong><span>Lab Investigations</span></div>
  <div><strong>163</strong><span>LSASS Events Triaged</span></div>
  <div><strong>0 / 108</strong><span>Benign Events Alerted</span></div>
  <div><strong>Security+</strong><span>and SC-200 Certified</span></div>
</div>

---

## What I Do

I protect companies from cyberattacks. Security tools raise thousands of alerts: failed logins, suspicious programs, phishing emails. Most are harmless. **My job is to find the real attacks fast, stop them before they spread, and make the alarms smarter so the team wastes less time on noise.**

<div class="grid cards" markdown>

-   :material-bell-alert:{ .lg .middle } **Triage and investigate**

    ---

    Own incidents end to end: hunt for indicators across the fleet, scope the compromise, halt ransomware, and rebuild the attack timeline with CrowdStrike Falcon (EDR, NG-SIEM, CQL) and SentinelOne.

-   :material-tune-variant:{ .lg .middle } **Build and tune detections**

    ---

    Write the rules that raise alerts, and fix the ones that cry wolf. SIEM and EDR detection tuning, CQL and KQL hunting queries, all mapped to MITRE ATT&CK.

-   :material-robot-outline:{ .lg .middle } **Automate the routine**

    ---

    SOAR-style containment in Python. My AWS pipeline (CloudTrail, EventBridge, Lambda) revokes a leaked IAM key with no analyst involved.

</div>

!!! tip "Not from a security background?"
    Start with [What a SOC Analyst Does](foundations/what-a-soc-does.md). Every lab also opens with an **In plain English** summary, and the [Glossary](foundations/glossary.md) explains every term.

---

## Start Here: How I Work

Before the labs, these pages explain the job, how I set up my environment, how I triage, and what I know cold.

<div class="grid cards" markdown>

-   :material-shield-account:{ .lg .middle } **What a SOC Analyst Does**

    ---

    The job in plain English: how an alert becomes a decision, the tools, my day to day, and where I'm growing.

    [:octicons-arrow-right-24: Start here](foundations/what-a-soc-does.md)

-   :material-server-network:{ .lg .middle } **Lab Environment**

    ---

    What each lab ran on, where the data came from, and how logs flow from source to SIEM.

    [:octicons-arrow-right-24: View setup](foundations/lab-environment.md)

-   :material-clipboard-check:{ .lg .middle } **How I Triage an Alert**

    ---

    My first five questions, verdict categories, severity matrix, escalation rules, and a sample ticket.

    [:octicons-arrow-right-24: Read the method](foundations/triage-method.md)

-   :material-format-list-numbered:{ .lg .middle } **Event ID Reference**

    ---

    The Windows and Sysmon events I rely on most, logon types, and the failure codes that matter.

    [:octicons-arrow-right-24: Open reference](foundations/event-reference.md)

-   :material-grid:{ .lg .middle } **ATT&CK Coverage Map**

    ---

    Which techniques my labs and detections cover, and where my gaps are.

    [:octicons-arrow-right-24: See coverage](foundations/attack-coverage.md)

-   :material-book-alphabet:{ .lg .middle } **Glossary**

    ---

    Every technical term on this site, explained in plain English.

    [:octicons-arrow-right-24: Open glossary](foundations/glossary.md)

</div>

---

## Featured Investigations

<div class="grid cards" markdown>

-   :material-key-chain:{ .lg .middle } **Lab 03: LSASS Credential Dumping (Splunk)**

    ---

    Hunted 851 Sysmon events in Splunk, rebuilt a 6-method credential dumping attack, and wrote a behavior-based detection that flagged every dumping tool without alerting on a single benign system process.

    `Splunk` `Sysmon Event ID 10` `T1003.001` `SPL`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-03-splunk-lsass.md)

-   :material-cloud-lock:{ .lg .middle } **Lab 09: Compromised IAM Key in AWS**

    ---

    Simulated a leaked AWS access key, ran the real breach chain (recon, privilege escalation, S3 data theft), then rebuilt the whole attack from CloudTrail logs, contained the key, and wrote the IR runbook. My first cloud incident, end to end.

    `AWS` `CloudTrail` `Incident Response` `IAM` `T1078 / T1530`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-09-aws-iam-compromise.md)

-   :material-lightning-bolt:{ .lg .middle } **Lab 10: Automated IR in AWS**

    ---

    Built an EventBridge + Lambda pipeline that auto-disables a compromised key the moment it misbehaves. Attacked it with a stolen key launching EC2, and confirmed the key was disabled in under two minutes, no analyst involved. The automation layer on top of Lab 09.

    `AWS` `EventBridge` `Lambda` `Automation (SOAR)` `T1078 / T1496`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-10-aws-automated-ir.md)

-   :material-brain:{ .lg .middle } **Lab 11: Securing an AI Workload (LLM Security)**

    ---

    Built a monitored support bot around a simulated LLM, attacked it with prompt injection until it leaked an internal secret (OWASP LLM01), then caught the breach in CloudWatch, fired an auto-alarm, and shut it down with a guardrail. The AWS logging, alarm, and detections are real; the model is simulated. Mapped to the OWASP LLM Top 10 and NIST AI RMF.

    `AWS` `AI Security` `OWASP LLM Top 10` `CloudWatch` `NIST AI RMF`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-11-aws-llm-security.md)

-   :material-email-alert:{ .lg .middle } **Lab 04: Phishing & Header Forensics**

    ---

    Triaged spoofed PayPal, Netflix, Apple, and DHL lures. Traced redirect chains, tracking pixels, and macro attachments to a defanged IOC set.

    `Header Analysis` `CyberChef` `T1566` `Defanging`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-04-phishing-analysis.md)

-   :material-ticket-account:{ .lg .middle } **Lab 08: Kerberoasting Detection**

    ---

    Created vulnerable service accounts on my domain, ran the Kerberoasting request pattern, and detected it in the live log: one user pulling multiple RC4 service tickets. Closes the Kerberos credential-access gap.

    `Active Directory` `Kerberos` `Event ID 4769` `T1558.003`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-08-kerberoasting.md)

-   :material-server-security:{ .lg .middle } **Lab 07: Brute Force on a Real AD Domain**

    ---

    Built a Windows Server domain controller, ran a real brute force, spray, and break-in against it, and confirmed the full attack chain in the live Windows Security log. Validates the Lab 05 rule on real telemetry.

    `Active Directory` `Windows Server` `Event ID 4625 / 4624` `T1110`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-07-ad-bruteforce.md)

-   :material-account-lock:{ .lg .middle } **Lab 05: Brute Force Detection Logic (KQL)**

    ---

    Wrote KQL that correlates repeated 4625 failures with a 4624 success from the same source. Logic tested on simulated data, plus a real local test that exposed two gaps in the rule.

    `KQL` `Event ID 4625 / 4624` `T1110` `Azure Data Explorer`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-05-sentinel-bruteforce.md)

-   :material-code-json:{ .lg .middle } **Lab 06: Python IOC Enrichment Tool**

    ---

    A Python tool that checks IPs, domains, and hashes against VirusTotal and AbuseIPDB, assigns a verdict, and writes a ticket-ready table. 12 automated tests, and a fail-open bug found and fixed.

    `Python` `REST APIs` `VirusTotal` `AbuseIPDB` `Unit tests`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-06-python-enrichment.md)

-   :material-lan:{ .lg .middle } **Lab 02: Network Traffic & HTTP Stream Reconstruction**

    ---

    Triaged a PCAP over IPv6 in Wireshark, isolated HTTP requests, reconstructed the full TCP session, and fingerprinted a non-browser client.

    `Wireshark` `PCAP` `Follow TCP Stream` `T1071.001`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-02-network-traffic.md)

-   :material-microsoft-windows:{ .lg .middle } **Lab 01: Windows Process Auditing**

    ---

    Enabled process creation auditing, analyzed Event ID 4688 parent-child lineage, and wrote detection logic for Office macro abuse.

    `Event Viewer` `Event ID 4688` `Process Trees` `T1059`

    [:octicons-arrow-right-24: Read Investigation](investigations/lab-01-windows-process.md)

</div>

---

## How Each Lab Is Built

Every investigation follows the same structure as a SOC ticket:

1. **Trigger and scope:** what fired or what I set out to find, the host, and the user.
2. **Evidence:** raw Sysmon logs, PCAPs, or mail headers, with the queries used to pull them. Raw files live in the repo's `evidence/` folder.
3. **Timeline and pivots:** what happened, in order, backed by artifacts.
4. **Verdict:** true or false positive, severity, and escalation call.
5. **Detection:** a rule that catches it next time, tested against real lab data where I had it, and labeled clearly where I did not.

---

## What's Next

All 11 labs above are complete. This is what I'm working on now:

| Next | Focus | Tooling / Telemetry | Status |
| :--- | :--- | :--- | :--- |
| **[Enterprise Home Lab](home-lab/index.md)** | A segmented company-style network I build, attack, and monitor myself | Proxmox, OPNsense, Security Onion, Active Directory, Kali | <span class="pill wip">Building Phase 1</span> |
| **Lab 07 v2** | Send the AD logs to a cloud SIEM and raise a real incident | Azure Monitor Agent, Microsoft Sentinel | <span class="pill wip">Planned</span> |
| **Lab 12** | C2 beacon hunting | Zeek network logs, RITA, Wireshark | <span class="pill wip">Planned</span> |
| **Lab 13** | Endpoint persistence hunting | Sysmon, Atomic Red Team, Event ID 4698 | <span class="pill wip">Planned</span> |
