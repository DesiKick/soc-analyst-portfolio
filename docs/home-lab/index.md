---
title: Enterprise Home Lab
---

# Enterprise Home Lab

<div class="lab-meta" markdown>
**Goal:** Build a small company-style network at home, attack it, and defend it like a real security team<br>
**Method:** Build > Attack > Detect > Document, one phase at a time<br>
**Rule:** Free and open-source software only<br>
**Status:** <span class="pill wip">Phase 1 in progress</span> (updated December 25, 2026)
</div>

!!! abstract "In plain English"
    **What this is:** One small PC runs a whole pretend company: a firewall, servers, user computers, and security monitoring. A separate laptop plays the attacker.

    **Why I'm building it:** My earlier labs each studied one attack. This lab connects everything, so I can watch an attack cross a network and see which defenses catch it and which miss it.

    **What to expect here:** Only finished work gets marked complete. Each phase will get its own write-up with evidence.

---

## Status

| Phase | What I'm building | Status |
| :--- | :--- | :--- |
| **1. Foundation** | Proxmox, OPNsense firewall, separate network zones (VLANs) | <span class="pill wip">In progress</span> |
| **2. Identity** | Active Directory and multi-factor sign-in | <span class="pill wip">Planned</span> |
| **3. Visibility** | Collect logs from every system in one place | <span class="pill wip">Planned</span> |
| **4. Network detection** | Security Onion watching a copy of the traffic | <span class="pill wip">Planned</span> |
| **5. Attack and detect** | Run real techniques from the attacker laptop and catch them | <span class="pill wip">Planned</span> |
| **6. Vulnerability management** | Scan, prioritize, patch, and scan again | <span class="pill wip">Planned</span> |
| **7. Phishing simulation** | Send test phishing inside the lab and measure the response | <span class="pill wip">Planned</span> |
| **8. Automation (SOAR)** | Automate enrichment and safe containment steps | <span class="pill wip">Planned</span> |
| **9. Backup and ransomware recovery** | Destroy a machine on purpose, then restore it | <span class="pill wip">Planned</span> |
| **10. Governance** | Security policies, an incident response plan, and a tabletop exercise | <span class="pill wip">Planned</span> |

### Phase 1 checklist

- :material-check: Installed a dual-port Intel network card and turned on hardware virtualization
- :material-check: Verified the Proxmox VE 9.3 installer checksum, then installed Proxmox (December 21, 2026)
- :material-check: Installed the OPNsense 26.7 firewall as a virtual machine (December 25, 2026)
- :material-progress-clock: Finish the OPNsense setup
- :material-circle-outline: Create the first VLANs: Management, Servers, and Guest
- :material-circle-outline: Test that the zones are really separated, and record the results
- :material-circle-outline: Publish the Phase 1 write-up

---

## Network Design

This is the target design. It is not all running yet.

```mermaid
flowchart TB
    NET[Internet] --> HR[Home router]
    HR --> FW[OPNsense firewall<br/>virtual machine on Proxmox]
    FW --> SW[Smart switch<br/>VLANs and port mirroring]
    SW --> M[VLAN 10<br/>Management]
    SW --> S[VLAN 20<br/>Servers]
    SW --> C[VLAN 30<br/>Corporate]
    SW --> G[VLAN 40<br/>Guest]
    SW --> I[VLAN 50<br/>IoT]
    SW --> R[VLAN 66<br/>Red Team]
    SW -. copy of traffic .-> SO[Security Onion<br/>network monitoring]
```

| Zone | What lives there | Why it is separate |
| :--- | :--- | :--- |
| **10 Management** | Admin pages for the firewall, switch, and Proxmox | An attacker who reaches these controls everything |
| **20 Servers** | Domain controller and internal services | High-value targets, so access is limited |
| **30 Corporate** | Windows workstation | Where a phishing victim would be |
| **40 Guest** | Personal devices | They need internet, not access to servers |
| **50 IoT** | Smart devices | Often poorly patched, so contained |
| **66 Red Team** | Kali Linux attacker laptop | Attacks start here and must cross the firewall |

---

## Hardware

| Part | Used for |
| :--- | :--- |
| Dell OptiPlex 7070 SFF (Core i7-8700, 32 GB RAM, 512 GB NVMe) | Proxmox host for the firewall, servers, and monitoring |
| Dual-port Intel I350 network card | Extra ports for lab traffic and monitoring |
| TP-Link TL-SG108E smart switch | VLANs and port mirroring |
| Dell Latitude 5480 | Dedicated Kali Linux attacker machine |

---

## Design Choices

- **The lab sits behind the home router.** If I break the lab, the home internet keeps working.
- **A separate attacker laptop.** In [Lab 07](../investigations/lab-07-ad-bruteforce.md), the attacker and target were the same machine. Here, an attack has to cross the firewall and leave network evidence.
- **Not everything runs at once.** 32 GB of RAM is a real limit. Monitoring gets priority, and Windows machines start only when a test needs them.
- **Consent comes first.** I only monitor or attack systems I own, and nobody's device is monitored without their agreement.

---

## How Each Phase Is Documented

Objective, concept, build, attack, detection, lessons learned, and the matching Security+ topics. The [write-up template](https://github.com/DesiKick/soc-analyst-portfolio/blob/main/templates/home-lab-phase.md) is in the repo.
