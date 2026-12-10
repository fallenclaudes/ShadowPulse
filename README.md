# ShadowPulse CTI — Open-Source Threat Intelligence & Weekly Hunting Platform

A zero-cost, **Threat Intelligence Platform (TIP)** built specifically for **weekly threat hunting workflows** and effortless deployment on **GitHub + Netlify**.

## Key Capabilities
- **Automated Feed Ingestion (GitHub Actions):** Pulls live intelligence every 6 hours from **CISA KEV**, **MITRE ATT&CK STIX 2.1** (Threat Actors & Malware Families), **CISA Cybersecurity Advisories**, **BleepingComputer**, **The Hacker News**, **Dark Reading**, and **abuse.ch ThreatFox**.
- **Weekly Hunt Window Filtering:** Filter breaking news, advisories, and KEVs by the **Last 7 Days**, **Last 30 Days**, or **All Ingested Intelligence**.
- **Threat Actor & Malware Wiki:** Browse APT groups, eCrime syndicates, aliases, MITRE ATT&CK TTPs, and behavioral hunt hints.
- **Multi-Platform Hunt Query Forge:** One-click generation of ready-to-run hunt queries for:
  - **SentinelOne Deep Visibility (S1QL)**
  - **Microsoft Defender XDR (KQL)**
  - **Stellar Cyber SIEM (Lucene)**
- **Weekly Hunt Workbench:** Queue intelligence items into a weekly hunt sprint, document analyst findings, and export Markdown reports (`.md`).

