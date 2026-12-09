# ShadowPulse CTI — Open-Source Threat Intelligence & Weekly Hunting Platform

A zero-cost, Digital Shadows-inspired **Threat Intelligence Platform (TIP)** built specifically for **weekly threat hunting workflows** and effortless deployment on **GitHub + Netlify**.

## Key Capabilities
- **Automated Feed Ingestion (GitHub Actions):** Pulls live intelligence every 6 hours from **CISA KEV**, **MITRE ATT&CK STIX 2.1** (Threat Actors & Malware Families), **CISA Cybersecurity Advisories**, **BleepingComputer**, **The Hacker News**, **Dark Reading**, and **abuse.ch ThreatFox**.
- **Weekly Hunt Window Filtering:** Filter breaking news, advisories, and KEVs by the **Last 7 Days**, **Last 30 Days**, or **All Ingested Intelligence**.
- **Threat Actor & Malware Wiki:** Browse APT groups, eCrime syndicates, aliases, MITRE ATT&CK TTPs, and behavioral hunt hints.
- **Multi-Platform Hunt Query Forge:** One-click generation of ready-to-run hunt queries for:
  - **SentinelOne Deep Visibility (S1QL)**
  - **Microsoft Defender XDR (KQL)**
  - **Stellar Cyber SIEM (Lucene)**
- **STRIDE Weekly Hunt Workbench:** Queue intelligence items into a weekly hunt sprint, categorize using STRIDE, document analyst findings, and export Markdown reports (`.md`).

---

## Deploy on GitHub + Netlify in 3 Minutes

### Step 1: Push to GitHub
1. Create a new public or private repository on GitHub (e.g., `shadowpulse-cti`).
2. Upload all files from this folder to the root of your repository and push to `main`.

### Step 2: Enable Automated CTI Ingestion
1. Go to your GitHub repository **Settings > Actions > General**.
2. Under **Workflow permissions**, select **Read and write permissions** and click **Save** (this allows the scheduled bot to commit updated `data/*.json` feeds).
3. *(Optional)* To include live **abuse.ch ThreatFox** IOCs, obtain a free API key from [auth.abuse.ch](https://auth.abuse.ch/) and add it under **Settings > Secrets and variables > Actions** as `THREATFOX_AUTH_KEY`.
4. Go to the **Actions** tab, select **Automated CTI Feed Ingestion**, and click **Run workflow** to pull the latest live intelligence immediately.

### Step 3: Connect to Netlify
1. Log in to [Netlify](https://app.netlify.com/) and click **Add new site > Import an existing project**.
2. Select **GitHub** and choose your `shadowpulse-cti` repository.
3. Leave Build Command blank (or `echo "ready"`) and Publish Directory as `.` (already configured in `netlify.toml`).
4. Click **Deploy site**. Every time GitHub Actions updates `data/*.json`, Netlify automatically redeploys your live CTI portal!
