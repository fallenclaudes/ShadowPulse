import fs from 'node:fs/promises';
import path from 'node:path';

const DATA_DIR = path.resolve('data');

const RSS_SOURCES = [
  { name: 'CISA Advisories', url: 'https://www.cisa.gov/cybersecurity-advisories/all.xml', category: 'Advisory' },
  { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/', category: 'Threat News' },
  { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews', category: 'Threat News' },
  { name: 'Dark Reading', url: 'https://www.darkreading.com/rss.xml', category: 'Analysis' }
];

function decodeEntities(str = '') {
  return str
    .replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function extractTag(xml, tag) {
  const regex = new RegExp(`<${tag}[^>]*>([\\s\\S]*?)<\\/${tag}>`, 'i');
  const match = xml.match(regex);
  return match ? decodeEntities(match[1]) : '';
}

function extractCVEs(text) {
  const matches = text.match(/CVE-\d{4}-\d{4,7}/gi) || [];
  return [...new Set(matches.map(c => c.toUpperCase()))];
}

function inferSeverity(text) {
  const lower = text.toLowerCase();
  if (/zero-day|0-day|actively exploited|ransomware|critical|rce|remote code execution|kev/.test(lower)) return 'Critical';
  if (/vulnerability|exploit|backdoor|stealer|apt|botnet|bypass|privilege escalation/.test(lower)) return 'High';
  if (/advisory|patch|update|phishing|campaign/.test(lower)) return 'Medium';
  return 'Info';
}

function inferTags(text) {
  const keywords = [
    'Ransomware', 'APT', 'Zero-Day', 'Phishing', 'Infostealer', 'Linux',
    'Windows', 'Microsoft', 'Exchange', 'VPN', 'Ivanti', 'Fortinet',
    'Cisco', 'Citrix', 'Active Directory', 'Entra ID', 'Cloud', 'Supply Chain'
  ];
  return keywords.filter(kw => new RegExp(`\\b${kw.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`, 'i').test(text)).slice(0, 5);
}

async function fetchRSSFeeds() {
  const articles = [];
  for (const src of RSS_SOURCES) {
    try {
      const res = await fetch(src.url, {
        headers: { 'User-Agent': 'ShadowPulse-CTI-Aggregator/1.0' },
        signal: AbortSignal.timeout(15000)
      });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      const xml = await res.text();
      const items = xml.match(/<item[\s\S]*?<\/item>/gi) || [];

      for (const item of items.slice(0, 20)) {
        const title = extractTag(item, 'title');
        const link = extractTag(item, 'link');
        const pubDateRaw = extractTag(item, 'pubDate');
        const description = extractTag(item, 'description').slice(0, 320);
        if (!title || !link) continue;

        const combined = `${title} ${description}`;
        const parsedDate = pubDateRaw ? new Date(pubDateRaw) : new Date();
        const isoDate = Number.isNaN(parsedDate.getTime()) ? new Date().toISOString() : parsedDate.toISOString();

        articles.push({
          id: Buffer.from(link).toString('base64').slice(0, 18),
          title,
          source: src.name,
          category: src.category,
          published: isoDate,
          summary: description || 'No summary provided by feed.',
          url: link,
          severity: inferSeverity(combined),
          cves: extractCVEs(combined),
          tags: inferTags(combined)
        });
      }
      console.log(`[OK] Fetched ${src.name}`);
    } catch (err) {
      console.warn(`[WARN] Failed ${src.name}: ${err.message}`);
    }
  }
  return articles.sort((a, b) => new Date(b.published) - new Date(a.published));
}

async function fetchCisaKev() {
  const url = 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';
  const res = await fetch(url, { signal: AbortSignal.timeout(20000) });
  if (!res.ok) throw new Error(`CISA KEV HTTP ${res.status}`);
  const data = await res.json();
  const vulns = (data.vulnerabilities || [])
    .sort((a, b) => new Date(b.dateAdded) - new Date(a.dateAdded))
    .slice(0, 150)
    .map(v => ({
      cveID: v.cveID,
      vendorProject: v.vendorProject,
      product: v.product,
      vulnerabilityName: v.vulnerabilityName,
      dateAdded: v.dateAdded,
      shortDescription: v.shortDescription,
      requiredAction: v.requiredAction,
      dueDate: v.dueDate,
      knownRansomwareCampaignUse: v.knownRansomwareCampaignUse || 'Unknown',
      cwes: v.cwes || []
    }));
  console.log(`[OK] Fetched ${vulns.length} latest CISA KEV entries`);
  return vulns;
}

async function fetchMitreAttack() {
  const url = 'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';
  const res = await fetch(url, { signal: AbortSignal.timeout(30000) });
  if (!res.ok) throw new Error(`MITRE ATT&CK HTTP ${res.status}`);
  const bundle = await res.json();
  const objects = bundle.objects || [];

  const actors = [];
  const malware = [];

  for (const obj of objects) {
    if (obj.revoked || obj.x_mitre_deprecated) continue;
    const extRef = (obj.external_references || []).find(r => r.source_name === 'mitre-attack');
    const mitreId = extRef ? extRef.external_id : '';
    const mitreUrl = extRef ? extRef.url : '';

    if (obj.type === 'intrusion-set' && mitreId) {
      actors.push({
        id: mitreId,
        name: obj.name,
        aliases: (obj.aliases || []).filter(a => a !== obj.name),
        description: (obj.description || '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').slice(0, 480),
        modified: obj.modified,
        url: mitreUrl
      });
    } else if (obj.type === 'malware' && mitreId) {
      malware.push({
        id: mitreId,
        name: obj.name,
        aliases: (obj.x_mitre_aliases || []).filter(a => a !== obj.name),
        platforms: obj.x_mitre_platforms || ['Windows'],
        description: (obj.description || '').replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').slice(0, 480),
        modified: obj.modified,
        url: mitreUrl
      });
    }
  }

  actors.sort((a, b) => new Date(b.modified) - new Date(a.modified));
  malware.sort((a, b) => new Date(b.modified) - new Date(a.modified));
  console.log(`[OK] Parsed ${actors.length} MITRE Actors & ${malware.length} Malware Families`);
  return { actors: actors.slice(0, 140), malware: malware.slice(0, 160) };
}

async function fetchThreatFoxIOCs() {
  const authKey = process.env.THREATFOX_AUTH_KEY;
  if (!authKey) {
    console.log('[INFO] THREATFOX_AUTH_KEY not set; preserving existing IOCs.');
    return null;
  }
  const res = await fetch('https://threatfox-api.abuse.ch/api/v1/', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Auth-Key': authKey
    },
    body: JSON.stringify({ query: 'get_iocs', days: 7 }),
    signal: AbortSignal.timeout(20000)
  });
  if (!res.ok) throw new Error(`ThreatFox HTTP ${res.status}`);
  const json = await res.json();
  if (json.query_status !== 'ok' || !Array.isArray(json.data)) return null;

  const iocs = json.data.slice(0, 120).map(item => ({
    id: String(item.id),
    ioc: item.ioc,
    type: item.ioc_type,
    threatType: item.threat_type,
    malware: item.malware_printable || item.malware || 'Unknown',
    confidence: item.confidence_level || 75,
    firstSeen: item.first_seen,
    tags: item.tags || []
  }));
  console.log(`[OK] Fetched ${iocs.length} ThreatFox IOCs`);
  return iocs;
}

async function writeIfNotEmpty(filename, newData) {
  if (!newData || (Array.isArray(newData) && newData.length === 0)) return;
  await fs.writeFile(path.join(DATA_DIR, filename), JSON.stringify(newData, null, 2), 'utf8');
}

async function main() {
  await fs.mkdir(DATA_DIR, { recursive: true });

  const [newsResult, kevResult, mitreResult, iocResult] = await Promise.allSettled([
    fetchRSSFeeds(),
    fetchCisaKev(),
    fetchMitreAttack(),
    fetchThreatFoxIOCs()
  ]);

  if (newsResult.status === 'fulfilled') await writeIfNotEmpty('news.json', newsResult.value);
  if (kevResult.status === 'fulfilled') await writeIfNotEmpty('kevs.json', kevResult.value);
  if (mitreResult.status === 'fulfilled') {
    await writeIfNotEmpty('actors.json', mitreResult.value.actors);
    await writeIfNotEmpty('malware.json', mitreResult.value.malware);
  }
  if (iocResult.status === 'fulfilled' && iocResult.value) {
    await writeIfNotEmpty('iocs.json', iocResult.value);
  }

  const meta = {
    lastUpdated: new Date().toISOString(),
    sources: ['CISA KEV', 'MITRE ATT&CK STIX 2.1', 'CISA Advisories', 'BleepingComputer', 'The Hacker News', 'Dark Reading', 'abuse.ch ThreatFox']
  };
  await fs.writeFile(path.join(DATA_DIR, 'meta.json'), JSON.stringify(meta, null, 2), 'utf8');
  console.log('[DONE] CTI ingestion complete.');
}

main().catch(err => {
  console.error(err);
  process.exit(1);
});
