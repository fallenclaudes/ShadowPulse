const state = {
  meta: { lastUpdated: '' },
  news: [],
  kevs: [],
  actors: [],
  malware: [],
  iocs: [],
  selectedSource: 'All',
  huntQueue: JSON.parse(localStorage.getItem('shadowpulse_hunt_queue') || '[]')
};

const STRIDE_CATEGORIES = [
  'Spoofing',
  'Tampering',
  'Repudiation',
  'Information Disclosure',
  'Denial of Service',
  'Elevation of Privilege'
];

// Initialization
document.addEventListener('DOMContentLoaded', async () => {
  bindEvents();
  await loadDatasets();
  generateHuntQueries(document.getElementById('huntTargetInput').value);
  renderAll();
});

async function fetchJsonSafe(path, fallback = []) {
  try {
    const res = await fetch(`${path}?t=${Date.now()}`);
    if (!res.ok) return fallback;
    return await res.json();
  } catch {
    return fallback;
  }
}

async function loadDatasets() {
  const [meta, news, kevs, actors, malware, iocs] = await Promise.all([
    fetchJsonSafe('data/meta.json', { lastUpdated: new Date().toISOString() }),
    fetchJsonSafe('data/news.json', []),
    fetchJsonSafe('data/kevs.json', []),
    fetchJsonSafe('data/actors.json', []),
    fetchJsonSafe('data/malware.json', []),
    fetchJsonSafe('data/iocs.json', [])
  ]);

  state.meta = meta;
  state.news = news;
  state.kevs = kevs;
  state.actors = actors;
  state.malware = malware;
  state.iocs = iocs;

  const dt = meta.lastUpdated ? new Date(meta.lastUpdated) : new Date();
  document.getElementById('lastSyncTime').textContent = dt.toLocaleString();
}

// Optional live client-side sync via public CORS-friendly endpoints
async function liveBrowserSync() {
  const btn = document.getElementById('btnLiveSync');
  btn.disabled = true;
  btn.textContent = 'Syncing live feeds...';

  try {
    // 1. Live CISA KEV via allorigins CORS proxy
    const kevRes = await fetch('https://api.allorigins.win/raw?url=' + encodeURIComponent('https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'));
    if (kevRes.ok) {
      const kevData = await kevRes.json();
      if (Array.isArray(kevData.vulnerabilities)) {
        state.kevs = kevData.vulnerabilities
          .sort((a, b) => new Date(b.dateAdded) - new Date(a.dateAdded))
          .slice(0, 120);
      }
    }

    // 2. Live Security RSS via rss2json public API
    const feeds = [
      { name: 'BleepingComputer', url: 'https://www.bleepingcomputer.com/feed/' },
      { name: 'The Hacker News', url: 'https://feeds.feedburner.com/TheHackersNews' }
    ];

    const liveArticles = [];
    for (const f of feeds) {
      try {
        const r = await fetch(`https://api.rss2json.com/v1/api.json?rss_url=${encodeURIComponent(f.url)}`);
        if (!r.ok) continue;
        const j = await r.json();
        (j.items || []).slice(0, 12).forEach((item, idx) => {
          const cleanDesc = (item.description || '').replace(/<[^>]+>/g, ' ').replace(/\s+/g, ' ').trim().slice(0, 280);
          const text = `${item.title} ${cleanDesc}`;
          const cves = [...new Set((text.match(/CVE-\d{4}-\d{4,7}/gi) || []).map(c => c.toUpperCase()))];
          liveArticles.push({
            id: `live-${f.name}-${idx}`,
            title: item.title,
            source: f.name,
            category: 'Threat News',
            published: new Date(item.pubDate).toISOString(),
            summary: cleanDesc,
            url: item.link,
            severity: /zero-day|ransomware|critical|actively exploited/i.test(text) ? 'Critical' : 'High',
            cves,
            tags: ['Live-Sync']
          });
        });
      } catch { /* ignore individual feed error */ }
    }

    if (liveArticles.length > 0) {
      const existingTitles = new Set(state.news.map(n => n.title));
      const fresh = liveArticles.filter(a => !existingTitles.has(a.title));
      state.news = [...fresh, ...state.news].sort((a, b) => new Date(b.published) - new Date(a.published));
    }

    document.getElementById('lastSyncTime').textContent = new Date().toLocaleString() + ' (Live)';
    renderAll();
    showToast('Live feeds synchronized!');
  } catch (err) {
    showToast('Sync completed with cached fallback');
  } finally {
    btn.disabled = false;
    btn.innerHTML = '&#8635; Live Browser Sync';
  }
}

function bindEvents() {
  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.addEventListener('click', () => switchView(btn.dataset.view));
  });

  document.getElementById('globalSearch').addEventListener('input', renderAll);
  document.getElementById('timeFilter').addEventListener('change', renderAll);
  document.getElementById('severityFilter').addEventListener('change', renderAll);
  document.getElementById('kevRansomOnly').addEventListener('change', renderKevs);
  document.getElementById('btnLiveSync').addEventListener('click', liveBrowserSync);

  document.getElementById('btnBuildQueries').addEventListener('click', () => {
    generateHuntQueries(document.getElementById('huntTargetInput').value);
  });

  document.getElementById('huntTargetInput').addEventListener('keydown', e => {
    if (e.key === 'Enter') generateHuntQueries(e.target.value);
  });

  document.getElementById('btnAddCustomHunt').addEventListener('click', () => {
    addToHuntQueue({
      title: 'Custom Weekly Hunt Hypothesis',
      type: 'Custom Hunt',
      refId: `HUNT-${Date.now().toString().slice(-4)}`,
      summary: 'Proactive behavioral hunt across endpoint and identity telemetry.'
    });
  });

  document.getElementById('btnExportReport').addEventListener('click', exportMarkdownReport);
}

function switchView(viewName) {
  document.querySelectorAll('.nav-btn').forEach(b => b.classList.toggle('active', b.dataset.view === viewName));
  document.querySelectorAll('.view').forEach(v => v.classList.toggle('active', v.id === `view-${viewName}`));
}

function getFilters() {
  return {
    q: document.getElementById('globalSearch').value.trim().toLowerCase(),
    days: document.getElementById('timeFilter').value,
    sev: document.getElementById('severityFilter').value
  };
}

function withinTimeWindow(dateStr, days) {
  if (days === 'all' || !dateStr) return true;
  const d = new Date(dateStr);
  if (Number.isNaN(d.getTime())) return true;
  const cutoff = Date.now() - Number(days) * 86400000;
  return d.getTime() >= cutoff;
}

function matchesQuery(obj, q) {
  if (!q) return true;
  return JSON.stringify(obj).toLowerCase().includes(q);
}

function renderAll() {
  renderDashboard();
  renderNews();
  renderActors();
  renderMalware();
  renderKevs();
  renderIocs();
  renderPlaybooks();
  renderWorkbench();
  updateBadges();
}

function updateBadges() {
  const { q, days, sev } = getFilters();
  const filteredNews = state.news.filter(n => withinTimeWindow(n.published, days) && matchesQuery(n, q) && (sev === 'all' || n.severity === sev || (sev === 'High' && ['Critical', 'High'].includes(n.severity))));
  const filteredKevs = state.kevs.filter(k => withinTimeWindow(k.dateAdded, days) && matchesQuery(k, q));
  const filteredActors = state.actors.filter(a => matchesQuery(a, q));
  const filteredMalware = state.malware.filter(m => matchesQuery(m, q));
  const filteredIocs = state.iocs.filter(i => matchesQuery(i, q));

  document.getElementById('badgeNews').textContent = filteredNews.length;
  document.getElementById('badgeActors').textContent = filteredActors.length;
  document.getElementById('badgeMalware').textContent = filteredMalware.length;
  document.getElementById('badgeKevs').textContent = filteredKevs.length;
  document.getElementById('badgeIocs').textContent = filteredIocs.length;
  document.getElementById('badgePlaybooks').textContent = getSeriousPlaybooks().length;
  document.getElementById('badgeQueue').textContent = state.huntQueue.length;
  document.getElementById('dashQueueCount').textContent = state.huntQueue.length;
}

function severityTag(sev) {
  const cls = sev === 'Critical' ? 'tag-crit' : sev === 'High' ? 'tag-high' : 'tag-accent';
  return `<span class="tag ${cls}">${escapeHtml(sev || 'Info')}</span>`;
}

function formatDate(iso) {
  if (!iso) return 'N/A';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toISOString().slice(0, 10);
}

function escapeHtml(str = '') {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function renderDashboard() {
  const { q, days } = getFilters();
  const news = state.news.filter(n => withinTimeWindow(n.published, days) && matchesQuery(n, q));
  const kevs = state.kevs.filter(k => withinTimeWindow(k.dateAdded, days) && matchesQuery(k, q));

  document.getElementById('kpiNews').textContent = news.length;
  document.getElementById('kpiNewsCrit').textContent = `${news.filter(n => n.severity === 'Critical').length} Critical alerts in window`;
  document.getElementById('kpiKevs').textContent = kevs.length;
  document.getElementById('kpiKevRansom').textContent = `${kevs.filter(k => k.knownRansomwareCampaignUse === 'Known').length} linked to ransomware`;
  document.getElementById('kpiEntities').textContent = state.actors.length + state.malware.length;
  document.getElementById('kpiIocs').textContent = state.iocs.length;
  document.getElementById('kpiQueuedMeta').textContent = `${state.huntQueue.length} items queued for weekly hunt`;

  // Priority News
  const dashNewsEl = document.getElementById('dashPriorityNews');
  dashNewsEl.innerHTML = news.slice(0, 4).map(n => `
    <div class="intel-card">
      <div class="card-top">
        <div class="tag-row">
          ${severityTag(n.severity)}
          <span class="tag">${escapeHtml(n.source)}</span>
          ${(n.cves || []).map(c => `<span class="tag tag-crit">${escapeHtml(c)}</span>`).join('')}
        </div>
        <span class="mono" style="color:var(--text-muted)">${formatDate(n.published)}</span>
      </div>
      <a class="card-title" href="${escapeHtml(n.url)}" target="_blank" rel="noopener">${escapeHtml(n.title)}</a>
      <div class="card-footer">
        <div class="tag-row">${(n.tags || []).map(t => `<span class="tag">#${escapeHtml(t)}</span>`).join('')}</div>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(n.cves?.[0] || n.tags?.[0] || n.title.slice(0, 28))}')">Hunt Query</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: n.title, type: "Advisory/News", refId: n.cves?.[0] || n.source, summary: n.summary })})'>+ Queue Hunt</button>
        </div>
      </div>
    </div>
  `).join('') || '<p class="subtitle">No advisories match current filter window.</p>';

  // Priority KEVs
  const dashKevEl = document.getElementById('dashPriorityKevs');
  dashKevEl.innerHTML = kevs.slice(0, 4).map(k => `
    <div class="intel-card">
      <div class="card-top">
        <div class="tag-row">
          <span class="tag tag-crit">${escapeHtml(k.cveID)}</span>
          <span class="tag">${escapeHtml(k.vendorProject)} &bull; ${escapeHtml(k.product)}</span>
        </div>
        <span class="mono" style="color:var(--text-muted)">Added: ${escapeHtml(k.dateAdded)}</span>
      </div>
      <div class="card-title">${escapeHtml(k.vulnerabilityName)}</div>
      <p class="card-desc">${escapeHtml(k.shortDescription)}</p>
      <div class="card-footer">
        <span class="tag ${k.knownRansomwareCampaignUse === 'Known' ? 'tag-crit' : ''}">Ransomware: ${escapeHtml(k.knownRansomwareCampaignUse)}</span>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(k.cveID)}')">Hunt Query</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: `${k.cveID} - ${k.product}`, type: "CISA KEV", refId: k.cveID, summary: k.shortDescription })})'>+ Queue Hunt</button>
        </div>
      </div>
    </div>
  `).join('') || '<p class="subtitle">No KEVs in selected timeframe. Switch to 30 Days or All.</p>';

  // Spotlight
  const spotlight = [...state.actors.slice(0, 2).map(a => ({ ...a, kind: 'Threat Actor' })), ...state.malware.slice(0, 1).map(m => ({ ...m, kind: 'Malware' }))];
  document.getElementById('dashSpotlight').innerHTML = spotlight.map(item => `
    <div class="intel-card">
      <div class="card-top">
        <span class="tag tag-accent">${item.kind} &bull; ${escapeHtml(item.id)}</span>
        <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(item.name)}')">Build Hunt Query</button>
      </div>
      <div class="card-title">${escapeHtml(item.name)}</div>
      <p class="card-desc">${escapeHtml(item.description.slice(0, 165))}...</p>
      <div class="card-footer">
        <span class="mono" style="color:var(--text-muted)">Aliases: ${(item.aliases || []).slice(0, 2).join(', ') || 'None'}</span>
        <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: `${item.kind}: ${item.name}`, type: item.kind, refId: item.id, summary: item.huntHint || item.description })})'>+ Queue Hunt</button>
      </div>
    </div>
  `).join('');
}

function renderNews() {
  const { q, days, sev } = getFilters();
  const sources = ['All', ...new Set(state.news.map(n => n.source))];
  document.getElementById('newsSourceFilters').innerHTML = sources.map(s => `
    <button class="pill-btn ${state.selectedSource === s ? 'active' : ''}" onclick="setNewsSource('${escapeHtml(s)}')">${escapeHtml(s)}</button>
  `).join('');

  const filtered = state.news.filter(n => {
    if (state.selectedSource !== 'All' && n.source !== state.selectedSource) return false;
    if (!withinTimeWindow(n.published, days)) return false;
    if (sev === 'Critical' && n.severity !== 'Critical') return false;
    if (sev === 'High' && !['Critical', 'High'].includes(n.severity)) return false;
    return matchesQuery(n, q);
  });

  document.getElementById('newsList').innerHTML = filtered.map(n => `
    <div class="intel-card">
      <div class="card-top">
        <div class="tag-row">
          ${severityTag(n.severity)}
          <span class="tag">${escapeHtml(n.source)}</span>
          <span class="tag">${escapeHtml(n.category)}</span>
          ${(n.cves || []).map(c => `<span class="tag tag-crit">${escapeHtml(c)}</span>`).join('')}
        </div>
        <span class="mono" style="color:var(--text-muted)">${formatDate(n.published)}</span>
      </div>
      <a class="card-title" href="${escapeHtml(n.url)}" target="_blank" rel="noopener">${escapeHtml(n.title)}</a>
      <p class="card-desc">${escapeHtml(n.summary)}</p>
      <div class="card-footer">
        <div class="tag-row">${(n.tags || []).map(t => `<span class="tag">#${escapeHtml(t)}</span>`).join('')}</div>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(n.cves?.[0] || n.tags?.[0] || n.title.slice(0, 28))}')">Generate Hunt Queries</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: n.title, type: "Advisory/News", refId: n.cves?.[0] || n.source, summary: n.summary })})'>+ Queue Weekly Hunt</button>
        </div>
      </div>
    </div>
  `).join('') || '<div class="empty-state"><h3>No matching advisories</h3><p>Try expanding the timeframe or clearing your search query.</p></div>';
}

function setNewsSource(src) {
  state.selectedSource = src;
  renderNews();
}

function renderActors() {
  const { q } = getFilters();
  const list = state.actors.filter(a => matchesQuery(a, q));
  document.getElementById('actorsGrid').innerHTML = list.map(a => `
    <div class="intel-card">
      <div class="card-top">
        <span class="tag tag-accent">${escapeHtml(a.id)}</span>
        <span class="mono" style="color:var(--text-muted)">Updated: ${formatDate(a.modified)}</span>
      </div>
      <div class="card-title">${escapeHtml(a.name)}</div>
      <div class="tag-row mb-16" style="margin-bottom:8px;">
        ${(a.aliases || []).slice(0, 4).map(al => `<span class="tag">${escapeHtml(al)}</span>`).join('')}
      </div>
      <p class="card-desc">${escapeHtml(a.description)}</p>
      ${a.huntHint ? `<p class="card-desc" style="color:#93c5fd;"><strong>Hunt Focus:</strong> ${escapeHtml(a.huntHint)}</p>` : ''}
      <div class="card-footer">
        <div class="tag-row">
          ${(a.ttps || []).map(t => `<span class="tag tag-high">${escapeHtml(t)}</span>`).join('')}
        </div>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(a.name)}')">Hunt Queries</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: `Threat Actor: ${a.name}`, type: "Threat Actor", refId: a.id, summary: a.huntHint || a.description })})'>+ Queue Hunt</button>
        </div>
      </div>
    </div>
  `).join('');
}

function renderMalware() {
  const { q } = getFilters();
  const list = state.malware.filter(m => matchesQuery(m, q));
  document.getElementById('malwareGrid').innerHTML = list.map(m => `
    <div class="intel-card">
      <div class="card-top">
        <div class="tag-row">
          <span class="tag tag-crit">${escapeHtml(m.id)}</span>
          ${(m.platforms || []).map(p => `<span class="tag">${escapeHtml(p)}</span>`).join('')}
        </div>
        <span class="mono" style="color:var(--text-muted)">Updated: ${formatDate(m.modified)}</span>
      </div>
      <div class="card-title">${escapeHtml(m.name)}</div>
      <p class="card-desc">${escapeHtml(m.description)}</p>
      ${m.huntHint ? `<p class="card-desc" style="color:#93c5fd;"><strong>Hunt Focus:</strong> ${escapeHtml(m.huntHint)}</p>` : ''}
      <div class="card-footer">
        <div class="tag-row">
          ${(m.ttps || []).map(t => `<span class="tag tag-high">${escapeHtml(t)}</span>`).join('')}
        </div>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(m.name)}')">Hunt Queries</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: `Malware Family: ${m.name}`, type: "Malware", refId: m.id, summary: m.huntHint || m.description })})'>+ Queue Hunt</button>
        </div>
      </div>
    </div>
  `).join('');
}

function renderKevs() {
  const { q, days } = getFilters();
  const ransomOnly = document.getElementById('kevRansomOnly').checked;
  const list = state.kevs.filter(k => {
    if (!withinTimeWindow(k.dateAdded, days)) return false;
    if (ransomOnly && k.knownRansomwareCampaignUse !== 'Known') return false;
    return matchesQuery(k, q);
  });

  document.getElementById('kevTableBody').innerHTML = list.map(k => `
    <tr>
      <td class="mono"><span class="tag tag-crit">${escapeHtml(k.cveID)}</span></td>
      <td><strong>${escapeHtml(k.vendorProject)}</strong><br><span style="color:var(--text-muted)">${escapeHtml(k.product)}</span></td>
      <td><strong>${escapeHtml(k.vulnerabilityName)}</strong><br><span style="color:var(--text-muted);font-size:12px;">${escapeHtml(k.shortDescription)}</span></td>
      <td class="mono">${escapeHtml(k.dateAdded)}</td>
      <td class="mono">${escapeHtml(k.dueDate)}</td>
      <td><span class="tag ${k.knownRansomwareCampaignUse === 'Known' ? 'tag-crit' : ''}">${escapeHtml(k.knownRansomwareCampaignUse)}</span></td>
      <td>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(k.cveID)}')">Hunt</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: `${k.cveID} (${k.vendorProject} ${k.product})`, type: "CISA KEV", refId: k.cveID, summary: k.shortDescription })})'>+ Queue</button>
        </div>
      </td>
    </tr>
  `).join('') || '<tr><td colspan="7" style="text-align:center;color:var(--text-muted);padding:24px;">No CISA KEV entries match the selected filter.</td></tr>';
}

function renderIocs() {
  const { q } = getFilters();
  const list = state.iocs.filter(i => matchesQuery(i, q));
  document.getElementById('iocTableBody').innerHTML = list.map(i => `
    <tr>
      <td class="mono">${escapeHtml(i.ioc)}</td>
      <td><span class="tag">${escapeHtml(i.type)}</span></td>
      <td><strong>${escapeHtml(i.malware)}</strong><br><span style="color:var(--text-muted);font-size:11.5px;">${escapeHtml(i.threatType)}</span></td>
      <td><span class="tag tag-ok">${escapeHtml(i.confidence)}%</span></td>
      <td class="mono">${escapeHtml(i.firstSeen)}</td>
      <td>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="generateHuntQueries('${escapeHtml(i.ioc.replace(/\[\.\]/g, '.'))}')">Build Query</button>
          <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: `IOC (${i.malware}): ${i.ioc}`, type: "IOC", refId: i.type, summary: `Threat type: ${i.threatType} | Confidence: ${i.confidence}%` })})'>+ Queue</button>
        </div>
      </td>
    </tr>
  `).join('');
}

// Multi-Platform Hunt Query Generator (SentinelOne, Microsoft Defender XDR, Stellar Cyber)
function launchHuntFor(term) {
  switchView('iocs');
  document.getElementById('huntTargetInput').value = term;
  generateHuntQueries(term);
}

function generateHuntQueries(rawTerm) {
  const term = (rawTerm || 'Lumma Stealer').replace(/\[\.\]/g, '.').trim();
  const cleanIp = term.split(':')[0];

  const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(cleanIp);
  const isHash = /^[a-f0-9]{32,64}$/i.test(term);
  const isDomain = /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(term) && !isIp;
  const isCve = /^CVE-\d{4}-\d{4,7}$/i.test(term);

  let s1 = '';
  let kql = '';
  let stellar = '';

  if (isIp) {
    s1 = `event.category = "network" AND (\n  dst.ip.address = "${cleanIp}" OR src.ip.address = "${cleanIp}"\n)`;
    kql = `DeviceNetworkEvents\n| where Timestamp > ago(7d)\n| where RemoteIP == "${cleanIp}"\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, InitiatingProcessCommandLine, RemoteIP, RemotePort`;
    stellar = `(dstip:"${cleanIp}" OR srcip:"${cleanIp}") AND msg_class:*`;
  } else if (isHash) {
    s1 = `tgt.file.sha256 = "${term}" OR tgt.process.image.sha256 = "${term}" OR src.process.image.sha256 = "${term}"`;
    kql = `union DeviceProcessEvents, DeviceFileEvents\n| where Timestamp > ago(7d)\n| where SHA256 == "${term}" or SHA1 == "${term}"\n| project Timestamp, DeviceName, ActionType, FileName, FolderPath, InitiatingProcessCommandLine`;
    stellar = `file.hash.sha256:"${term}" OR process.hash.sha256:"${term}"`;
  } else if (isDomain) {
    s1 = `event.type in:anycase ("DNS", "HTTP", "TCP") AND (\n  event.dns.request contains:anycase "${term}" OR url.address contains:anycase "${term}"\n)`;
    kql = `union DeviceNetworkEvents, DnsEvents\n| where Timestamp > ago(7d)\n| where RemoteUrl has "${term}" or Name has "${term}"\n| project Timestamp, DeviceName, InitiatingProcessFileName, RemoteUrl, RemoteIP`;
    stellar = `dns.question.name:*${term}* OR http.host:*${term}* OR url.full:*${term}*`;
  } else if (isCve) {
    s1 = `event.type = "Process Creation" AND (\n  tgt.process.cmdline contains:anycase "${term}"\n  OR (\n    src.process.name in:anycase ("w3wp.exe", "httpd", "nginx", "tomcat9.exe", "java.exe")\n    AND tgt.process.name in:anycase ("cmd.exe", "powershell.exe", "pwsh.exe", "sh", "bash", "whoami.exe")\n  )\n)`;
    kql = `DeviceTvmSoftwareVulnerabilities\n| where CveId == "${term.toUpperCase()}"\n| project DeviceName, OSPlatform, SoftwareVendor, SoftwareName, SoftwareVersion, RecommendedSecurityUpdate`;
    stellar = `cve:"${term.toUpperCase()}" OR alert.signature:*${term.toUpperCase()}*`;
  } else {
    // Behavioral & Keyword Hunt (S1QL v2)
    s1 = `event.type = "Process Creation" AND (\n  tgt.process.name contains:anycase "${term}"\n  OR tgt.process.cmdline contains:anycase "${term}"\n  OR (\n    src.process.name in:anycase ("explorer.exe", "winword.exe", "excel.exe", "outlook.exe")\n    AND tgt.process.name in:anycase ("mshta.exe", "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "rundll32.exe")\n  )\n)`;
    kql = `DeviceProcessEvents\n| where Timestamp > ago(7d)\n| where ProcessCommandLine has "${term}" or FileName has "${term}" or (InitiatingProcessFileName in~ ("explorer.exe","winword.exe","excel.exe") and FileName in~ ("mshta.exe","powershell.exe","cmd.exe","wscript.exe"))\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine`;
    stellar = `(process.command_line:*${term}* OR threat.name:*${term}* OR event.action:*${term}*)`;
  }

  document.getElementById('outS1').textContent = s1;
  document.getElementById('outKql').textContent = kql;
  document.getElementById('outStellar').textContent = stellar;
}

function copyQuery(elId) {
  const txt = document.getElementById(elId).textContent;
  navigator.clipboard.writeText(txt);
  showToast('Hunt query copied to clipboard');
}

// Weekly Hunt Workbench
function queueItem(item) {
  addToHuntQueue(item);
  showToast('Added to Weekly Hunt Workbench');
}

function addToHuntQueue(item) {
  state.huntQueue.unshift({
    uid: `hq-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    title: item.title,
    type: item.type || 'Intelligence',
    refId: item.refId || 'CTI',
    summary: item.summary || '',
    analyst: '',
    status: 'Planned',
    notes: 'Upon checking, '
  });
  saveQueue();
  renderWorkbench();
  updateBadges();
}

function saveQueue() {
  localStorage.setItem('shadowpulse_hunt_queue', JSON.stringify(state.huntQueue));
}

function updateHuntField(uid, field, value) {
  const target = state.huntQueue.find(h => h.uid === uid);
  if (target) {
    target[field] = value;
    saveQueue();
  }
}

function removeHuntItem(uid) {
  state.huntQueue = state.huntQueue.filter(h => h.uid !== uid);
  saveQueue();
  renderWorkbench();
  updateBadges();
}

function renderWorkbench() {
  const listEl = document.getElementById('workbenchList');
  const emptyEl = document.getElementById('workbenchEmpty');

  if (state.huntQueue.length === 0) {
    emptyEl.style.display = 'block';
    listEl.innerHTML = '';
    return;
  }

  emptyEl.style.display = 'none';
  listEl.innerHTML = state.huntQueue.map(h => `
    <div class="hunt-item">
      <div class="card-top">
        <div class="tag-row">
          <span class="tag tag-accent">${escapeHtml(h.type)}</span>
          <span class="tag">${escapeHtml(h.refId)}</span>
        </div>
        <div class="btn-group">
          <button class="btn btn-xs btn-outline" onclick="launchHuntFor('${escapeHtml(h.refId !== 'CTI' ? h.refId : h.title.slice(0, 24))}')">Generate Queries</button>
          <button class="btn btn-xs btn-danger" onclick="removeHuntItem('${h.uid}')">Remove</button>
        </div>
      </div>
      <input type="text" style="width:100%;font-weight:600;margin-top:4px;" value="${escapeHtml(h.title)}" onchange="updateHuntField('${h.uid}', 'title', this.value)" />
      <p class="card-desc" style="margin-top:6px;">${escapeHtml(h.summary)}</p>
      <div class="hunt-grid">
        <div>
          <label style="font-size:11px;color:var(--text-muted);display:block;margin-bottom:4px;">ASSIGNED ANALYST</label>
          <input type="text" style="width:100%" placeholder="Enter analyst name..." value="${escapeHtml(h.analyst || '')}" oninput="updateHuntField('${h.uid}', 'analyst', this.value)" />
        </div>
        <div>
          <label style="font-size:11px;color:var(--text-muted);display:block;margin-bottom:4px;">HUNT STATUS</label>
          <select style="width:100%" onchange="updateHuntField('${h.uid}', 'status', this.value)">
            ${['Planned', 'In Progress', 'Completed - Clean', 'Escalated - True Positive'].map(st => `<option value="${st}" ${h.status === st ? 'selected' : ''}>${st}</option>`).join('')}
          </select>
        </div>
        <div>
          <label style="font-size:11px;color:var(--text-muted);display:block;margin-bottom:4px;">HYPOTHESIS &amp; TELEMETRY SCOPE</label>
          <input type="text" style="width:100%" value="${escapeHtml(h.summary)}" oninput="updateHuntField('${h.uid}', 'summary', this.value)" />
        </div>
      </div>
      <label style="font-size:11px;color:var(--text-muted);display:block;margin-top:6px;">ANALYST INVESTIGATION NOTES</label>
      <textarea oninput="updateHuntField('${h.uid}', 'notes', this.value)">${escapeHtml(h.notes)}</textarea>
    </div>
  `).join('');
}

function exportMarkdownReport() {
  if (state.huntQueue.length === 0) {
    showToast('Add at least one item to your Weekly Hunt Queue first');
    return;
  }
  const today = new Date().toISOString().slice(0, 10);
  let md = `# Weekly Threat Hunting Report (${today})\n`;
  md += `**Platform:** ShadowPulse Open CTI & Threat Hunting Hub\n`;
  md += `**Total Hunts Executed:** ${state.huntQueue.length}\n\n---\n\n`;

  state.huntQueue.forEach((h, idx) => {
    md += `## ${idx + 1}. ${h.title}\n`;
    md += `- **Assigned Analyst:** ${h.analyst?.trim() || 'Unassigned'}\n`;
    md += `- **Reference / Source:** ${h.type} (${h.refId})\n`;
    md += `- **Status:** ${h.status}\n`;
    md += `- **Hypothesis / Context:** ${h.summary}\n`;
    md += `- **Analyst Note:** ${h.notes}\n\n`;
  });

  const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = `Weekly-Threat-Hunt-Report-${today}.md`;
  a.click();
  showToast('Weekly Hunt Report exported (.md)');
}

function closeModal() {
  document.getElementById('detailModal').classList.remove('open');
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.add('show');
  setTimeout(() => el.classList.remove('show'), 2400);
}

// Selective Playbook Engine (Triggers ONLY for serious/exploited threats)
function isSeriousThreat(item) {
  if (item.isKev) return true;
  const text = `${item.title || ''} ${item.summary || ''}`.toLowerCase();
  const isCrit = item.severity === 'Critical';
  const highImpactKeywords = /zero-day|0-day|actively exploited|in the wild|code injection|remote code execution|\brce\b|ransomware|authentication bypass|\.net framework|nemesiis|exchange|vpn|fortinet|ivanti|citrix/;
  return isCrit && highImpactKeywords.test(text);
}

function buildPlaybookForThreat(item) {
  const text = `${item.title || ''} ${item.summary || ''} ${item.cve || ''}`.toLowerCase();

  // Specific Playbook 1: Microsoft .NET Framework / IIS Code Injection (CVE-2026-142748 / NemesIIS)
  if (/\.net|nemesiis|142748|asp\.net|iis/.test(text)) {
    return {
      playbookTitle: 'IR & Hunting Playbook: Microsoft .NET Framework / IIS Code Injection (CVE-2026-142748)',
      urgency: 'P1 — Immediate Action Required (Active Exploitation in the Wild)',
      exposureCheck: 'Identify all internet-facing or internal Windows IIS servers running ASP.NET on .NET Framework (Exchange OWA, SharePoint, WSUS, RD Web Access, Citrix StoreFront, custom ASP.NET apps). Note: .NET Core / .NET 5+ are not affected.',
      triageSteps: [
        '1. Hunt in SentinelOne (S1QL v2) for IIS worker process (w3wp.exe) spawning the VB.NET compiler (vbc.exe) or recon shells (whoami, hostname, ipconfig, net user).',
        '2. Inspect IIS / WAF / Reverse Proxy logs from Dec 8, 2026 onward for abnormal request paths starting with /:”,1) (Unicode U+201D) or URL paths exceeding 259 characters.',
        '3. Check affected IIS servers for compiler output artifacts in C:\\Windows\\TEMP\\o_[6-chars].txt or newly dropped .aspx web shells in webroot directories.'
      ],
      containmentRemediation: [
        '• Patch Immediately: Deploy the December 2026 .NET Framework Security Update (released Dec 8) via ConnectSecure/Ninite or WSUS—and reboot the server (Windows cumulative update alone does not fix this).',
        '• Temporary Mitigation: Restrict external access to OWA/RDWeb/WSUS behind VPN, enable WAF rules blocking encoded Unicode quotes/long paths, or disable Switch.System.IO.UseLegacyPathHandling.',
        '• If Compromised: Isolate the host in SentinelOne immediately, preserve IIS logs and C:\\Windows\\TEMP\\o_*.txt files, rotate IIS AppPool/service credentials, and regenerate ASP.NET machine keys.'
      ],
      s1Query: 'event.type = "Process Creation" AND src.process.name in:anycase ("w3wp.exe") AND tgt.process.name in:anycase ("vbc.exe", "csc.exe", "cmd.exe", "powershell.exe", "whoami.exe", "net.exe")',
      kqlQuery: 'DeviceProcessEvents\n| where Timestamp > ago(7d)\n| where InitiatingProcessFileName =~ "w3wp.exe"\n| where FileName in~ ("vbc.exe", "csc.exe", "cmd.exe", "powershell.exe", "whoami.exe", "net.exe", "nltest.exe")\n| project Timestamp, DeviceName, AccountName, FileName, ProcessCommandLine'
    };
  }

  // Dynamic Playbook 2: Identity / Entra ID / M365 / OAuth / Phishing
  if (/entra|m365|oauth|exchange|owa|phishing|device code|okta|mfa/.test(text)) {
    return {
      playbookTitle: `Identity & Email Compromise Playbook: ${item.cve || item.title.slice(0, 55)}`,
      urgency: 'P1 — High Priority Identity & Tenant Triage',
      exposureCheck: 'Check M365 / Entra ID sign-in logs, Exchange Online OWA exposure, and Duo MFA / help-desk reset logs across client tenants.',
      triageSteps: [
        '1. Audit Entra ID sign-in logs for anomalous device code flows, unfamiliar residential/VPN ASNs, or legacy authentication protocols.',
        '2. Check Entra ID Enterprise Applications for newly consented OAuth apps with Mail.Read, offline_access, or Directory.Read.All permissions.',
        '3. Review Exchange Online / Proofpoint message traces and inbox rules for unauthorized forwarding or session hijacking.'
      ],
      containmentRemediation: [
        '• Revoke active refresh tokens and Entra ID sessions for any suspicious user accounts immediately.',
        '• Enforce phishing-resistant MFA / Conditional Access policies and patch on-prem Exchange servers if applicable.',
        '• Require out-of-band video/manager verification for all help-desk MFA resets.'
      ],
      s1Query: 'event.type = "Process Creation" AND tgt.process.name in:anycase ("ScreenConnect.ClientService.exe", "AnyDesk.exe", "TeamViewer.exe")',
      kqlQuery: 'SigninLogs\n| where TimeGenerated > ago(7d)\n| where AuthenticationProtocol == "deviceCode" or ResultType != 0\n| project TimeGenerated, UserPrincipalName, IPAddress, Location, AppDisplayName, ClientAppUsed'
    };
  }

  // Dynamic Playbook 3: Edge Appliance / VPN / Firewall / Network RCE
  if (/vpn|router|firewall|juniper|fortinet|ivanti|citrix|mitel|smtp|command injection/.test(text)) {
    return {
      playbookTitle: `Perimeter & Edge Appliance Playbook: ${item.cve || item.title.slice(0, 55)}`,
      urgency: 'P1 — Critical Perimeter Exposure Check',
      exposureCheck: 'Audit Auvik network inventory, firewall management interfaces, and public IP exposure for affected edge appliances.',
      triageSteps: [
        '1. Verify via Auvik and ConnectSecure whether any managed client operates the affected appliance or firmware version.',
        '2. Review firewall, reverse proxy, and Stellar Cyber network logs for unauthenticated exploit attempts or anomalous outbound connections from management interfaces.',
        '3. Check for unauthorized admin account creation or configuration changes on edge gateways.'
      ],
      containmentRemediation: [
        '• Remove management interfaces (HTTP/HTTPS/SSH) from public internet exposure immediately.',
        '• Apply the vendor emergency patch or mitigation advisory and reboot the appliance.',
        '• Rotate local admin, LDAP/RADIUS bind, and VPN pre-shared keys if exposure is confirmed.'
      ],
      s1Query: 'event.category = "network" AND dst.port in (22, 443, 8443, 4443) AND src.process.name in:anycase ("cmd.exe", "powershell.exe", "curl.exe")',
      kqlQuery: 'DeviceNetworkEvents\n| where Timestamp > ago(7d)\n| where RemotePort in (443, 8443, 4443)\n| summarize count() by DeviceName, RemoteIP, RemotePort, InitiatingProcessFileName'
    };
  }

  // Default Playbook 4: Critical Endpoint / RCE / Malware Campaign
  return {
    playbookTitle: `Critical Endpoint & RCE Response Playbook: ${item.cve || item.title.slice(0, 55)}`,
    urgency: 'P1 — Proactive Threat Hunt & Patch Verification',
    exposureCheck: 'Query Microsoft Defender TVM and ConnectSecure across all client endpoints for vulnerable software versions or active indicators.',
    triageSteps: [
      '1. Run the generated SentinelOne S1QL v2 and Defender KQL queries across the last 7 days of telemetry.',
      '2. Inspect suspicious parent-child process chains (e.g., web/office/explorer processes spawning shells or script engines).',
      '3. Pivot on any matched IOCs (IPs, domains, hashes) inside Stellar Cyber and DNSFilter.'
    ],
    containmentRemediation: [
      '• Deploy vendor patches via ConnectSecure / Ninite immediately for all exposed assets.',
      '• Isolate any endpoint showing anomalous child process execution in SentinelOne before remediation.',
      '• Document hunt results in the Weekly Hunt Workbench and escalate confirmed true positives.'
    ],
    s1Query: 'event.type = "Process Creation" AND src.process.name in:anycase ("explorer.exe", "w3wp.exe", "winword.exe") AND tgt.process.name in:anycase ("mshta.exe", "powershell.exe", "cmd.exe", "rundll32.exe")',
    kqlQuery: 'DeviceProcessEvents\n| where Timestamp > ago(7d)\n| where FileName in~ ("mshta.exe", "powershell.exe", "cmd.exe", "rundll32.exe", "vbc.exe")\n| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine'
  };
}

function getSeriousPlaybooks() {
  const candidates = [
    ...state.kevs.map(k => ({
      id: k.cveID,
      cve: k.cveID,
      title: `${k.cveID}: ${k.vulnerabilityName}`,
      summary: k.shortDescription,
      date: k.dateAdded,
      source: 'CISA KEV (Exploited in Wild)',
      severity: 'Critical',
      isKev: true
    })),
    ...state.news
      .filter(n => isSeriousThreat(n))
      .map(n => ({
        id: n.id,
        cve: n.cves?.[0] || '',
        title: n.title,
        summary: n.summary,
        date: formatDate(n.published),
        source: n.source,
        severity: n.severity,
        isKev: false
      }))
  ];

  // Deduplicate by CVE or Title
  const seen = new Set();
  return candidates.filter(c => {
    const key = c.cve || c.title;
    if (seen.has(key)) return false;
    seen.add(key);
    return true;
  }).slice(0, 20);
}

function openPlaybookModal(encodedItem) {
  const item = JSON.parse(decodeURIComponent(encodedItem));
  const pb = buildPlaybookForThreat(item);

  document.getElementById('modalTitle').textContent = pb.playbookTitle;
  document.getElementById('modalBody').innerHTML = `
    <div style="margin-bottom:12px;">
      <span class="tag tag-crit">${escapeHtml(pb.urgency)}</span>
      <span class="tag">${escapeHtml(item.source)}</span>
    </div>
    <h4 style="color:var(--accent);margin-bottom:4px;">1. Exposure &amp; Scope Assessment</h4>
    <p class="card-desc">${escapeHtml(pb.exposureCheck)}</p>

    <h4 style="color:var(--accent);margin:12px 0 4px;">2. Triage &amp; Threat Hunting Steps</h4>
    <div class="card-desc" style="white-space:pre-line;">${escapeHtml(pb.triageSteps.join('\n'))}</div>

    <h4 style="color:var(--accent);margin:12px 0 4px;">3. Containment &amp; Remediation (iSupport Action)</h4>
    <div class="card-desc" style="white-space:pre-line;">${escapeHtml(pb.containmentRemediation.join('\n'))}</div>

    <h4 style="color:var(--accent);margin:12px 0 4px;">4. Ready-to-Run SentinelOne Query (S1QL v2)</h4>
    <pre style="background:var(--bg-input);padding:10px;border-radius:6px;border:1px solid var(--border);font-family:var(--font-mono);font-size:11.5px;white-space:pre-wrap;margin-bottom:10px;">${escapeHtml(pb.s1Query)}</pre>

    <h4 style="color:var(--accent);margin:8px 0 4px;">5. Ready-to-Run Microsoft Defender XDR Query (KQL)</h4>
    <pre style="background:var(--bg-input);padding:10px;border-radius:6px;border:1px solid var(--border);font-family:var(--font-mono);font-size:11.5px;white-space:pre-wrap;">${escapeHtml(pb.kqlQuery)}</pre>
  `;

  document.getElementById('modalFoot').innerHTML = `
    <button class="btn btn-outline" onclick="closeModal()">Close</button>
    <button class="btn btn-primary" onclick='queueItem(${JSON.stringify({ title: pb.playbookTitle, type: "Alert Playbook", refId: item.cve || item.source, summary: pb.exposureCheck })}); closeModal();'>+ Queue Playbook Hunt</button>
  `;
  document.getElementById('detailModal').classList.add('open');
}

function renderPlaybooks() {
  const { q, days } = getFilters();
  const list = getSeriousPlaybooks().filter(p => withinTimeWindow(p.date, days) && matchesQuery(p, q));

  const el = document.getElementById('playbooksList');
  if (!el) return;

  el.innerHTML = list.map(item => {
    const pb = buildPlaybookForThreat(item);
    const encoded = encodeURIComponent(JSON.stringify(item));
    return `
      <div class="intel-card" style="border-left: 4px solid var(--crit);">
        <div class="card-top">
          <div class="tag-row">
            <span class="tag tag-crit">ACTIONABLE PLAYBOOK</span>
            ${item.cve ? `<span class="tag tag-crit">${escapeHtml(item.cve)}</span>` : ''}
            <span class="tag">${escapeHtml(item.source)}</span>
          </div>
          <span class="mono" style="color:var(--text-muted)">${escapeHtml(item.date)}</span>
        </div>
        <div class="card-title">${escapeHtml(pb.playbookTitle)}</div>
        <p class="card-desc"><strong>Scope:</strong> ${escapeHtml(pb.exposureCheck)}</p>
        <div class="card-footer">
          <span class="tag tag-high">${escapeHtml(pb.urgency)}</span>
          <div class="btn-group">
            <button class="btn btn-xs btn-outline" onclick="openPlaybookModal('${encoded}')">Open Full Playbook</button>
            <button class="btn btn-xs btn-primary" onclick='queueItem(${JSON.stringify({ title: pb.playbookTitle, type: "Alert Playbook", refId: item.cve || item.source, summary: pb.exposureCheck })})'>+ Queue Hunt</button>
          </div>
        </div>
      </div>
    `;
  }).join('') || '<div class="empty-state"><h3>No Critical Playbooks in Selected Window</h3><p>Switch to 30 Days or All Ingested Intelligence to view older critical playbooks.</p></div>';
}
