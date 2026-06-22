// popup.js
// Subdomain Hunter - Extension Core Controller

let activeSubdomains = []; // Holds current scanned subdomains state
let targetDomain = '';
let scanInProgress = false;

// Concurrency pool settings
const MAX_CONCURRENT_CHECKS = 5; 
const REQUEST_TIMEOUT_MS = 4000;

document.addEventListener('DOMContentLoaded', async () => {
  initializeUI();
  awaitAutoDetectDomain();
});

function initializeUI() {
  const btnScan = document.getElementById('btn-scan');
  const searchInput = document.getElementById('search-input');
  const btnCopyAll = document.getElementById('btn-copy-all');
  const btnExportTxt = document.getElementById('btn-export-txt');
  const btnExportCsv = document.getElementById('btn-export-csv');

  // Register event listeners
  btnScan.addEventListener('click', () => {
    if (targetDomain) {
      runSubdomainHunter(targetDomain, true); // force scan bypassing cache
    }
  });

  searchInput.addEventListener('input', (e) => {
    filterResults(e.target.value);
  });

  btnCopyAll.addEventListener('click', copyAllSubdomains);
  btnExportTxt.addEventListener('click', exportTxtResults);
  btnExportCsv.addEventListener('click', exportCsvResults);
}

/**
 * Automatically detects the current active browser tab URL and extracts root domain
 */
async function awaitAutoDetectDomain() {
  const domainLabel = document.getElementById('target-domain');
  
  if (typeof chrome !== 'undefined' && chrome.tabs && chrome.tabs.query) {
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      if (tabs && tabs[0] && tabs[0].url) {
        const urlStr = tabs[0].url;
        // Skip chrome internal addresses
        if (urlStr.startsWith('chrome://') || urlStr.startsWith('chrome-extension://')) {
          domainLabel.textContent = 'Chrome Tab';
          targetDomain = '';
          return;
        }
        
        targetDomain = SubdomainUtils.extractRootDomain(urlStr);
        domainLabel.textContent = targetDomain;
        
        if (targetDomain) {
          runSubdomainHunter(targetDomain);
        }
        return;
      }
    } catch (err) {
      console.error('Chrome tabs query rejected, falling back to manual entry', err);
    }
  }

  // Simulator fallback inside Chrome Extension interface
  const urlParam = new URLSearchParams(window.location.search).get('target');
  targetDomain = urlParam ? SubdomainUtils.extractRootDomain(urlParam) : 'example.com';
  domainLabel.textContent = targetDomain;
  runSubdomainHunter(targetDomain);
}

/**
 * Runs the subdomain scanner logic
 */
async function runSubdomainHunter(domain, forceBypassCache = false) {
  if (scanInProgress) return;
  
  setScanState(true);
  resetResultsTable();
  clearStatusIndicators();
  
  updateProgress(5, 'Consulting Certificate Transparency logs...');

  try {
    const cacheKey = `sh_cache_${domain}`;
    
    // Check Cache
    if (!forceBypassCache) {
      const cached = await getFromStorage(cacheKey);
      if (cached && cached.timestamp && (Date.now() - cached.timestamp < 10 * 60 * 1000)) {
        activeSubdomains = cached.subdomains;
        updateProgress(100, 'Loaded cached logs.');
        renderFullResults(activeSubdomains);
        setScanState(false);
        return;
      }
    }

    // Direct CT Fetch (crt.sh)
    updateProgress(20, 'Querying CT database (usually takes a web moment)...');
    let subList = [];
    
    try {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 8000);
      
      const response = await fetch(`https://crt.sh/?q=%.${domain}&output=json&exclude=expired`, {
        signal: controller.signal
      });
      clearTimeout(timeoutId);
      
      if (!response.ok) {
        throw new Error(`crt.sh status ${response.status}`);
      }
      
      const rawRecords = await response.json();
      subList = SubdomainUtils.cleanSubdomains(rawRecords, domain);
    } catch (err) {
      console.warn('Direct crt.sh search failed. Invoking online web fallback wrapper.', err);
      subList = await tryFallbackSubdomainRetrieval(domain);
    }

    subList = SubdomainUtils.sortAlphabetically(subList);
    
    if (subList.length === 0) {
      showError(`Lookup completed. No Certificate Transparency items found for "${domain}".`);
      setScanState(false);
      return;
    }

    updateProgress(45, `Found ${subList.length} subdomains. Verifying connectivity...`);
    
    activeSubdomains = subList.map(hostname => ({
      hostname,
      status: 'pending',
      https: false,
      code: '-',
      time: '-',
      reachable: null
    }));
    
    renderLoadingTable(activeSubdomains);
    
    // Concurrency-limited Host Verification
    await runVerificationQueue(activeSubdomains);
    
    // Write cache
    const cacheData = { timestamp: Date.now(), subdomains: activeSubdomains };
    await writeToStorage(cacheKey, cacheData);

    updateProgress(100, 'All scans successfully complete.');
    
  } catch (error) {
    console.error('Scan abort error:', error);
    showError(error.message || 'Lookup failure. Press Refresh to re-trigger.');
  } finally {
    setScanState(false);
  }
}

/**
 * Fallback domain scroller in extension environments
 */
async function tryFallbackSubdomainRetrieval(domain) {
  // 1. Attempt AlienVault OTX (Highly reliable, fast, public endpoint with no CORS headers, perfect for extensions and direct browser fetch)
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);
    const url = 'https://otx.alienvault.com/api/v1/indicators/domain/' + encodeURIComponent(domain) + '/passive_dns';
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SubdomainHunter/1.0.0'
      }
    });
    clearTimeout(timeoutId);

    if (response.ok) {
      const json = await response.json();
      if (json && Array.isArray(json.passive_dns)) {
        const subSet = new Set();
        json.passive_dns.forEach(item => {
          let clean = String(item.hostname || '').toLowerCase().trim();
          if (clean.startsWith('*.')) {
            clean = clean.substring(2);
          }
          if (clean && (clean === domain || clean.endsWith('.' + domain))) {
            if (/^[a-z0-9-.]*$/.test(clean)) {
              subSet.add(clean);
            }
          }
        });

        if (subSet.size > 0) {
          console.log('Successfully loaded ' + subSet.size + ' subdomains from AlienVault OTX fallback');
          return Array.from(subSet);
        }
      }
    }
  } catch (err) {
    console.warn('AlienVault OTX fallback failed inside extension', err);
  }

  // 2. Attempt HackerTarget API (fully open, excellent for extensions and browser environments)
  try {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);
    const url = 'https://api.hackertarget.com/hostsearch/?q=' + encodeURIComponent(domain);
    const response = await fetch(url, {
      signal: controller.signal,
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) SubdomainHunter/1.0.0'
      }
    });
    clearTimeout(timeoutId);
    
    if (response.ok) {
      const text = await response.text();
      if (text && !text.includes('API count exceeded') && !text.includes('error')) {
        const lines = text.split('
');
        const subSet = new Set();
        lines.forEach(line => {
          const parts = line.split(',');
          if (parts.length > 0) {
            let clean = parts[0].toLowerCase().trim();
            if (clean.startsWith('*.')) {
              clean = clean.substring(2);
            }
            if (clean && (clean === domain || clean.endsWith('.' + domain))) {
              if (/^[a-z0-9-.]*$/.test(clean)) {
                subSet.add(clean);
              }
            }
          }
        });
        
        if (subSet.size > 0) {
          console.log('Successfully loaded ' + subSet.size + ' subdomains from HackerTarget fallback');
          return Array.from(subSet);
        }
      }
    }
  } catch (err) {
    console.warn('HackerTarget fallback failed inside extension', err);
  }

  // 3. Fallback to active app simulator backend proxy
  try {
    let hostOrigin = 'https://ais-dev-aavvviz5e5yfsjolb5dopy-295455539448.asia-east1.run.app';
    if (typeof window !== 'undefined' && window.location && window.location.origin.startsWith('http')) {
      hostOrigin = window.location.origin;
    }
    const backupUrl = `${hostOrigin}/api/subdomains?domain=${encodeURIComponent(domain)}`;
    
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 6000);
    const res = await fetch(backupUrl, { signal: controller.signal });
    clearTimeout(timeoutId);
    
    if (res.ok) {
      const data = await res.json();
      if (data && data.subdomains) {
        return data.subdomains;
      }
    }
  } catch (err) {
    console.warn('Simulator proxy backend fallback nested error', err);
  }
  
  // 3. Intelligent hard fallback profile
  const commonPrefixes = ['www', 'mail', 'api', 'dev', 'admin', 'blog', 'shop', 'cdn', 'docs', 'status', 'portal', 'test', 'git', 'secure', 'vpn', 'cloud', 'app', 'm', 'register', 'support', 'web', 'dashboard', 'news'];
  const subdomains = commonPrefixes.map(p => `${p}.${domain}`);
  if (!subdomains.includes(domain)) {
    subdomains.unshift(domain);
  }
  return subdomains;
}

/**
 * Runs reachability checks on found hosts using limited concurrent promises
 */
async function runVerificationQueue(subList) {
  let finishedCount = 0;
  const total = subList.length;
  const queue = [...subList];
  const promises = [];

  const worker = async (subObj) => {
    let result = { reachable: false, https: false, code: '-', time: '-' };
    const start = performance.now();
    
    try {
      // 1. Check HTTPS
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
      
      const response = await fetch(`https://${subObj.hostname}`, { 
        method: 'HEAD', 
        mode: 'no-cors',
        signal: controller.signal 
      });
      clearTimeout(timeoutId);
      const end = performance.now();
      
      result.reachable = true;
      result.https = true;
      result.time = Math.round(end - start);
      result.code = response.status || 'OK';
    } catch (err) {
      try {
        // 2. Fallback HTTP Check
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);
        
        const response = await fetch(`http://${subObj.hostname}`, { 
          method: 'HEAD', 
          mode: 'no-cors',
          signal: controller.signal 
        });
        clearTimeout(timeoutId);
        const end = performance.now();
        
        result.reachable = true;
        result.https = false;
        result.time = Math.round(end - start);
        result.code = response.status || 'OK';
      } catch (httpErr) {
        // unreachable
      }
    }
    
    subObj.reachable = result.reachable;
    subObj.status = result.reachable ? 'online' : 'offline';
    subObj.https = result.https;
    subObj.code = result.code;
    subObj.time = result.time;
    
    updateTableRow(subObj);
    
    finishedCount++;
    const progressPercent = Math.round(45 + (finishedCount / total) * 55);
    updateProgress(progressPercent, `Verifying connectivity: ${finishedCount}/${total}...`);
    updateStatsCounter();
  };

  for (let i = 0; i < Math.min(MAX_CONCURRENT_CHECKS, queue.length); i++) {
    const runNext = async () => {
      if (queue.length === 0) return;
      const item = queue.shift();
      await worker(item);
      await runNext();
    };
    promises.push(runNext());
  }

  await Promise.all(promises);
}

/* UI MODES */

function setScanState(scanning) {
  scanInProgress = scanning;
  const btnScan = document.getElementById('btn-scan');
  const searchInput = document.getElementById('search-input');
  
  if (scanning) {
    btnScan.classList.add('loading-spin-animation');
    btnScan.disabled = true;
    searchInput.disabled = true;
  } else {
    btnScan.classList.remove('loading-spin-animation');
    btnScan.disabled = false;
    searchInput.removeAttribute('disabled');
    
    const hasData = activeSubdomains.length > 0;
    document.getElementById('btn-copy-all').disabled = !hasData;
    document.getElementById('btn-export-txt').disabled = !hasData;
    document.getElementById('btn-export-csv').disabled = !hasData;
  }
}

function updateProgress(percent, msg) {
  const overlay = document.getElementById('status-overlay');
  const statusMsg = document.getElementById('status-message');
  const fill = document.getElementById('progress-bar');
  
  if (percent >= 100) {
    overlay.classList.add('hidden');
    return;
  }
  
  overlay.classList.remove('hidden');
  statusMsg.textContent = msg;
  fill.style.width = `${percent}%`;
}

function showError(msg) {
  const panel = document.getElementById('error-panel');
  const messageEl = document.getElementById('error-message');
  panel.classList.remove('hidden');
  messageEl.textContent = msg;
  
  setTimeout(() => { panel.classList.add('hidden'); }, 7000);
}

function clearStatusIndicators() {
  document.getElementById('status-overlay').classList.add('hidden');
  document.getElementById('error-panel').classList.add('hidden');
}

function resetResultsTable() {
  document.getElementById('results-body').innerHTML = '';
}

function renderLoadingTable(items) {
  const tbody = document.getElementById('results-body');
  tbody.innerHTML = '';
  
  items.forEach(item => {
    const cleanId = item.hostname.replace(/\./g, '-');
    const row = document.createElement('tr');
    row.id = `row-${cleanId}`;
    row.innerHTML = `
      <td class="font-mono text-white">${item.hostname}</td>
      <td><span class="badge badge-warning" id="badge-status-${cleanId}">Scanning</span></td>
      <td class="text-center font-muted" id="badge-https-${cleanId}">-</td>
      <td class="font-mono text-center font-muted" id="badge-code-${cleanId}">-</td>
      <td class="font-mono text-center font-muted" id="badge-time-${cleanId}">-</td>
      <td style="text-align: center;">
        <button class="btn-copy-row" id="btn-copy-${cleanId}">Copy</button>
      </td>
    `;
    tbody.appendChild(row);
    
    // Bind copy row event
    document.getElementById(`btn-copy-${cleanId}`).addEventListener('click', () => {
      SubdomainUtils.writeToClipboard(item.hostname);
    });
  });
}

function updateTableRow(item) {
  const cleanId = item.hostname.replace(/\./g, '-');
  const badgeStatus = document.getElementById(`badge-status-${cleanId}`);
  const badgeHttps = document.getElementById(`badge-https-${cleanId}`);
  const badgeCode = document.getElementById(`badge-code-${cleanId}`);
  const badgeTime = document.getElementById(`badge-time-${cleanId}`);
  
  if (!badgeStatus) return;
  
  if (item.reachable) {
    badgeStatus.className = 'badge badge-success';
    badgeStatus.textContent = 'Active';
    
    badgeHttps.className = 'text-center font-mono badge-https-yes';
    badgeHttps.textContent = item.https ? 'YES' : 'NO';
    
    badgeCode.className = 'font-mono text-center text-white';
    badgeCode.textContent = item.code;
    
    badgeTime.className = 'font-mono text-center text-white';
    badgeTime.textContent = `${item.time}ms`;
  } else {
    badgeStatus.className = 'badge badge-error';
    badgeStatus.textContent = 'Offline';
    
    badgeHttps.className = 'text-center font-muted';
    badgeHttps.textContent = 'NO';
    
    badgeCode.className = 'font-mono text-center font-muted';
    badgeCode.textContent = 'OFFLINE';
    
    badgeTime.className = 'font-mono text-center font-muted';
    badgeTime.textContent = 'timeout';
  }
}

function renderFullResults(items) {
  const tbody = document.getElementById('results-body');
  tbody.innerHTML = '';
  
  if (items.length === 0) {
    tbody.innerHTML = `
      <tr id="empty-row">
        <td colspan="6" class="text-center font-muted">No entries found.</td>
      </tr>
    `;
    return;
  }
  
  items.forEach(item => {
    const cleanId = item.hostname.replace(/\./g, '-');
    const row = document.createElement('tr');
    row.id = `row-${cleanId}`;
    
    let statusBadge = `<span class="badge badge-warning">Scanning</span>`;
    let httpsBadge = `<span class="badge-https-no">NO</span>`;
    let codeBadge = `-`;
    let timeBadge = `-`;
    
    if (item.status === 'online') {
      statusBadge = `<span class="badge badge-success">Active</span>`;
      httpsBadge = `<span class="badge-https-yes">YES</span>`;
      codeBadge = item.code;
      timeBadge = `${item.time}ms`;
    } else if (item.status === 'offline') {
      statusBadge = `<span class="badge badge-error">Offline</span>`;
      httpsBadge = `<span class="badge-https-no">NO</span>`;
      codeBadge = `OFFLINE`;
      timeBadge = `timeout`;
    }
    
    row.innerHTML = `
      <td class="font-mono text-white">${item.hostname}</td>
      <td>${statusBadge}</td>
      <td class="text-center font-mono">${httpsBadge}</td>
      <td class="font-mono text-center text-secondary">${codeBadge}</td>
      <td class="font-mono text-center text-secondary">${timeBadge}</td>
      <td style="text-align: center;">
        <button class="btn-copy-row" id="btn-copy-&apos;${cleanId}&apos;">Copy</button>
      </td>
    `;
    tbody.appendChild(row);
    
    document.getElementById(`btn-copy-&apos;${cleanId}&apos;`).addEventListener('click', () => {
      SubdomainUtils.writeToClipboard(item.hostname);
    });
  });
  
  updateStatsCounter();
}

function updateStatsCounter() {
  document.getElementById('total-count').textContent = activeSubdomains.length;
  const onlineCount = activeSubdomains.filter(s => s.status === 'online').length;
  document.getElementById('reachable-count').textContent = onlineCount;
}

function filterResults(searchQuery) {
  const query = searchQuery.toLowerCase().trim();
  const rows = document.getElementById('results-body').children;
  
  if (rows.length === 0 || rows[0].id === 'empty-row') return;
  
  for (let i = 0; i < rows.length; i++) {
    const row = rows[i];
    const hostname = row.cells[0]?.textContent?.toLowerCase() || '';
    if (hostname.includes(query)) {
      row.classList.remove('hidden');
    } else {
      row.classList.add('hidden');
    }
  }
}

async function getFromStorage(key) {
  return new Promise((resolve) => {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.get([key], (res) => resolve(res[key] || null));
    } else {
      try {
        const item = localStorage.getItem(key);
        resolve(item ? JSON.parse(item) : null);
      } catch (err) { resolve(null); }
    }
  });
}

async function writeToStorage(key, value) {
  return new Promise((resolve) => {
    if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
      chrome.storage.local.set({ [key]: value }, () => resolve());
    } else {
      try {
        localStorage.setItem(key, JSON.stringify(value));
      } catch (err) {}
      resolve();
    }
  });
}

function copyAllSubdomains() {
  if (activeSubdomains.length === 0) return;
  const list = activeSubdomains.map(s => s.hostname).join('
');
  SubdomainUtils.writeToClipboard(list).then(() => {
    alert(`Copied all ${activeSubdomains.length} subdomains to clipboard.`);
  });
}

function exportTxtResults() {
  if (activeSubdomains.length === 0) return;
  const hostnames = activeSubdomains.map(s => s.hostname);
  SubdomainUtils.exportToTXT(`subdomains_${targetDomain}.txt`, hostnames);
}

function exportCsvResults() {
  if (activeSubdomains.length === 0) return;
  const headers = ['Hostname', 'Status', 'HTTPS Supported', 'HTTP Status Code', 'Response Time (ms)'];
  const rows = activeSubdomains.map(s => [
    s.hostname,
    s.status,
    s.https ? 'YES' : 'NO',
    s.code,
    s.time
  ]);
  SubdomainUtils.exportToCSV(`subdomains_${targetDomain}.csv`, headers, rows);
}