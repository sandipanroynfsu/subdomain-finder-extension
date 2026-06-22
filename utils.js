// utils.js
// Utility functions for Subdomain Hunter Chrome Extension

const SubdomainUtils = {
  /**
   * Extracts the second-level root domain (e.g., "example.com" from "sub.example.com")
   */
  extractRootDomain(url) {
    if (!url) return '';
    
    try {
      let hostname = url;
      // Remove protocols
      if (hostname.includes('://')) {
        hostname = hostname.split('://')[1];
      }
      // Strip route parameters
      hostname = hostname.split('/')[0].split('?')[0].split(':')[0];
      
      const parts = hostname.split('.');
      if (parts.length <= 2) {
        return hostname;
      }
      
      const ccTLDs = ['co', 'com', 'org', 'net', 'edu', 'gov', 'mil', 'id', 'ac', 'co', 'or', 'me'];
      const last = parts[parts.length - 1];
      const secondLast = parts[parts.length - 2];
      
      if (ccTLDs.includes(secondLast) && last.length === 2) {
        return parts.slice(-3).join('.');
      }
      
      return parts.slice(-2).join('.');
    } catch (e) {
      console.error('Error parsing domain:', e);
      return '';
    }
  },

  /**
   * Cleans subdomain entries from Certificate Transparency records
   */
  cleanSubdomains(rawEntries, rootDomain) {
    if (!rawEntries || !Array.isArray(rawEntries)) return [];
    
    const subdomainsSet = new Set();
    const cleanDomain = rootDomain.toLowerCase().trim();
    
    rawEntries.forEach(entry => {
      let names = [];
      if (entry.name_value) {
        names = entry.name_value.split('
');
      } else if (entry.dns_names && Array.isArray(entry.dns_names)) {
        names = entry.dns_names;
      } else if (typeof entry === 'string') {
        names = [entry];
      }
      
      names.forEach(name => {
        let clean = name.toLowerCase().trim();
        // Remove wildcards
        if (clean.startsWith('*.')) {
          clean = clean.substring(2);
        }
        
        // Ensure valid domain format and ends with target root domain
        if (clean && (clean === cleanDomain || clean.endsWith('.' + cleanDomain))) {
          if (/^[a-z0-9-.]*$/.test(clean)) {
            subdomainsSet.add(clean);
          }
        }
      });
    });
    
    return Array.from(subdomainsSet);
  },

  /**
   * Sorts list alphabetically
   */
  sortAlphabetically(arr) {
    return [...arr].sort((a, b) => a.localeCompare(b));
  },

  /**
   * Copy text to clipboard using fallback mechanism
   */
  async writeToClipboard(text) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch (err) {
      try {
        const textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.position = 'fixed';
        document.body.appendChild(textarea);
        textarea.select();
        const success = document.execCommand('copy');
        document.body.removeChild(textarea);
        return success;
      } catch (fallbackErr) {
        console.error('Clipboard fallback copy nested error', fallbackErr);
        return false;
      }
    }
  },

  /**
   * Exports data to TXT file in the browser
   */
  exportToTXT(filename, arr) {
    const textContent = arr.join('
');
    const blob = new Blob([textContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  },

  /**
   * Exports results table to CSV
   */
  exportToCSV(filename, headers, rows) {
    const csvRows = [headers.join(',')];
    
    rows.forEach(row => {
      const escaped = row.map(value => {
        const strVal = String(value ?? '').replace(/"/g, '""');
        if (strVal.includes(',') || strVal.includes('"') || strVal.indexOf('
') >= 0) {
          return '"' + strVal + '"';
        }
        return strVal;
      });
      csvRows.push(escaped.join(','));
    });
    
    const csvContent = csvRows.join('
');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  }
};