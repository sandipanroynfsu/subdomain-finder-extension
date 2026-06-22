// background.js
// Chrome Extension Manifest V3 Background Service Worker

chrome.runtime.onInstalled.addListener(() => {
  console.log('Subdomain Hunter Extension installed and background worker live.');
});

// Listener for runtime state checks
chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
  if (request.action === 'PING') {
    sendResponse({ status: 'PONG' });
  }
  return true;
});