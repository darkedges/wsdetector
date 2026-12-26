/*
 * Service worker: registers the detector on the sites the user has granted,
 * keeps the last report for each tab and sets the toolbar badge.
 */

// Registrations run one at a time so overlapping events cannot collide.
let queue = Promise.resolve();

function syncRegistrations() {
  queue = queue.then(async () => {
    const { origins = [] } = await chrome.permissions.getAll();
    await chrome.scripting.unregisterContentScripts();
    if (!origins.length) return;
    const common = { matches: origins, runAt: 'document_start', allFrames: false };
    await chrome.scripting.registerContentScripts([
      { ...common, id: 'wsd-hook', js: ['page-hook.js'], world: 'MAIN' },
      { ...common, id: 'wsd-detector', js: ['scoring.js', 'content.js'], world: 'ISOLATED' },
    ]);
  }).catch((error) => console.error('Registration failed:', error));
  return queue;
}

chrome.runtime.onInstalled.addListener(syncRegistrations);
chrome.runtime.onStartup.addListener(syncRegistrations);
chrome.permissions.onAdded.addListener(syncRegistrations);
chrome.permissions.onRemoved.addListener(syncRegistrations);

const BADGE = { high: ['#d70022', '!!'], suspicious: ['#c25e00', '!'], low: ['#2b7a3f', ''] };

chrome.runtime.onMessage.addListener((message, sender) => {
  const tabId = sender.tab?.id;
  if (message.type !== 'report' || tabId === undefined) return;
  const [color, text] = BADGE[message.report.level] || BADGE.low;
  chrome.action.setBadgeBackgroundColor({ tabId, color }).catch(() => {});
  chrome.action.setBadgeText({ tabId, text }).catch(() => {});
  // Session storage is memory only; it lets the log survive a redirect away.
  chrome.storage.session.set({ ['tab:' + tabId]: message.report }).catch(() => {});
});

chrome.tabs.onRemoved.addListener((tabId) => chrome.storage.session.remove('tab:' + tabId));
