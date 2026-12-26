/* Popup UI. Page-derived strings are only ever inserted with textContent. */
const $ = (id) => document.getElementById(id);
const ALL_SITES = ['http://*/*', 'https://*/*'];

let tab;
let report = null;
let live = false;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  if (className) node.className = className;
  return node;
}

// ?tab=ID lets the end-to-end test open the popup as an ordinary page.
async function targetTab() {
  const id = Number(new URLSearchParams(location.search).get('tab'));
  if (id) return chrome.tabs.get(id);
  const [active] = await chrome.tabs.query({ active: true, currentWindow: true });
  return active;
}

const webOrigin = () => {
  try {
    const url = new URL(tab.url);
    // Must name one scheme: Chrome rejects *:// against separate http and https entries.
    return /^https?:$/.test(url.protocol) ? `${url.protocol}//${url.hostname}/*` : null;
  } catch {
    return null;
  }
};

async function refresh() {
  tab = await targetTab();
  const origin = webOrigin();
  const allSites = await chrome.permissions.contains({ origins: ALL_SITES });
  const granted = Boolean(origin) && await chrome.permissions.contains({ origins: [origin] });

  let response = null;
  try {
    response = await chrome.tabs.sendMessage(tab.id, { type: 'getReport' });
  } catch { /* no detector in this tab */ }

  live = Boolean(response);
  report = response?.report ??
    (await chrome.storage.session.get('tab:' + tab.id))['tab:' + tab.id] ?? null;

  $('enable-site').hidden = !origin || granted;
  $('enable-all').hidden = allSites;
  $('scan').hidden = !origin || live;
  $('reload').hidden = !granted || live;
  $('disable').hidden = !granted && !allSites;
  $('disable').textContent = allSites ? 'Stop protecting all sites' : 'Stop protecting this site';
  $('highlight').disabled = !live;
  $('highlight').checked = Boolean(response?.highlight);
  $('export').disabled = !report;
  $('copy').disabled = !report;
  render(origin, granted);
}

function render(origin, granted) {
  const badge = $('badge');
  badge.className = 'badge';
  $('events').replaceChildren();

  if (!live) {
    badge.textContent = '–';
    $('status').textContent = 'Not monitoring this tab';
    $('detail').textContent = !origin ? 'Only http and https pages can be monitored.'
      : granted ? 'Reload the tab to start monitoring from page load.'
        : report ? `Showing the last report from ${report.url}` : 'Protect the site, or scan it once.';
  } else {
    badge.textContent = report.score;
    badge.classList.add(report.level);
    const names = { low: 'No likely overlay', suspicious: 'Suspicious overlay', high: 'Likely rogue overlay' };
    $('status').textContent = names[report.level];
    $('detail').textContent = `${report.mode}; ${report.sensitiveFields.length} sensitive field(s), ` +
      `${report.scripts.length} script(s) seen.`;
  }

  for (const event of report?.events ?? []) $('events').append(renderEvent(event));
  if (live && !report.events.length) $('events').append(el('li', 'No overlay events recorded.', 'muted'));
}

function renderEvent(event) {
  const item = el('li', undefined, event.suppressed ? 'suppressed' : event.level);
  item.append(el('strong', `#${event.id} · score ${event.score} · ${event.level}`));
  item.append(el('div', `${new Date(event.time).toLocaleTimeString()} · ` +
    (event.stillOnPage ? 'still on page' : 'gone'), 'muted'));
  item.append(el('code', event.selector));
  const r = event.rect;
  item.append(el('div', `${r.width}×${r.height} at (${r.x}, ${r.y})`, 'muted'));
  if (event.suppressed) item.append(el('div', event.suppressed, 'muted'));

  const reasons = el('ul');
  for (const reason of event.reasons) {
    const sign = reason.points > 0 ? '+' : '';
    reasons.append(el('li', `${sign}${reason.points} ${reason.code}: ${reason.detail}`));
  }
  item.append(reasons);
  if (event.sources.length) {
    item.append(el('div', 'Likely sources:', 'muted'));
    for (const source of event.sources) item.append(el('code', source));
  }
  return item;
}

function reportText() {
  const lines = [`${report.url} · score ${report.score} (${report.level}) · ${report.mode} · detector v${report.version}`];
  for (const e of report.events) {
    const r = e.rect;
    lines.push('',
      `#${e.id} · score ${e.score} · ${e.level}`,
      `${new Date(e.time).toLocaleTimeString()} · ${e.stillOnPage ? 'still on page' : 'gone'}`,
      e.selector,
      `${r.width}×${r.height} at (${r.x}, ${r.y})`);
    if (e.suppressed) lines.push(e.suppressed);
    for (const x of e.reasons) lines.push(`${x.points > 0 ? '+' : ''}${x.points} ${x.code}: ${x.detail}`);
    if (e.sources.length) lines.push('Likely sources:', ...e.sources);
  }
  if (!report.events.length) lines.push('', 'No overlay events recorded.');
  return lines.join('\n');
}

// permissions.request must be the first await after the click.
async function enable(origins) {
  try {
    await chrome.permissions.request({ origins });
    await refresh();
  } catch (error) {
    $('detail').textContent = 'Could not enable protection: ' + error.message;
  }
}

$('enable-site').addEventListener('click', () => enable([webOrigin()]));
$('enable-all').addEventListener('click', () => enable(ALL_SITES));

$('disable').addEventListener('click', async () => {
  const { origins = [] } = await chrome.permissions.getAll();
  const all = origins.some((o) => ALL_SITES.includes(o));
  const host = new URL(tab.url).hostname;
  const mine = all ? origins : origins.filter((o) => o.includes(`://${host}/`));
  if (mine.length) await chrome.permissions.remove({ origins: mine });
  await chrome.tabs.reload(tab.id);
  window.close();
});

$('reload').addEventListener('click', async () => {
  await chrome.tabs.reload(tab.id);
  window.close();
});

$('scan').addEventListener('click', async () => {
  await chrome.scripting.executeScript({
    target: { tabId: tab.id }, files: ['scoring.js', 'content.js'],
  });
  await refresh();
});

$('highlight').addEventListener('change', (e) =>
  chrome.tabs.sendMessage(tab.id, { type: 'highlight', on: e.target.checked }));

$('options').addEventListener('click', () => chrome.runtime.openOptionsPage());

$('copy').addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(reportText());
    $('copy').textContent = 'Copied';
  } catch {
    $('copy').textContent = 'Copy failed';
  }
  setTimeout(() => { $('copy').textContent = 'Copy details'; }, 1500);
});

$('export').addEventListener('click', () => {
  const data = { exportedAt: new Date().toISOString(), ...report };
  const link = el('a');
  link.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' }));
  link.download = `overlay-report-${Date.now()}.json`;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
});

refresh();
