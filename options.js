const KEYS = Object.keys(WSDScoring.DEFAULT_SETTINGS);
const box = (key) => document.getElementById(key);

chrome.storage.local.get(WSDScoring.DEFAULT_SETTINGS).then((stored) => {
  for (const key of KEYS) box(key).value = stored[key].join('\n');
});

document.getElementById('form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const values = {};
  for (const key of KEYS) {
    values[key] = box(key).value.split('\n').map((line) => line.trim()).filter(Boolean);
  }
  const invalid = values.allowSelectors.filter((selector) => {
    try {
      document.querySelector(selector);
      return false;
    } catch {
      return true;
    }
  });
  const status = document.getElementById('saved');
  if (invalid.length) {
    status.textContent = 'Not saved. Invalid selector: ' + invalid.join(', ');
    return;
  }
  await chrome.storage.local.set(values);
  status.textContent = 'Saved.';
});
