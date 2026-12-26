# Web Overlay Detector

A Manifest V3 extension for defensive analysis. It flags elements that scripts place over, or in place of, sensitive form fields (card, CVV, expiry, username, password, address), and records which script probably did it. It reports; it does not block.

## Install

1. Open `chrome://extensions` and turn on **Developer mode**.
2. Choose **Load unpacked** and select this folder. Chrome 121 or later.
3. On a site, open the popup and choose **Protect this site** (or **Protect all sites**), then **Reload tab**.

**Scan now** checks an already loaded page without granting lasting access. It cannot see what happened before the scan, so it has less evidence and scores lower.

## Files

| File | Role |
| --- | --- |
| `manifest.json` | Permissions: `activeTab`, `storage`, `scripting`, plus optional site access |
| `background.js` | Registers the detector on granted sites, sets the badge, keeps each tab's last report |
| `content.js` | DOM observation, field tracking, script timeline, findings, highlighting |
| `page-hook.js` | Runs in the page's world to attribute insertions to a script URL |
| `scoring.js` | Pure scoring rules |
| `popup.html`, `popup.js` | Status, events, highlight toggle, copy as text, JSON export |
| `options.html`, `options.js` | Allowed domains, allowed selectors, indicators |
| `styles.css` | Popup and options styling |

## Scoring

| Reason code | Points |
| --- | --- |
| `COVERS_SENSITIVE_FIELD` | +35 |
| `ORIGINAL_FIELD_HIDDEN` | +30 |
| `LOOKALIKE_INPUTS` | +25 |
| `THIRD_PARTY_TARGET` (frame source or form target) | +15 |
| `FOLLOWS_SCRIPT` (third-party insertion, or within 3 s of a new script) | +15 |
| `LARGE_LAYER` | +10 |
| `INDICATOR_MATCH` | +40 |
| `BENIGN_PATTERN` (cookie banner, tooltip, dropdown) | -20 |

Under 30 is low, 30 to 59 suspicious, 60 and up high. The score is capped at 100. These weights are starting values tuned only against the demo pages, not against real sites.

To cut noise seen on real checkouts, some things do not count:

- Look-alike inputs must be visible inside the element, which must also float, cover or hide a field, come from a third-party script, or submit to another site. A repeated address box needs one of the last four. Repeated hosted payment frames never count.
- A layer with no inputs, frames, buttons or links never counts as covering if clicks pass through it. Otherwise it counts only after 5 seconds, so loading spinners are ignored. Once it has gone it stays in the log, greyed out, but no longer counts.
- A hidden or removed field counts only if what takes its place floats, comes from a third-party script, is a third-party frame, or repeats the hidden inputs.
- A large layer alone is not listed unless it is also from a third party. A very high `z-index` makes a layer large only if it has sensitive inputs, covers a field, or fills a tenth of the window.

Each of these is also a gap a deliberate attacker could use.

A legitimate modal that covers checkout fields scores about 45, because geometrically it is an overlay. Add its selector (for example `#signin`) to the allowlist. A broad selector such as `div` would silence nearly everything.

## Test

```
node --test test/scoring.test.js   # scoring rules
node test/e2e.js                   # real extension in headless Chrome
node test/serve.js                 # demo pages at http://localhost:28000/
```

`e2e.js` uses a temporary profile and a temporary copy of the extension that is granted the demo hosts in advance. It therefore does not exercise the permission prompts.

## Privacy

Field values are never read. Nothing is sent anywhere. URLs in reports lose their query string, fragment and credentials, but paths, element ids and class names are kept, so check an export before sharing it. Reports are held in memory (`storage.session`); settings are stored locally.

## Limitations

- **Cross-origin iframes:** their contents cannot be inspected. Frames are judged by position, attributes and source URL.
- **Top frame only:** overlays created inside an iframe are not monitored.
- **Closed shadow roots** and drawing on `<canvas>` are invisible to the detector.
- **Overlays in the page's own HTML** (a tampered server or template) are treated as part of the page during live monitoring. This also applies to markup written with `document.write`. **Scan now** can still judge them.
- **Attribution is a hint.** The page shares the hook's JavaScript world and can bypass it or forge its events, including to imitate an allowlisted source. Insertion methods the hook does not wrap fall back to timing.
- **A hostile script can evade detection** deliberately, for example by waiting, using very small changes, or removing the extension's highlight.
- **Stylesheet-only reveals** are caught for elements added while monitoring, but not for elements that were already hidden in the page at load.
- **Third-party detection** approximates registrable domains without the Public Suffix List, so shared hosts such as `github.io` count as one site.
- **Field detection** relies on English attribute names and `autocomplete` hints. An email box with no password beside it (the first step of a two-step sign-in) is only recognised if it is marked as a username or login.
- **A redirect** replaces the tab's report once the next monitored page loads. Export before leaving if you need it.

A clean result does not show that a page is safe.
