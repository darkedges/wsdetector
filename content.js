/*
 * Detector (isolated world). Watches the DOM, keeps a script timeline and a
 * record of sensitive fields, and turns suspicious elements into scored
 * findings. Field VALUES are never read.
 */
(() => {
  'use strict';
  if (window.__wsdLoaded) return;
  window.__wsdLoaded = true;

  const S = globalThis.WSDScoring;
  const CORRELATION_MS = 3000;
  const HIGH_Z = 9999;
  const SPINNER_MS = 5000; // how long a cover with no controls may stay unremarked
  const MAX_SCAN = 3000;
  const MAX_SCRIPTS = 200;
  const MAX_FINDINGS = 100;

  // "late" means injected on demand into an already loaded page (Scan now).
  const late = document.readyState !== 'loading';
  let parsing = !late;

  const startedAt = Date.now();
  const scripts = [];              // {url, at, thirdParty, dynamic, via}
  const attribution = new WeakMap(); // element -> script URL from page-hook
  const fields = new Map();        // field element -> record
  const findings = new Map();      // element -> finding
  const baseline = new WeakSet();  // layers already visible before monitoring
  const appeared = new WeakMap();  // element -> time first seen visible
  const pending = new Set();       // inserted but not yet visible
  const dirty = new Set();         // elements to evaluate on the next flush
  const roots = new Set();         // document plus open shadow roots
  let settings = S.DEFAULT_SETTINGS;
  let nextId = 1;
  let flushTimer = null;
  let publishTimer = null;
  let highlightHost = null;
  let highlightOn = false;

  // ---------------------------------------------------------------- helpers

  const isElement = (n) => n && n.nodeType === 1;

  // Parent across shadow boundaries.
  const parentOf = (el) => el.parentElement || el.getRootNode()?.host || null;

  function composedContains(ancestor, node) {
    for (let n = node; n; n = parentOf(n)) if (n === ancestor) return true;
    return false;
  }

  function deepQuery(root, selector, out = []) {
    if (isElement(root) && root.matches(selector)) out.push(root);
    out.push(...root.querySelectorAll(selector));
    const all = root.querySelectorAll('*');
    for (let i = 0; i < all.length && i < MAX_SCAN; i++) {
      if (all[i].shadowRoot) deepQuery(all[i].shadowRoot, selector, out);
    }
    if (isElement(root) && root.shadowRoot) deepQuery(root.shadowRoot, selector, out);
    return out;
  }

  // Rectangle in document coordinates, so it survives scrolling.
  function docRect(el) {
    const r = el.getBoundingClientRect();
    return {
      x: r.left + window.scrollX, y: r.top + window.scrollY,
      width: r.width, height: r.height,
    };
  }

  const area = (r) => r.width * r.height;

  function overlapRatio(target, cover) {
    const w = Math.min(target.x + target.width, cover.x + cover.width) - Math.max(target.x, cover.x);
    const h = Math.min(target.y + target.height, cover.y + cover.height) - Math.max(target.y, cover.y);
    return w > 0 && h > 0 ? (w * h) / area(target) : 0;
  }

  // Returns why an element cannot be seen, or null when it can.
  function hiddenReason(el) {
    if (!el.isConnected) return 'removed';
    const style = getComputedStyle(el);
    if (!el.checkVisibility({ visibilityProperty: true })) return 'hidden';
    if (!el.checkVisibility({ opacityProperty: true })) return 'made transparent';
    const r = docRect(el);
    if (r.width < 2 || r.height < 2) return 'collapsed to zero size';
    if (style.position !== 'static' && (r.x + r.width <= 0 || r.y + r.height <= 0)) {
      return 'moved off screen';
    }
    return null;
  }

  // A transparent layer still swallows clicks and keystrokes, so it counts.
  function isPresent(el) {
    const why = hiddenReason(el);
    return !why || (why === 'made transparent' && getComputedStyle(el).pointerEvents !== 'none');
  }

  function effectiveZ(el) {
    let z = 0;
    for (let n = el; n; n = parentOf(n)) {
      const value = parseInt(getComputedStyle(n).zIndex, 10);
      if (value > z) z = value;
    }
    return z;
  }

  const isLayer = (el) => /^(fixed|absolute|sticky)$/.test(getComputedStyle(el).position);

  function describe(el) {
    const parts = [];
    for (let n = el; n && parts.length < 5; n = parentOf(n)) {
      let part = n.localName;
      if (n.id) {
        parts.unshift(part + '#' + CSS.escape(n.id));
        break;
      }
      const cls = typeof n.className === 'string' && n.className.trim().split(/\s+/)[0];
      if (cls) part += '.' + CSS.escape(cls);
      const twins = n.parentElement
        ? Array.from(n.parentElement.children).filter((c) => c.localName === n.localName)
        : [];
      if (twins.length > 1) part += `:nth-of-type(${twins.indexOf(n) + 1})`;
      parts.unshift(part);
    }
    return parts.join(' > ');
  }

  // ------------------------------------------------------- sensitive fields

  const FIELD_PATTERNS = [
    ['card number', /cc-?num|card.?(number|num\b|no\b)|creditcard|\bpan\b/],
    ['security code', /cvv|cvc|csc|security.?code/],
    ['expiry', /cc-?exp|expir|exp.?(date|month|year)|mm ?\/ ?yy/],
    ['password', /password|passwd/],
    ['address', /street|address|postcode|postal|zip.?code|\bzip\b/],
    ['card name', /cc-?name|name.?on.?card|card.?holder/],
  ];

  function fieldKind(el) {
    const tag = el.localName;
    const hint = ['autocomplete', 'name', 'id', 'placeholder', 'aria-label', 'title']
      .map((a) => el.getAttribute(a) || '').join(' ').toLowerCase();

    if (tag === 'iframe') {
      // Hosted payment fields live in frames we cannot look inside.
      return /card|payment|checkout|cvv|cvc|secure.?(field|input|pay)/.test(
        hint + ' ' + S.sanitizeUrl(el.getAttribute('src'), location.href).toLowerCase())
        ? 'payment frame' : null;
    }
    if (!/^(input|select|textarea)$/.test(tag)) return null;
    const type = (el.getAttribute('type') || '').toLowerCase();
    if (/^(hidden|submit|button|checkbox|radio|image|reset|search)$/.test(type)) return null;
    if (type === 'password') return 'password';
    const match = FIELD_PATTERNS.find(([, pattern]) => pattern.test(hint));
    if (match) return match[0];
    return isUsername(el, type, hint) ? 'username' : null;
  }

  function isUsername(el, type, hint) {
    if (el.localName !== 'input' || !/^(|text|email|tel)$/.test(type)) return false;
    if (/user.?name|user.?id|login.?(id|name|email|user)|\buser\b/.test(hint)) return true;
    // An email or "login" box counts only beside a password, not in a newsletter form.
    if (type !== 'email' && !/e-?mail|login/.test(hint)) return false;
    const scope = el.closest('form') || el.parentElement?.parentElement;
    return Boolean(scope?.querySelector('input[type="password" i]'));
  }

  const CARD_KINDS = new Set(['card number', 'security code', 'expiry', 'card name', 'payment frame']);
  const sameKind = (a, b) =>
    a === b || (CARD_KINDS.has(a) && CARD_KINDS.has(b) && (a === 'payment frame' || b === 'payment frame'));

  const FIELD_SELECTOR = 'input,select,textarea,iframe';

  function trackFields(root) {
    for (const el of deepQuery(root, FIELD_SELECTOR)) {
      if (fields.has(el)) continue;
      const kind = fieldKind(el);
      if (!kind) continue;
      const visible = !hiddenReason(el);
      fields.set(el, {
        kind, visible, rect: visible ? docRect(el) : null,
        firstSeen: Date.now(), hiddenAt: 0, how: null,
      });
    }
  }

  // Refreshes visibility and reports whether any field has just disappeared.
  function checkFields() {
    let lost = false;
    for (const [el, record] of fields) {
      const why = hiddenReason(el);
      if (!why) {
        Object.assign(record, { visible: true, rect: docRect(el), hiddenAt: 0, how: null });
      } else if (record.visible) {
        Object.assign(record, { visible: false, hiddenAt: Date.now(), how: why });
        lost = true;
      }
    }
    return lost;
  }

  // --------------------------------------------------------- script timeline

  function addScript(rawUrl, { dynamic, via }) {
    const url = rawUrl === 'inline' ? 'inline' : S.sanitizeUrl(rawUrl, location.href);
    if (!url || url.startsWith('chrome-extension:')) return;
    const known = url !== 'inline' && scripts.find((s) => s.url === url);
    if (known) {
      known.dynamic ||= dynamic;
      known.via ||= via ? S.sanitizeUrl(via) : null;
      return;
    }
    scripts.push({
      url,
      at: Date.now(),
      thirdParty: url !== 'inline' && S.isThirdParty(url, location.href),
      dynamic,
      via: via ? S.sanitizeUrl(via) : null,
    });
    if (scripts.length > MAX_SCRIPTS) scripts.shift();
    schedulePublish();
  }

  function noteScript(el) {
    const via = attribution.get(el) || null;
    const src = el.getAttribute('src');
    addScript(src || 'inline', { dynamic: Boolean(via) || !parsing, via });
  }

  try {
    new PerformanceObserver((list) => {
      for (const entry of list.getEntries()) {
        if (entry.initiatorType === 'script') addScript(entry.name, { dynamic: false, via: null });
      }
    }).observe({ type: 'resource', buffered: true });
  } catch { /* resource timing unavailable */ }

  // The latest dynamic or third-party script that ran shortly before `at`.
  function recentScript(at) {
    for (let i = scripts.length - 1; i >= 0; i--) {
      const s = scripts[i];
      const age = at - s.at;
      if (age >= 0 && age <= CORRELATION_MS && (s.dynamic || s.thirdParty)) {
        return { url: s.url === 'inline' && s.via ? `inline, added by ${s.via}` : s.url, ms: age };
      }
    }
    return null;
  }

  // ------------------------------------------------------------- evaluation

  function benignShape(el, rect, hasInputs) {
    if (hasInputs) return null;
    const role = el.getAttribute('role');
    const names = `${el.id} ${el.getAttribute('class') || ''} ${el.getAttribute('aria-label') || ''}`;
    const viewport = window.innerWidth * window.innerHeight;
    if ((role === 'tooltip' || /tooltip|popover/i.test(names)) && area(rect) < 60000) return 'tooltip';
    if (role === 'listbox' || role === 'menu') return 'dropdown list';
    if (area(rect) < viewport * 0.5 &&
        /cookie|consent|gdpr/i.test(names + ' ' + el.textContent.slice(0, 500))) {
      return 'cookie banner';
    }
    return null;
  }

  // Is `el` painted above `field`? Falls back to "yes" when it cannot be tested.
  function paintsAbove(el, field, rect) {
    if (!field.isConnected || getComputedStyle(el).pointerEvents === 'none') return true;
    const x = rect.x - window.scrollX + rect.width / 2;
    const y = rect.y - window.scrollY + rect.height / 2;
    if (x < 0 || y < 0 || x >= window.innerWidth || y >= window.innerHeight) return isLayer(el);
    for (const hit of document.elementsFromPoint(x, y)) {
      let node = hit;
      while (node.shadowRoot) {
        const inner = node.shadowRoot.elementFromPoint(x, y);
        if (!inner || inner === node || inner.getRootNode() !== node.shadowRoot) break;
        node = inner;
      }
      if (composedContains(el, node)) return true;
      if (node === field) return false;
    }
    return false;
  }

  function collectSignals(el, at) {
    const rect = docRect(el);
    const inner = deepQuery(el, FIELD_SELECTOR).filter((f) => fieldKind(f));
    // Only inputs the user can see inside this element can pass for real ones,
    // which leaves out the forms tucked inside closed header menus.
    const innerKinds = inner
      .filter((f) => !hiddenReason(f) && overlapRatio(docRect(f), rect) >= 0.5)
      .map(fieldKind);
    const covers = [];
    const hiddenOriginals = [];
    const lookalike = new Set();
    const overlaid = isLayer(el) || effectiveZ(el) >= HIGH_Z;
    const injectedBy = attribution.get(el) || null;
    const injectedThirdParty = injectedBy && S.isThirdParty(injectedBy, location.href);

    const targets = [];
    if (el.localName === 'iframe' && el.getAttribute('src')) targets.push(el.getAttribute('src'));
    for (const node of deepQuery(el, 'iframe[src],form[action],[formaction]')) {
      targets.push(node.getAttribute('src') || node.getAttribute('action') || node.getAttribute('formaction'));
    }
    const thirdPartyTarget = targets.find((u) => S.isThirdParty(u, location.href));
    // With no controls a layer cannot take typed input. Click-through ones (text
    // box outlines) never count; others (loading masks) only if they linger.
    const controls = 'input,select,textarea,iframe,button,a[href]';
    const bare = !el.matches(controls) && !deepQuery(el, controls).length;
    const decoration = bare && getComputedStyle(el).pointerEvents === 'none';
    const waiting = bare && !decoration && Date.now() - at < SPINNER_MS;

    for (const [field, record] of fields) {
      if (composedContains(el, field)) continue;
      // Several hosted payment frames are normal, so only real inputs can repeat.
      const repeated = innerKinds.filter((k) => k !== 'payment frame' && sameKind(k, record.kind));
      repeated.forEach((k) => lookalike.add(k));
      if (!record.rect) continue;

      const over = overlapRatio(record.rect, rect) >= 0.5;
      if (record.visible) {
        if (over && !decoration && !waiting && paintsAbove(el, field, record.rect)) covers.push(record.kind);
      } else if (Math.abs(record.hiddenAt - at) <= CORRELATION_MS && (over || repeated.length)) {
        // Checkouts hide one step to show the next, and re-rendering removes and
        // re-adds fields. Taking a field's place counts only if the newcomer
        // floats, is third party, or offers the same inputs as hidden ones.
        const takesOver = overlaid || injectedThirdParty ||
          (el.localName === 'iframe' && thirdPartyTarget) ||
          (repeated.length && record.how !== 'removed');
        if (!waiting && takesOver) {
          hiddenOriginals.push({ kind: record.kind, how: record.how });
          if (over) covers.push(record.kind);
        }
      }
    }

    // Pages repeat fields in ordinary layout (gift card, billing address). That
    // only matters if the newcomer also floats, displaces or comes from elsewhere.
    // A hosted frame alone does not count; inputs posting to another site do.
    const postsElsewhere = deepQuery(el, 'form[action],[formaction]').some((node) =>
      S.isThirdParty(node.getAttribute('formaction') || node.getAttribute('action'), location.href));
    if (!overlaid && !covers.length && !hiddenOriginals.length &&
        !injectedThirdParty && !postsElsewhere) {
      lookalike.clear();
    }
    // Delivery and pickup searches repeat address boxes even in floating panels.
    if (!covers.length && !hiddenOriginals.length && !injectedThirdParty && !postsElsewhere) {
      lookalike.delete('address');
    }

    const viewport = window.innerWidth * window.innerHeight;
    const z = effectiveZ(el);
    let largeLayer = null;
    // A very high z-index alone also describes chat buttons and rating badges, so
    // a small layer also needs sensitive inputs or a field underneath it.
    const risky = inner.length > 0 || covers.length > 0;
    if (overlaid && z >= HIGH_Z && area(rect) > 2500 && (risky || area(rect) >= viewport * 0.1)) {
      largeLayer = `z-index ${z}`;
    } else if (isLayer(el) && getComputedStyle(el).position !== 'sticky' && area(rect) >= viewport * 0.5) {
      largeLayer = `${getComputedStyle(el).position} layer over at least half the viewport`;
    }

    const script = recentScript(at);
    const sources = [injectedBy && S.sanitizeUrl(injectedBy), script?.url,
      ...targets.map((u) => S.sanitizeUrl(u, location.href))].filter(Boolean);

    return {
      waiting,
      bare,
      covers,
      hiddenOriginals,
      lookalike: [...lookalike],
      thirdPartyTarget: thirdPartyTarget ? S.sanitizeUrl(thirdPartyTarget, location.href) : null,
      injectedBy: injectedThirdParty ? S.sanitizeUrl(injectedBy) : null,
      recentScript: script,
      largeLayer,
      benign: benignShape(el, rect, inner.length > 0),
      indicatorValues: [...sources, el.id, el.getAttribute('class')].filter(Boolean),
      pageHost: location.hostname,
      sourceHosts: [...new Set([injectedThirdParty ? injectedBy : null, thirdPartyTarget]
        .filter(Boolean).map((u) => S.hostOf(u, location.href)))],
      selectorAllowed: allowedSelector(el),
      sources: [...new Set(sources)],
    };
  }

  function allowedSelector(el) {
    return settings.allowSelectors.find((selector) => {
      try {
        return Boolean(el.closest(selector.trim()));
      } catch {
        return false; // ignore invalid selectors
      }
    }) || null;
  }

  function evaluate(el) {
    if (!el.isConnected || el === highlightHost) return;
    if (!isPresent(el)) {
      appeared.delete(el); // shown again later counts as a new appearance
      pending.add(el);
      return;
    }
    pending.delete(el);
    if (!appeared.has(el)) appeared.set(el, Date.now());

    const signals = collectSignals(el, appeared.get(el));
    if (signals.waiting) pending.add(el); // look again once it has had time to go
    const result = S.score(signals, settings);
    const existing = findings.get(el);
    // Keep the worst observation: overlays often remove themselves or settle.
    if (existing ? result.score < existing.result.score : !result.reportable) return;
    if (!existing && findings.size >= MAX_FINDINGS) return;

    findings.set(el, {
      id: existing?.id ?? nextId++,
      time: existing?.time ?? appeared.get(el),
      tag: el.localName,
      selector: describe(el),
      rect: roundRect(docRect(el)),
      signals,
      result,
    });
    schedulePublish();
    if (highlightOn) drawHighlights();
  }

  const roundRect = (r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, Math.round(v)]));

  // Elements within a changed subtree that could act as an overlay.
  function candidatesIn(root) {
    const all = [root, ...root.querySelectorAll('*')];
    if (root.shadowRoot) all.push(...root.shadowRoot.querySelectorAll('*'));
    const out = [];
    for (let i = 0; i < all.length && i < MAX_SCAN; i++) {
      const el = all[i];
      if (el === document.body || el === document.documentElement) continue;
      if (/^(script|style|link|meta|head|title|br)$/.test(el.localName)) continue;
      const container = /^(div|section|aside|dialog|iframe|form)$/.test(el.localName) ||
        el.localName.includes('-');
      if (el.localName === 'iframe' || isLayer(el) ||
          (container && el.querySelector('input,select,iframe'))) {
        out.push(el);
      }
      if (el.shadowRoot) watchRoot(el.shadowRoot);
    }
    return out;
  }

  // ------------------------------------------------------ mutation handling

  function scheduleFlush() {
    flushTimer ??= setTimeout(flush, 100);
  }

  function flush() {
    flushTimer = null;
    const changed = [...dirty];
    dirty.clear();
    for (const el of changed) if (el.isConnected) trackFields(el);
    const lost = checkFields();
    for (const el of changed) {
      if (!el.isConnected) continue;
      for (const candidate of candidatesIn(el)) {
        if (!baseline.has(candidate)) evaluate(candidate);
      }
    }
    for (const el of [...pending]) {
      if (!el.isConnected) pending.delete(el);
      else evaluate(el);
    }
    if (lost) reevaluateRecent();
    schedulePublish();
  }

  // A field vanished: overlays that appeared just before may be the cause.
  function reevaluateRecent() {
    const now = Date.now();
    for (const el of candidatesIn(document.body || document.documentElement)) {
      if (appeared.has(el) && now - appeared.get(el) <= CORRELATION_MS) evaluate(el);
    }
  }

  function onMutations(records) {
    for (const record of records) {
      if (record.type === 'attributes') {
        if (record.target !== highlightHost) dirty.add(record.target);
        continue;
      }
      for (const node of record.removedNodes) {
        if (!isElement(node)) continue;
        // If it comes back, its time on screen starts again.
        appeared.delete(node);
        node.querySelectorAll('*').forEach((child) => appeared.delete(child));
      }
      for (const node of record.addedNodes) {
        if (!isElement(node) || node === highlightHost) continue;
        if (node.localName === 'script') noteScript(node);
        node.querySelectorAll('script').forEach(noteScript);
        // While parsing, only script-inserted nodes are candidates.
        if (!parsing || attribution.has(node)) dirty.add(node);
      }
    }
    scheduleFlush();
  }

  const observer = new MutationObserver(onMutations);

  function watchRoot(root) {
    if (roots.has(root)) return;
    roots.add(root);
    observer.observe(root, {
      childList: true, subtree: true, attributes: true,
      attributeFilter: ['style', 'class', 'hidden', 'open', 'type', 'src', 'action'],
    });
    root.addEventListener('__wsd_attr', onAttribution, true);
    root.addEventListener('__wsd_shadow', onShadow, true);
  }

  function onAttribution(event) {
    const el = event.composedPath()[0];
    if (!isElement(el) || typeof event.detail !== 'string') return;
    const url = event.detail.slice(0, 2000);
    attribution.set(el, url);
    el.querySelectorAll('*').forEach((child) => attribution.set(child, url));
    // Re-inserting or re-rendering makes a baseline element new again.
    baseline.delete(el);
    dirty.add(el);
    scheduleFlush();
  }

  function onShadow(event) {
    const host = event.composedPath()[0];
    if (!host.shadowRoot || host === highlightHost) return;
    watchRoot(host.shadowRoot);
    dirty.add(host);
    scheduleFlush();
  }

  // Record what is already on screen so later style changes are not "new".
  function takeBaseline() {
    parsing = false;
    trackFields(document);
    for (const el of candidatesIn(document.body || document.documentElement)) {
      if (attribution.has(el)) evaluate(el);
      else if (late) evaluate(el); // Scan now: judge what is already there
      else if (isPresent(el)) baseline.add(el);
    }
    schedulePublish();
  }

  // ------------------------------------------------------ report and output

  function buildReport() {
    const list = [...findings.entries()].map(([el, f]) => {
      const result = S.score(
        { ...f.signals, selectorAllowed: el.isConnected ? allowedSelector(el) : f.signals.selectorAllowed },
        settings);
      // Kept in the log, but it offered nothing to type into and is now gone.
      if (f.signals.bare && !(el.isConnected && isPresent(el))) {
        result.suppressed ||= 'Gone, and had no inputs to capture typing';
      }
      return { el, f, result };
    });
    // Report one finding per overlay: drop those inside an equal or worse one.
    const top = list.filter((a) => !list.some((b) =>
      b !== a && b.result.score >= a.result.score && composedContains(b.el, a.el)));

    const events = top.map(({ el, f, result }) => ({
      id: f.id,
      time: new Date(f.time).toISOString(),
      score: result.score,
      level: result.level,
      suppressed: result.suppressed,
      reasons: result.reasons,
      tag: f.tag,
      selector: f.selector,
      rect: f.rect,
      stillOnPage: el.isConnected && isPresent(el),
      sources: f.signals.sources,
    })).sort((a, b) => b.score - a.score);

    const score = Math.max(0, ...events.filter((e) => !e.suppressed).map((e) => e.score));
    return {
      version: chrome.runtime.getManifest().version,
      url: S.sanitizeUrl(location.href),
      monitoringSince: new Date(startedAt).toISOString(),
      mode: late ? 'on-demand scan (earlier activity not seen)' : 'live since page start',
      score,
      level: S.levelFor(score),
      events,
      sensitiveFields: [...fields.values()].map((r) => ({ kind: r.kind, visible: r.visible })),
      scripts: scripts.map((s) => ({ ...s, at: new Date(s.at).toISOString() })),
    };
  }

  function schedulePublish() {
    publishTimer ??= setTimeout(() => {
      publishTimer = null;
      try {
        chrome.runtime.sendMessage({ type: 'report', report: buildReport() }).catch(() => {});
      } catch { /* extension was reloaded */ }
    }, 300);
  }

  function drawHighlights() {
    highlightHost?.remove();
    highlightHost = null;
    if (!highlightOn) return 0;

    highlightHost = document.createElement('div');
    highlightHost.style.cssText =
      'position:fixed;inset:0;z-index:2147483647;pointer-events:none;display:block';
    const shadow = highlightHost.attachShadow({ mode: 'closed' });
    let drawn = 0;
    for (const event of buildReport().events) {
      const el = [...findings].find(([, f]) => f.id === event.id)?.[0];
      if (!el?.isConnected || event.suppressed) continue;
      const r = el.getBoundingClientRect();
      const box = document.createElement('div');
      const colour = event.level === 'high' ? '#d70022' : '#c25e00';
      box.style.cssText = `position:fixed;left:${r.left}px;top:${r.top}px;width:${r.width}px;` +
        `height:${r.height}px;box-sizing:border-box;border:3px dashed ${colour}`;
      const label = document.createElement('span');
      label.textContent = `#${event.id} score ${event.score}`;
      label.style.cssText = `background:${colour};color:#fff;font:12px sans-serif;padding:2px 4px`;
      box.append(label);
      shadow.append(box);
      drawn++;
    }
    document.documentElement.append(highlightHost);
    return drawn;
  }

  addEventListener('scroll', () => highlightOn && drawHighlights(), { passive: true, capture: true });
  addEventListener('resize', () => highlightOn && drawHighlights(), { passive: true });

  chrome.runtime.onMessage.addListener((message, sender, respond) => {
    if (message.type === 'getReport') {
      if (dirty.size) flush();
      respond({ report: buildReport(), highlight: highlightOn });
    } else if (message.type === 'highlight') {
      highlightOn = Boolean(message.on);
      respond({ drawn: drawHighlights() });
    }
  });

  chrome.storage.local.get(S.DEFAULT_SETTINGS).then((stored) => {
    settings = stored;
    schedulePublish();
  });
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== 'local') return;
    for (const [key, change] of Object.entries(changes)) {
      if (key in S.DEFAULT_SETTINGS) settings = { ...settings, [key]: change.newValue ?? [] };
    }
    schedulePublish();
  });

  // ---------------------------------------------------------------- startup

  watchRoot(document);
  // Catches changes with no mutation record, such as stylesheet rule edits.
  setInterval(() => {
    if (parsing) return;
    if (checkFields()) reevaluateRecent();
    for (const el of [...pending]) {
      if (!el.isConnected) pending.delete(el);
      else evaluate(el);
    }
  }, 1000);

  if (late) takeBaseline();
  else document.addEventListener('DOMContentLoaded', () => { flush(); takeBaseline(); }, { once: true });
})();
