/*
 * Pure scoring rules: no DOM and no chrome.* APIs, so this file runs both as a
 * content script (globalThis.WSDScoring) and under Node for tests.
 */
(function (root) {
  'use strict';

  const WEIGHTS = {
    COVERS_SENSITIVE_FIELD: 35,
    ORIGINAL_FIELD_HIDDEN: 30,
    LOOKALIKE_INPUTS: 25,
    THIRD_PARTY_TARGET: 15,
    FOLLOWS_SCRIPT: 15,
    LARGE_LAYER: 10,
    INDICATOR_MATCH: 40,
    BENIGN_PATTERN: -20,
  };

  const DEFAULT_SETTINGS = { allowDomains: [], allowSelectors: [], indicators: [] };

  const levelFor = (score) => (score >= 60 ? 'high' : score >= 30 ? 'suspicious' : 'low');

  function hostOf(url, base) {
    try {
      return new URL(url, base).hostname.toLowerCase();
    } catch {
      return '';
    }
  }

  // Approximates the registrable domain without shipping the Public Suffix List.
  function siteOf(host) {
    if (!host || /^[\d.]+$/.test(host) || host.includes(':')) return host;
    const parts = host.split('.');
    const twoPartSuffix =
      parts.length > 2 &&
      parts[parts.length - 1].length === 2 &&
      /^(com|co|net|org|gov|edu|ac)$/.test(parts[parts.length - 2]);
    return parts.slice(twoPartSuffix ? -3 : -2).join('.');
  }

  function isThirdParty(url, pageUrl) {
    const host = hostOf(url, pageUrl);
    return Boolean(host) && siteOf(host) !== siteOf(hostOf(pageUrl));
  }

  // Drops credentials, query string and fragment, which can carry personal data.
  function sanitizeUrl(url, base) {
    if (!url) return '';
    try {
      const u = new URL(url, base);
      if (u.protocol === 'data:' || u.protocol === 'blob:' || u.protocol === 'javascript:') {
        return u.protocol + '…';
      }
      return u.protocol + '//' + u.host + u.pathname;
    } catch {
      return '';
    }
  }

  function domainAllowed(host, allowDomains) {
    return Boolean(host) && allowDomains.some((raw) => {
      const domain = raw.trim().toLowerCase().replace(/^\*\./, '');
      return domain !== '' && (host === domain || host.endsWith('.' + domain));
    });
  }

  function matchIndicator(values, indicators) {
    for (const raw of indicators) {
      const needle = raw.trim().toLowerCase();
      if (!needle) continue;
      if (values.some((v) => v && v.toLowerCase().includes(needle))) return raw.trim();
    }
    return null;
  }

  /*
   * signals: {
   *   covers: string[], hiddenOriginals: [{kind, how}], lookalike: string[],
   *   thirdPartyTarget: string|null, injectedBy: string|null,
   *   recentScript: {url, ms}|null, largeLayer: string|null,
   *   benign: string|null, indicatorValues: string[],
   *   pageHost: string, sourceHosts: string[], selectorAllowed: string|null
   * }
   */
  function score(signals, settings = DEFAULT_SETTINGS) {
    const cfg = { ...DEFAULT_SETTINGS, ...settings };
    const reasons = [];
    const add = (code, detail) => reasons.push({ code, points: WEIGHTS[code], detail });
    const unique = (list) => [...new Set(list)].join(', ');

    if (signals.covers?.length) {
      add('COVERS_SENSITIVE_FIELD', 'Sits over: ' + unique(signals.covers));
    }
    if (signals.hiddenOriginals?.length) {
      add('ORIGINAL_FIELD_HIDDEN',
        unique(signals.hiddenOriginals.map((h) => `${h.kind} ${h.how}`)));
    }
    if (signals.lookalike?.length) {
      add('LOOKALIKE_INPUTS', 'Repeats fields found elsewhere: ' + unique(signals.lookalike));
    }
    if (signals.thirdPartyTarget) {
      add('THIRD_PARTY_TARGET', 'Frame or form target: ' + signals.thirdPartyTarget);
    }
    if (signals.injectedBy) {
      add('FOLLOWS_SCRIPT', 'Inserted by third-party script (hint): ' + signals.injectedBy);
    } else if (signals.recentScript) {
      add('FOLLOWS_SCRIPT',
        `Appeared ${signals.recentScript.ms} ms after script: ${signals.recentScript.url}`);
    }
    if (signals.largeLayer) add('LARGE_LAYER', signals.largeLayer);

    const indicator = matchIndicator(signals.indicatorValues || [], cfg.indicators);
    if (indicator) add('INDICATOR_MATCH', 'Matches your indicator: ' + indicator);
    if (signals.benign) add('BENIGN_PATTERN', 'Looks like a ' + signals.benign);

    const total = Math.max(0, Math.min(100, reasons.reduce((sum, r) => sum + r.points, 0)));

    // A script or a third party alone is ordinary web behaviour, not an overlay.
    // Size alone describes carousels and backdrops, so it needs a third party too.
    const has = (code) => reasons.some((r) => r.code === code);
    const overlaySignal =
      ['COVERS_SENSITIVE_FIELD', 'ORIGINAL_FIELD_HIDDEN', 'LOOKALIKE_INPUTS',
        'INDICATOR_MATCH'].some(has) ||
      (has('LARGE_LAYER') && (has('THIRD_PARTY_TARGET') || Boolean(signals.injectedBy)));

    let suppressed = null;
    if (signals.selectorAllowed) {
      suppressed = 'Allowlisted selector: ' + signals.selectorAllowed;
    } else if (domainAllowed(signals.pageHost, cfg.allowDomains)) {
      suppressed = 'Allowlisted page domain: ' + signals.pageHost;
    } else {
      const host = (signals.sourceHosts || []).find((h) => domainAllowed(h, cfg.allowDomains));
      // An indicator hit outranks an allowlisted source.
      if (host && !indicator) suppressed = 'Allowlisted source domain: ' + host;
    }

    return {
      score: total,
      level: levelFor(total),
      reasons,
      suppressed,
      reportable: overlaySignal && total >= 20,
    };
  }

  const api = {
    WEIGHTS, DEFAULT_SETTINGS, levelFor, hostOf, siteOf, isThirdParty,
    sanitizeUrl, domainAllowed, matchIndicator, score,
  };
  root.WSDScoring = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(globalThis);
