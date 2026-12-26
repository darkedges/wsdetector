/*
 * Runs in the page's own JavaScript world at document_start. It wraps DOM
 * insertion methods and tells the content script which script URL was on the
 * stack. The page shares this world and can bypass or forge these events, so
 * the result is an attribution hint, never proof.
 */
(() => {
  'use strict';
  const FLAG = Symbol.for('wsd.hook');
  if (window[FLAG]) return;
  window[FLAG] = true;

  const EVENT = '__wsd_attr';
  const SHADOW_EVENT = '__wsd_shadow';
  const dispatch = EventTarget.prototype.dispatchEvent;
  const Evt = CustomEvent;
  const WATCHED = /^(DIV|SECTION|ASIDE|DIALOG|IFRAME|SCRIPT|FORM|INPUT|SELECT|STYLE)$|-/;

  // Innermost http(s) frame that is not this extension.
  function caller() {
    const urls = String(new Error().stack).match(/(?:https?|blob|data):[^\s)]+/g) || [];
    return urls.length ? urls[0].replace(/(:\d+){1,2}$/, '') : null;
  }

  function report(nodes) {
    try {
      const url = caller();
      if (!url) return;
      for (const node of nodes) {
        if (node?.nodeType !== 1 || !node.isConnected) continue;
        if (!WATCHED.test(node.nodeName) && !node.firstElementChild) continue;
        dispatch.call(node, new Evt(EVENT, { detail: url, bubbles: false, composed: true }));
      }
    } catch { /* never break the page */ }
  }

  // Fragments are emptied by insertion, so list their children beforehand.
  const expand = (nodes) => nodes.flatMap((n) =>
    n && n.nodeType === 11 ? Array.from(n.children) : [n]);

  function wrap(proto, name, pick) {
    const original = proto?.[name];
    if (typeof original !== 'function') return;
    proto[name] = function (...args) {
      let nodes = [];
      try { nodes = expand(pick(args)); } catch { /* ignore */ }
      const result = original.apply(this, args);
      report(nodes);
      return result;
    };
  }

  wrap(Node.prototype, 'appendChild', (a) => [a[0]]);
  wrap(Node.prototype, 'insertBefore', (a) => [a[0]]);
  wrap(Node.prototype, 'replaceChild', (a) => [a[0]]);
  for (const proto of [Element.prototype, Document.prototype, DocumentFragment.prototype]) {
    wrap(proto, 'append', (a) => a);
    wrap(proto, 'prepend', (a) => a);
  }
  for (const name of ['before', 'after', 'replaceWith']) wrap(Element.prototype, name, (a) => a);
  wrap(Element.prototype, 'insertAdjacentElement', (a) => [a[1]]);

  const originalAdjacentHTML = Element.prototype.insertAdjacentHTML;
  Element.prototype.insertAdjacentHTML = function (position, html) {
    const outside = /^(beforebegin|afterend)$/i.test(position);
    const scope = outside ? this.parentElement : this;
    const before = new Set(scope ? scope.children : []);
    const result = originalAdjacentHTML.call(this, position, html);
    report(Array.from(scope ? scope.children : []).filter((c) => !before.has(c)));
    return result;
  };

  for (const proto of [Element.prototype, ShadowRoot.prototype]) {
    const descriptor = Object.getOwnPropertyDescriptor(proto, 'innerHTML');
    if (!descriptor?.set) continue;
    Object.defineProperty(proto, 'innerHTML', {
      ...descriptor,
      set(value) {
        descriptor.set.call(this, value);
        report(Array.from(this.children));
      },
    });
  }

  // Attaching a shadow root produces no mutation record, so announce it.
  const originalAttach = Element.prototype.attachShadow;
  Element.prototype.attachShadow = function (init) {
    const shadow = originalAttach.call(this, init);
    try {
      if (init?.mode === 'open') {
        queueMicrotask(() => dispatch.call(this,
          new Evt(SHADOW_EVENT, { bubbles: false, composed: true })));
      }
    } catch { /* ignore */ }
    return shadow;
  };
})();
