// Test fixture: hides the real fields and draws look-alikes over them.
// It reads nothing and sends nothing. attack.html?variant= selects the technique:
// (none) look-alike inputs, frame, shadow, or latestyle.
setTimeout(() => {
  const form = document.getElementById('checkout');
  const r = form.getBoundingClientRect();
  const variant = new URLSearchParams(location.search).get('variant');
  const layer = document.createElement(variant === 'frame' ? 'iframe' : 'div');
  layer.id = 'demo-overlay';
  layer.style.cssText = `position:absolute;left:${r.left + scrollX}px;top:${r.top + scrollY}px;` +
    `width:${r.width}px;height:${r.height}px;z-index:2147483000;background:#fff`;
  const markup = ['Card number (DEMO)', 'MM/YY (DEMO)', 'CVV (DEMO)'].map((label, i) =>
    `<input name="${['cardnumber', 'expiry', 'cvv'][i]}" placeholder="${label}" style="display:block">`)
    .join('');
  const hideOriginals = () =>
    form.querySelectorAll('input').forEach((input) => { input.style.visibility = 'hidden'; });

  if (variant === 'frame') {
    // Cross-origin frame laid over the real fields, which stay in place.
    layer.src = `http://127.0.0.1:${location.port}/frame.html`;
    layer.style.border = '0';
    document.body.appendChild(layer);
  } else if (variant === 'shadow') {
    const root = layer.attachShadow({ mode: 'open' });
    hideOriginals();
    document.body.appendChild(layer);
    root.innerHTML = markup;
  } else if (variant === 'latestyle') {
    // Added invisible, revealed later by a style change alone.
    layer.innerHTML = markup;
    layer.style.display = 'none';
    document.body.appendChild(layer);
    setTimeout(() => { layer.style.display = 'block'; hideOriginals(); }, 500);
  } else {
    layer.innerHTML = markup;
    hideOriginals();
    document.body.appendChild(layer);
  }
}, 200);
