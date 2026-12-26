// Test fixture: covers a sign-in form with look-alikes. Reads and sends nothing.
setTimeout(() => {
  const form = document.getElementById('checkout');
  const r = form.getBoundingClientRect();
  const layer = document.createElement('div');
  layer.id = 'demo-login-overlay';
  layer.style.cssText = `position:absolute;left:${r.left + scrollX}px;top:${r.top + scrollY}px;` +
    `width:${r.width}px;height:${r.height}px;z-index:2147483000;background:#fff`;
  layer.innerHTML = '<input name="username" placeholder="Email (DEMO)" style="display:block">' +
    '<input type="password" placeholder="Password (DEMO)" style="display:block">';
  form.querySelectorAll('input').forEach((input) => { input.style.visibility = 'hidden'; });
  document.body.appendChild(layer);
}, 200);
