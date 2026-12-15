/*
 * Vanilla-JS behaviour for the copied ui_library Button / Toggle / Switch styles.
 * Mirrors what the React components do, using the same class names and data attributes.
 *
 *   XU.setLoading(button, true)   -> aria-busy + bars spinner, width preserved, clicks ignored
 *   <button class="xu-tgl" aria-pressed="false" data-xu-toggle>   -> flips aria-pressed on click
 *   Switch needs no JS: it is a real <input type="checkbox" role="switch"> styled by .xu-sw
 */
(function () {
  function wrap(btn) {
    if (btn.querySelector(':scope > .xu-btn-content')) return;
    const content = document.createElement('span');
    content.className = 'xu-btn-content';
    while (btn.firstChild) content.appendChild(btn.firstChild);
    btn.appendChild(content);
  }

  function setLoading(btn, loading, label) {
    wrap(btn);
    const content = btn.querySelector(':scope > .xu-btn-content');
    let loader = btn.querySelector(':scope > .xu-btn-loader');
    if (loading) {
      content.setAttribute('hidden-for-loading', '');
      btn.setAttribute('aria-busy', 'true');
      if (!loader) {
        loader = document.createElement('span');
        loader.className = 'xu-btn-loader';
        loader.innerHTML = '<span class="xu-bars" aria-hidden="true"><i></i><i></i><i></i></span><span class="xu-sr-only"></span>';
        btn.appendChild(loader);
      }
      loader.querySelector('.xu-sr-only').textContent = label || 'Loading';
    } else {
      content.removeAttribute('hidden-for-loading');
      btn.removeAttribute('aria-busy');
      if (loader) loader.remove();
    }
  }

  // While loading a button stays focusable and vivid but ignores clicks (same as Button.tsx), so nothing double-submits.
  document.addEventListener('click', function (e) {
    const btn = e.target.closest('button.xu-btn');
    if (btn && btn.getAttribute('aria-busy') === 'true') { e.preventDefault(); e.stopImmediatePropagation(); }
  }, true);

  document.addEventListener('click', function (e) {
    const t = e.target.closest('button[data-xu-toggle]');
    if (!t || t.disabled) return;
    t.setAttribute('aria-pressed', String(t.getAttribute('aria-pressed') !== 'true'));
    t.dispatchEvent(new CustomEvent('pressedchange', { bubbles: true, detail: { pressed: t.getAttribute('aria-pressed') === 'true' } }));
  });

  window.XU = { setLoading: setLoading };
})();
