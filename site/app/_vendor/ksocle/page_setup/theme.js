(function () {
  // thème posé avant le premier affichage : préférence auto | light | dark, auto = thème du système
  var p = 'auto', d = document.documentElement;
  try { p = localStorage.getItem('setup.theme') || 'auto'; } catch (e) { p = 'auto'; }
  if (p !== 'light' && p !== 'dark') p = 'auto';
  d.dataset.pref = p;
  d.dataset.theme = p === 'auto' ? (matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light') : p;
})();
