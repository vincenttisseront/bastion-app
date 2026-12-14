/* /admin/tickets/settings — show the Slack fields of the selected mode only. */
(function () {
  'use strict';
  var select = document.querySelector('[data-slack-mode]');
  if (!select) return;
  function sync() {
    document.querySelectorAll('[data-slack-for]').forEach(function (el) {
      el.hidden = el.getAttribute('data-slack-for') !== select.value;
    });
  }
  select.addEventListener('change', sync);
  sync();
})();
