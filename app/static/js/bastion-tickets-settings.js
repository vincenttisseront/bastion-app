/* /admin/tickets/settings — show the Slack fields of the selected mode only.
 * Hidden fields are also disabled so they are not submitted (a browser may
 * autofill them with a saved login without the admin seeing it). */
(function () {
  'use strict';
  var select = document.querySelector('[data-slack-mode]');
  if (!select) return;
  function sync() {
    document.querySelectorAll('[data-slack-for]').forEach(function (el) {
      var off = el.getAttribute('data-slack-for') !== select.value;
      el.hidden = off;
      el.querySelectorAll('input, select, textarea').forEach(function (field) {
        field.disabled = off;
      });
    });
  }
  select.addEventListener('change', sync);
  sync();
})();
