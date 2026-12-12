/* Incident desk chat: live polling + fetch post (falls back to plain form). */
(function () {
  'use strict';
  var root = document.querySelector('[data-ticket-chat]');
  if (!root) return;
  var endpoint = root.getAttribute('data-endpoint');
  var selfKind = root.getAttribute('data-self-kind');
  var log = root.querySelector('[data-chat-log]');
  var form = root.querySelector('[data-chat-form]');
  var statusEl = root.querySelector('[data-chat-status]');
  var stateEl = document.querySelector('[data-ticket-status-label]');
  var lastId = parseInt(root.getAttribute('data-last-id') || '0', 10) || 0;
  var timer = null;
  var busy = false;
  var POLL_MS = 5000;
  var HIDDEN_POLL_MS = 30000;
  var t = (window.BastionI18n && window.BastionI18n.t) || function (s) { return s; };

  function scrollEnd() { log.scrollTop = log.scrollHeight; }

  function render(msg) {
    if (msg.id <= lastId) return;
    lastId = msg.id;
    var item = document.createElement('div');
    var self = msg.kind === selfKind;
    item.className = 'tk-msg tk-msg--' + msg.kind + (self ? ' tk-msg--self' : '');
    item.setAttribute('data-msg-id', String(msg.id));
    if (msg.kind !== 'system') {
      var head = document.createElement('div');
      head.className = 'tk-msg-head';
      var who = document.createElement('strong');
      who.textContent = msg.author || '';
      head.appendChild(who);
      if (msg.kind === 'slack') {
        var via = document.createElement('span');
        via.textContent = 'via Slack';
        head.appendChild(via);
      }
      var time = document.createElement('time');
      time.textContent = msg.time || '';
      if (msg.created_at) time.setAttribute('datetime', msg.created_at);
      head.appendChild(time);
      item.appendChild(head);
    }
    var bubble = document.createElement('div');
    bubble.className = 'tk-msg-bubble';
    bubble.textContent = msg.kind === 'system' ? (msg.body + ' · ' + (msg.time || '')) : msg.body;
    item.appendChild(bubble);
    log.appendChild(item);
  }

  function applyState(ticket) {
    if (!ticket) return;
    if (stateEl && ticket.status_label) stateEl.textContent = ticket.status_label;
    if (form && ticket.can_post === false) {
      // Closed meanwhile (agent or Slack): reload to show the closed banner.
      window.location.reload();
    }
  }

  function setStatus(text, isError) {
    if (!statusEl) return;
    statusEl.textContent = text || '';
    statusEl.classList.toggle('is-error', !!isError);
  }

  function poll() {
    if (busy) return schedule();
    fetchNow(false).then(schedule);
  }

  function fetchNow(forceScroll) {
    var nearBottom = forceScroll || log.scrollHeight - log.scrollTop - log.clientHeight < 80;
    return fetch(endpoint + '?after=' + lastId, {
      credentials: 'same-origin',
      headers: { 'Accept': 'application/json', 'X-Requested-With': 'fetch' },
      cache: 'no-store'
    }).then(function (r) {
      if (!r.ok) throw new Error(String(r.status));
      return r.json();
    }).then(function (data) {
      var before = lastId;
      (data.messages || []).forEach(render);
      if (lastId !== before && nearBottom) scrollEnd();
      applyState(data.ticket);
      setStatus('');
    }).catch(function () {
      setStatus(t('Connexion perdue — nouvelle tentative…'), true);
    });
  }

  function schedule() {
    clearTimeout(timer);
    timer = setTimeout(poll, document.hidden ? HIDDEN_POLL_MS : POLL_MS);
  }

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) { clearTimeout(timer); poll(); }
  });

  if (form) {
    var textarea = form.querySelector('textarea[name="body"]');
    var button = form.querySelector('button[type="submit"]');
    textarea.addEventListener('keydown', function (ev) {
      if (ev.key === 'Enter' && !ev.shiftKey && !ev.isComposing) {
        ev.preventDefault();
        if (typeof form.requestSubmit === 'function') form.requestSubmit();
        else button.click();
      }
    });
    form.addEventListener('submit', function (ev) {
      ev.preventDefault();
      var text = (textarea.value || '').trim();
      if (!text || busy) return;
      busy = true;
      button.disabled = true;
      fetch(endpoint, {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json', 'X-Requested-With': 'fetch' },
        body: new FormData(form)
      }).then(function (r) {
        return r.json().then(function (data) { return { ok: r.ok, data: data }; });
      }).then(function (res) {
        if (!res.ok) throw new Error(res.data && res.data.error || 'error');
        textarea.value = '';
        setStatus('');
        // Fetch from lastId: also brings lines others posted meanwhile, in order.
        return fetchNow(true);
      }).catch(function (err) {
        setStatus(err && err.message && err.message !== 'error' ? err.message : t('Envoi impossible.'), true);
      }).then(function () {
        busy = false;
        button.disabled = false;
        textarea.focus();
      });
    });
  }

  scrollEnd();
  schedule();
})();
