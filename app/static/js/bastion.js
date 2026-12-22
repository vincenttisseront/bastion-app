document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('.alert.auto-close, .alert[data-dismiss]').forEach(function (el) {
    setTimeout(function () {
      el.style.transition = 'opacity .4s,max-height .4s';
      el.style.opacity = '0';
      el.style.maxHeight = '0';
      el.style.overflow = 'hidden';
      setTimeout(function () { el.remove(); }, 400);
    }, 4000);
  });

  document.querySelectorAll('.alert-close').forEach(function (btn) {
    btn.addEventListener('click', function () {
      var alert = btn.closest('.alert');
      if (alert) alert.remove();
    });
  });

  document.querySelectorAll('[data-confirm]').forEach(function (el) {
    el.addEventListener('click', function (e) {
      if (el.dataset.bastionConfirmOk === '1') {
        el.dataset.bastionConfirmOk = '';
        return;
      }
      // Forms use the submit interceptor below.
      if (el.tagName === 'FORM') return;
      e.preventDefault();
      e.stopPropagation();
      var msg = el.dataset.confirm || BastionI18n.t('Confirmer cette action ?');
      if (!window.bastionConfirm) return;
      window
        .bastionConfirm({
          title: el.dataset.confirmTitle || BastionI18n.t('Confirmation'),
          message: msg,
          confirmLabel: el.dataset.confirmLabel || BastionI18n.t('Confirmer'),
          danger: el.dataset.confirmDanger !== '0',
        })
        .then(function (ok) {
          if (!ok) return;
          el.dataset.bastionConfirmOk = '1';
          if (el.tagName === 'A' || el.tagName === 'BUTTON' || el.type === 'submit') {
            el.click();
          }
        });
    });
  });

  // Forms: data-confirm on <form> intercepts submit (replaces onsubmit="return confirm(...)").
  document.addEventListener(
    'submit',
    function (e) {
      var form = e.target;
      if (!form || form.tagName !== 'FORM') return;
      if (form.dataset.bastionConfirmOk === '1') {
        form.dataset.bastionConfirmOk = '';
        return;
      }
      var msg = form.dataset.confirm;
      if (!msg) return;
      e.preventDefault();
      e.stopPropagation();
      // data-confirm-typed="<text>": the user must type <text> (e.g. an app slug) to confirm.
      var typed = form.dataset.confirmTyped;
      var ask = typed
        ? window.bastionConfirmTyped && function () {
            return window.bastionConfirmTyped({
              title: form.dataset.confirmTitle || BastionI18n.t('Confirmation'),
              label: form.dataset.confirmTypedLabel || '',
              message: msg,
              expected: typed,
              confirmLabel: form.dataset.confirmLabel || BastionI18n.t('Confirmer'),
            });
          }
        : window.bastionConfirm && function () {
            return window.bastionConfirm({
              title: form.dataset.confirmTitle || BastionI18n.t('Confirmation'),
              message: msg,
              confirmLabel: form.dataset.confirmLabel || BastionI18n.t('Confirmer'),
              danger: form.dataset.confirmDanger !== '0',
            });
          };
      if (!ask) return;
      ask().then(function (ok) {
        if (!ok) return;
        form.dataset.bastionConfirmOk = '1';
        if (typeof form.requestSubmit === 'function') form.requestSubmit();
        else form.submit();
      });
    },
    true
  );

  var search = document.getElementById('app-search');
  if (search && window.BastionFuzzy) {
    window.BastionFuzzy.init({
      inputId: 'app-search',
      itemSelector: '[data-searchable]',
      getKey: function (el) {
        return (el.dataset && el.dataset.fuzzyKey) || el.textContent || '';
      },
    });
  }

  // Deep-link from global search: /apps#app-{slug}
  (function highlightAppFromHash() {
    var raw = (location.hash || '').replace(/^#/, '');
    if (!raw || raw.indexOf('app-') !== 0) return;
    var tile = document.getElementById(raw);
    if (!tile || !tile.classList.contains('app-tile')) return;
    try {
      tile.scrollIntoView({ behavior: 'smooth', block: 'center' });
    } catch (err) {
      tile.scrollIntoView(true);
    }
    tile.classList.add('app-tile--highlight');
    window.setTimeout(function () {
      tile.classList.remove('app-tile--highlight');
    }, 2000);
  })();

  initSidebarNav();

  var sidebarSearch = document.getElementById('sidebar-search');
  if (sidebarSearch) {
    sidebarSearch.addEventListener('input', function () {
      filterSidebarNav(sidebarSearch.value);
    });
  }

  document.querySelectorAll('.filter-chip[data-filter], .sev-chip[data-filter]').forEach(function (chip) {
    chip.addEventListener('click', function () {
      var group = chip.closest('.filter-group, .severity-filter');
      if (group) {
        group.querySelectorAll('.filter-chip, .sev-chip').forEach(function (c) {
          c.classList.remove('active');
        });
      }
      chip.classList.add('active');
      var filter = chip.dataset.filter;
      document.querySelectorAll('[data-mode], [data-severity]').forEach(function (el) {
        var mode = el.dataset.mode || el.dataset.severity;
        el.style.display = filter === 'all' || mode === filter ? '' : 'none';
      });
      if (window.BastionFuzzy && window.BastionFuzzy.reapplyAll) {
        window.BastionFuzzy.reapplyAll();
      }
    });
  });

  initSlugFromLabel();
  initAccessModeForm();
  initLoginFormAnalyzer();
  initInfraApplyWait();
});

function initInfraApplyWait() {
  var root = document.getElementById('infrastructure-apply-wait');
  if (!root) return;
  var refreshUrl = root.dataset.refreshUrl || '';
  var pollMs = Number.parseInt(root.dataset.pollMs || '2000', 10);
  var startedAt = Number.parseInt(root.dataset.startedAt || '0', 10);
  var elapsedEl = document.getElementById('wait-elapsed');
  var reconnectEl = document.getElementById('wait-reconnecting');
  if (startedAt > 0 && elapsedEl) {
    window.setInterval(function () {
      var sec = Math.max(0, Math.floor(Date.now() / 1000 - startedAt));
      elapsedEl.textContent = String(sec);
    }, 1000);
  }
  if (!refreshUrl) return;
  var delay = Math.max(1000, pollMs);

  // Probe with fetch before navigating: a bare window.location.replace() during
  // a docker rebuild (nginx/bastion-app briefly recreated) hits the browser's
  // own connection-refused interstitial and strands the admin off this page.
  // fetch() lets us catch that network error in script and just retry instead.
  function poll() {
    fetch(refreshUrl, { credentials: 'same-origin', cache: 'no-store' })
      .then(function (res) {
        if (reconnectEl) reconnectEl.hidden = true;
        if (res.ok) {
          window.location.replace(refreshUrl);
          return;
        }
        window.setTimeout(poll, delay);
      })
      .catch(function () {
        if (reconnectEl) reconnectEl.hidden = false;
        window.setTimeout(poll, delay);
      });
  }
  window.setTimeout(poll, delay);
}

/** Strip leading and trailing occurrences of a single character (no regex). */
function stripEdgeChar(str, ch) {
  var s = String(str || '');
  var start = 0;
  var end = s.length;
  while (start < end && s.charAt(start) === ch) start += 1;
  while (end > start && s.charAt(end - 1) === ch) end -= 1;
  return s.slice(start, end);
}

/** Map non [a-z0-9] runs to a single dash without quantified regexes. */
function slugifyAlnumDashes(str) {
  var s = String(str || '');
  var out = '';
  var prevDash = false;
  for (var i = 0; i < s.length; i += 1) {
    var c = s.charAt(i);
    if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')) {
      out += c;
      prevDash = false;
    } else if (!prevDash) {
      out += '-';
      prevDash = true;
    }
  }
  return stripEdgeChar(out, '-');
}

function slugify(str) {
  return slugifyAlnumDashes(
    str.toString().normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim()
  );
}

var SIDEBAR_ACCORDION_KEY = 'bastion-nav-accordion';

function readAccordionState() {
  try {
    var raw = localStorage.getItem(SIDEBAR_ACCORDION_KEY);
    if (!raw) return {};
    var parsed = JSON.parse(raw);
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch (err) {
    return {};
  }
}

function writeAccordionState(state) {
  try {
    localStorage.setItem(SIDEBAR_ACCORDION_KEY, JSON.stringify(state));
  } catch (err) {
    /* ignore quota / private mode */
  }
}

/** Migrate legacy { id: bool, … } → exclusive open id (one group). */
function exclusiveAccordionId(stored) {
  if (!stored || typeof stored !== 'object') return null;
  if (typeof stored.exclusive === 'string' && stored.exclusive) return stored.exclusive;
  var keys = Object.keys(stored);
  for (var i = 0; i < keys.length; i++) {
    if (keys[i] !== 'exclusive' && stored[keys[i]]) return keys[i];
  }
  return null;
}

function initSidebarNav() {
  var root = document.querySelector('[data-sidebar-nav]');
  if (!root) return;

  var accordions = Array.prototype.slice.call(
    root.querySelectorAll('[data-nav-accordion]')
  );
  if (!accordions.length) return;

  function closeOthers(except) {
    accordions.forEach(function (el) {
      if (el !== except && el.open) el.open = false;
    });
  }

  function persistExclusive() {
    var openId = null;
    accordions.forEach(function (el) {
      if (el.open) openId = el.dataset.navAccordion;
    });
    writeAccordionState({ exclusive: openId });
  }

  function applyExclusiveOpen() {
    var activeEl = null;
    accordions.forEach(function (el) {
      if (el.querySelector('.nav-item.active, .nav-group-toggle.is-parent-active')) {
        activeEl = el;
      }
    });
    var restoreId = exclusiveAccordionId(readAccordionState());
    // Suppress toggle handlers while syncing open state (details fire toggle on .open=).
    root.dataset.accordionSyncing = '1';
    accordions.forEach(function (el) {
      if (activeEl) {
        el.open = el === activeEl;
      } else if (restoreId) {
        el.open = el.dataset.navAccordion === restoreId;
      } else {
        el.open = false;
      }
    });
    delete root.dataset.accordionSyncing;
  }

  applyExclusiveOpen();

  // Bind once — initSidebarNav is also called when clearing the filter.
  if (!root.dataset.accordionBound) {
    root.dataset.accordionBound = '1';
    accordions.forEach(function (el) {
      el.addEventListener('toggle', function () {
        if (root.dataset.navFiltering === '1') return;
        if (root.dataset.accordionSyncing === '1') return;
        if (el.open) {
          root.dataset.accordionSyncing = '1';
          closeOthers(el);
          delete root.dataset.accordionSyncing;
        }
        persistExclusive();
      });
    });
  }

  root.querySelectorAll('[data-nav-subgroup]').forEach(function (el) {
    if (el.querySelector('.nav-item.active')) {
      el.open = true;
    }
  });
}

function filterSidebarNav(query) {
  var root = document.querySelector('[data-sidebar-nav]');
  if (!root) return;

  var q = (query || '').trim().toLowerCase();
  var filtering = q.length > 0;
  root.dataset.navFiltering = filtering ? '1' : '0';

  var items = root.querySelectorAll('[data-nav-label]');
  items.forEach(function (item) {
    var label = (item.dataset.navLabel || item.textContent || '').toLowerCase();
    var match = !filtering || label.indexOf(q) !== -1;
    item.hidden = !match;
    item.classList.toggle('is-nav-filter-miss', filtering && !match);
  });

  root.querySelectorAll('[data-nav-subgroup]').forEach(function (group) {
    var childHit = !!group.querySelector('[data-nav-label]:not([hidden])');
    var toggle = group.querySelector('.nav-group-toggle');
    var toggleHit = toggle && !toggle.hidden;
    var show = !filtering || childHit || toggleHit;
    group.hidden = !show;
    if (filtering && show) {
      group.open = true;
    }
  });

  root.querySelectorAll('[data-nav-accordion]').forEach(function (accordion) {
    var hit = !!accordion.querySelector(
      '.nav-accordion-body [data-nav-label]:not([hidden]), [data-nav-subgroup]:not([hidden])'
    );
    accordion.hidden = filtering && !hit;
    accordion.classList.toggle('is-filter-hit', filtering && hit);
    if (filtering && hit) {
      accordion.open = true;
    }
  });

  if (!filtering) {
    root.querySelectorAll('[data-nav-accordion], [data-nav-subgroup], [data-nav-label]').forEach(
      function (el) {
        el.hidden = false;
        el.classList.remove('is-nav-filter-miss', 'is-filter-hit');
      }
    );
    initSidebarNav();
  }
}

function initSlugFromLabel() {
  document.querySelectorAll('[name="slug"][data-mode="create"]').forEach(function (slugInput) {
    var form = slugInput.closest('form');
    if (!form) return;

    var fromName = slugInput.dataset.slugFrom || 'label';
    var labelInput = form.querySelector('[name="' + fromName + '"]');
    if (!labelInput) return;

    var slugManuallyEdited = Boolean(
      slugInput.value && slugInput.value !== slugify(labelInput.value)
    );

    slugInput.addEventListener('input', function () {
      slugManuallyEdited = true;
      slugInput.classList.remove('slug-auto');
    });

    labelInput.addEventListener('input', function () {
      if (slugManuallyEdited) return;
      slugInput.value = slugify(labelInput.value);
      slugInput.classList.toggle('slug-auto', Boolean(slugInput.value));
    });

    slugInput.classList.toggle('slug-auto', Boolean(slugInput.value) && !slugManuallyEdited);
  });
}

var ACCESS_MODE_COPY = {
  sso_gate: {
    upstreamLabel: BastionI18n.t("URL publique de l'application"),
    upstreamHelp: BastionI18n.t(
      "L'utilisateur sera redirigé ici après validation SSO. Aucun proxy."
    ),
    upstreamPlaceholder: 'https://app.example.fr/',
    fqdnLabel: BastionI18n.t('Sous-domaine public'),
    showFqdn: false,
    showLegacyWarn: false,
    showPublicWarn: false
  },
  subdomain_proxy: {
    upstreamLabel: BastionI18n.t('URL backend interne (proxy_pass)'),
    upstreamHelp: BastionI18n.t(
      'Origine du reverse proxy (scheme + host[:port] uniquement). ' +
        'Ne pas mettre /web ni un chemin d’entrée — le navigateur envoie déjà le chemin ' +
        '(ex. https://10.x.x.x/ et non https://10.x.x.x/web/).'
    ),
    upstreamPlaceholder: 'https://10.0.0.50/',
    fqdnLabel: BastionI18n.t('Sous-domaine public'),
    showFqdn: true,
    showLegacyWarn: false,
    showPublicWarn: false
  },
  legacy_path_proxy: {
    upstreamLabel: BastionI18n.t('URL backend interne (proxy_pass)'),
    upstreamHelp: BastionI18n.t(
      'Cible proxifiée sous /proxy/{slug}/ — apps compatibles sous-chemin uniquement.'
    ),
    upstreamPlaceholder: 'http://127.0.0.1:8080/',
    fqdnLabel: BastionI18n.t('Sous-domaine public'),
    showFqdn: false,
    showLegacyWarn: true,
    showPublicWarn: false
  },
  public_proxy: {
    upstreamLabel: BastionI18n.t('URL backend interne (proxy_pass)'),
    upstreamHelp: BastionI18n.t(
      'Origine du reverse proxy (scheme + host[:port]). Pas de chemin /web — URI transparente.'
    ),
    upstreamPlaceholder: 'https://10.0.0.50:3080/',
    fqdnLabel: BastionI18n.t('Domaine public dédié'),
    showFqdn: true,
    showLegacyWarn: false,
    showPublicWarn: true
  }
};

function looksLikeUrlOrPath(raw) {
  return raw.includes('://') || raw.includes('/') || raw.includes('?') || raw.includes('#');
}

function hostnameFromUrlish(raw) {
  var href = raw.includes('://') ? raw : ('https://' + raw);
  try {
    return new URL(href).hostname || '';
  } catch (e) {
    return '';
  }
}

/** Hostname of an absolute URL, or '' if relative/invalid. */
function absoluteUrlHostname(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch (e) {
    return '';
  }
}

function isAllAsciiDigits(s) {
  if (!s) return false;
  for (var i = 0; i < s.length; i += 1) {
    var c = s.charAt(i);
    if (c < '0' || c > '9') return false;
  }
  return true;
}

/** Strip a single trailing :port (not IPv6). Empty string if not host:port. */
function stripTrailingPort(raw) {
  var colon = raw.indexOf(':');
  if (colon <= 0 || raw.includes(':', colon + 1)) return '';
  var hostPart = raw.slice(0, colon);
  return isAllAsciiDigits(raw.slice(colon + 1)) ? hostPart : '';
}

function normalizeHostname(value) {
  var raw = String(value || '').trim().toLowerCase();
  if (!raw) return '';
  if (looksLikeUrlOrPath(raw)) {
    var host = hostnameFromUrlish(raw);
    if (host) return stripEdgeChar(host, '.');
  }
  raw = stripEdgeChar(raw, '.');
  return stripTrailingPort(raw) || raw;
}

function sharedParentDomain(fqdn, portalDomain) {
  var fqdnLabels = normalizeHostname(fqdn).split('.');
  var portalLabels = normalizeHostname(portalDomain).split('.');
  if (!fqdnLabels[0] || !portalLabels[0]) return null;
  var common = [];
  var i = 0;
  while (
    i < fqdnLabels.length &&
    i < portalLabels.length &&
    fqdnLabels[fqdnLabels.length - 1 - i] === portalLabels[portalLabels.length - 1 - i]
  ) {
    common.push(fqdnLabels[fqdnLabels.length - 1 - i]);
    i += 1;
  }
  if (common.length < 2) return null;
  return common.reverse().join('.');
}

// Exported for unit tests / console checks
window.bastionNormalizeHostname = normalizeHostname;
window.bastionSharedParentDomain = sharedParentDomain;

function initAccessModeForm() {
  var form = document.getElementById('app-form');
  if (!form) return;

  var select = form.querySelector('[data-access-mode-select]');
  var labelEl = document.getElementById('upstream-url-label');
  var helpEl = document.getElementById('upstream-url-help');
  var upstreamInput = document.getElementById('upstream_url');
  var fqdnGroup = document.getElementById('public-fqdn-group');
  var fqdnInput = document.getElementById('public_fqdn');
  var fqdnLabelEl = document.getElementById('public-fqdn-label');
  var fqdnCookieWarn = document.getElementById('fqdn-cookie-domain-warning');
  var domainSelect = form.querySelector('[data-public-domain-select]');
  var legacyWarn = document.getElementById('access-mode-legacy-warning');
  var publicWarn = document.getElementById('access-mode-public-warning');
  var rbacWarn = document.getElementById('access-mode-public-rbac-warning');
  var authSection = document.getElementById('auth-mode-section');
  var authSelect = document.querySelector('[data-auth-mode-select]');
  var ssoBridgeGroup = document.getElementById('sso-bridge-group');
  var ssoBridgeSelect = document.querySelector('[data-sso-bridge-select]');
  var portalEntryGroup = document.getElementById('portal-entry-url-group');
  var genericFields = document.getElementById('generic-form-fields');
  var wsseHelp = document.getElementById('generic-wsse-help');
  var analyzeBtn = document.getElementById('btn-analyze-login-form');
  var analyzePanel = document.getElementById('login-form-analyze-panel');
  var labelSso = document.querySelector('[data-portal-entry-label-sso]');
  var labelGeneric = document.querySelector('[data-portal-entry-label-generic]');
  var reqOidc = document.querySelector('[data-portal-entry-req-oidc]');
  var helpSsoTrusted = document.querySelector('[data-portal-entry-help-sso-trusted]');
  var helpSsoOidc = document.querySelector('[data-portal-entry-help-sso-oidc]');
  var helpGeneric = document.querySelector('[data-portal-entry-help-generic]');
  var helpBridgeTrusted = document.querySelector('[data-sso-bridge-help-trusted]');
  var helpBridgeOidc = document.querySelector('[data-sso-bridge-help-oidc]');
  if (!select || !labelEl || !helpEl) return;

  // Managed-domain select (Admin → Domaines): input holds the host part only.
  function effectivePublicFqdn() {
    var raw = (fqdnInput && fqdnInput.value || '').trim();
    var domain = domainSelect ? (domainSelect.value || '').trim() : '';
    if (!domain || !raw) return raw;
    var lower = raw.toLowerCase();
    if (lower === domain || lower.slice(-(domain.length + 1)) === '.' + domain) return raw;
    return raw + '.' + domain;
  }

  function syncPublicDomainPlaceholder() {
    if (!fqdnInput || !domainSelect) return;
    fqdnInput.placeholder = domainSelect.value
      ? (fqdnInput.dataset.placeholderHost || 'app')
      : (fqdnInput.dataset.placeholderFqdn || 'app.example.com');
  }

  function syncFqdnCookieWarning() {
    if (!fqdnCookieWarn || !fqdnInput) return;
    var mode = select.value;
    var fqdn = effectivePublicFqdn();
    var portalDomain = fqdnInput.dataset.portalDomain || '';
    var show =
      mode === 'subdomain_proxy' &&
      fqdn.length > 0 &&
      !sharedParentDomain(fqdn, portalDomain);
    fqdnCookieWarn.hidden = !show;
  }

  function setLabelWithReq(el, text) {
    if (!el) return;
    el.textContent = '';
    el.appendChild(document.createTextNode(String(text || '')));
    el.appendChild(document.createTextNode(' '));
    var req = document.createElement('span');
    req.className = 'req';
    req.textContent = '*';
    el.appendChild(req);
  }

  function applyMode() {
    var mode = select.value;
    var copy = ACCESS_MODE_COPY[mode] || ACCESS_MODE_COPY.sso_gate;
    setLabelWithReq(labelEl, copy.upstreamLabel);
    helpEl.textContent = copy.upstreamHelp;
    if (upstreamInput && copy.upstreamPlaceholder) {
      upstreamInput.placeholder = copy.upstreamPlaceholder;
    }
    if (fqdnGroup) fqdnGroup.hidden = !copy.showFqdn;
    if (fqdnLabelEl) {
      setLabelWithReq(fqdnLabelEl, copy.fqdnLabel);
    }
    var easWrap = document.getElementById('allow-activesync-wrap');
    var easHelp = document.getElementById('allow-activesync-help');
    var showEas = mode === 'subdomain_proxy';
    if (easWrap) easWrap.hidden = !showEas;
    if (easHelp) easHelp.hidden = !showEas;
    var m2mWrap = document.getElementById('m2m-access-wrap');
    if (m2mWrap) m2mWrap.hidden = !showEas;
    var ssoGateWrap = document.getElementById('sso-gate-wrap');
    if (ssoGateWrap) ssoGateWrap.hidden = mode !== 'public_proxy';
    var ipWrap = document.getElementById('ip-filter-wrap');
    if (ipWrap) ipWrap.hidden = mode !== 'subdomain_proxy' && mode !== 'public_proxy';
    var tlsWrap = document.getElementById('upstream-tls-verify-wrap');
    var tlsHelp = document.getElementById('upstream-tls-verify-help');
    var showTls = mode !== 'sso_gate';
    if (tlsWrap) tlsWrap.hidden = !showTls;
    if (tlsHelp) tlsHelp.hidden = !showTls;
    if (legacyWarn) legacyWarn.hidden = !copy.showLegacyWarn;
    if (publicWarn) publicWarn.hidden = !copy.showPublicWarn;
    if (rbacWarn) rbacWarn.hidden = !copy.showPublicWarn;
    if (authSection) {
      authSection.hidden = (mode === 'sso_gate' || mode === 'public_proxy');
    }
    var authNa = document.getElementById('auth-mode-na');
    if (authNa) {
      authNa.hidden = !(mode === 'sso_gate' || mode === 'public_proxy');
    }
    syncFqdnCookieWarning();
  }

  function currentSsoBridge() {
    if (!ssoBridgeSelect) return 'trusted_headers';
    return ssoBridgeSelect.value || 'trusted_headers';
  }

  function applyAuthMode() {
    if (!authSelect) return;
    var mode = authSelect.value;
    var isSso = mode === 'sso' || mode === 'oidc';
    var isGenericForm = mode === 'generic_form';
    var isTeleport = mode === 'teleport';
    var bridge = currentSsoBridge();
    var isAppOidc = isSso && bridge === 'app_oidc';
    if (ssoBridgeGroup) {
      ssoBridgeGroup.hidden = !isSso;
    }
    if (helpBridgeTrusted) helpBridgeTrusted.hidden = !isSso || bridge !== 'trusted_headers';
    if (helpBridgeOidc) helpBridgeOidc.hidden = !isAppOidc;
    if (portalEntryGroup) {
      portalEntryGroup.hidden = !(isSso || isGenericForm);
    }
    if (genericFields) {
      genericFields.hidden = !isGenericForm;
    }
    if (wsseHelp) {
      wsseHelp.hidden = mode !== 'generic_wsse';
    }
    var helpSso = document.querySelector('[data-auth-mode-sso-help]');
    var helpTeleport = document.querySelector('[data-auth-mode-teleport-help]');
    if (helpSso) helpSso.hidden = !isSso;
    if (helpTeleport) helpTeleport.hidden = !isTeleport;
    if (labelSso) labelSso.hidden = !isSso;
    if (labelGeneric) labelGeneric.hidden = !isGenericForm;
    if (reqOidc) reqOidc.hidden = !isAppOidc;
    if (helpSsoTrusted) helpSsoTrusted.hidden = !(isSso && bridge === 'trusted_headers');
    if (helpSsoOidc) helpSsoOidc.hidden = !isAppOidc;
    if (helpGeneric) helpGeneric.hidden = !isGenericForm;
    if (analyzeBtn) {
      analyzeBtn.hidden = !isGenericForm;
      if (!isGenericForm) {
        analyzeBtn.disabled = true;
        if (analyzePanel) {
          analyzePanel.hidden = true;
          analyzePanel.innerHTML = '';
        }
      }
    }
  }

  select.addEventListener('change', applyMode);
  applyMode();
  if (fqdnInput) {
    fqdnInput.addEventListener('input', syncFqdnCookieWarning);
    fqdnInput.addEventListener('change', syncFqdnCookieWarning);
  }
  if (domainSelect) {
    domainSelect.addEventListener('change', function () {
      syncPublicDomainPlaceholder();
      syncFqdnCookieWarning();
    });
    syncPublicDomainPlaceholder();
  }
  if (authSelect) {
    authSelect.addEventListener('change', applyAuthMode);
    applyAuthMode();
  }
  if (ssoBridgeSelect) {
    ssoBridgeSelect.addEventListener('change', applyAuthMode);
  }
}

function initLoginFormAnalyzer() {
  var urlInput = document.getElementById('login_form_url');
  var analyzeBtn = document.getElementById('btn-analyze-login-form');
  var panel = document.getElementById('login-form-analyze-panel');
  if (!urlInput || !analyzeBtn || !panel) return;

  var userInput = document.getElementById('login_username_field');
  var passInput = document.getElementById('login_password_field');
  var methodSelect = document.getElementById('login_http_method');
  var methodHint = document.getElementById('login-http-method-hint');
  var extraInput = document.getElementById('login_extra_fields');
  var lastResult = null;

  function isValidHttpUrl(value) {
    try {
      var u = new URL((value || '').trim());
      return u.protocol === 'http:' || u.protocol === 'https:';
    } catch (e) {
      return false;
    }
  }

  function syncAnalyzeButton() {
    analyzeBtn.disabled = !isValidHttpUrl(urlInput.value);
  }

  function markAutodetected(el, on) {
    if (!el) return;
    el.classList.toggle('is-autodetected', !!on);
  }

  function clearAutodetected() {
    markAutodetected(userInput, false);
    markAutodetected(passInput, false);
    markAutodetected(methodSelect, false);
    markAutodetected(extraInput, false);
    if (methodHint) {
      methodHint.hidden = true;
      methodHint.textContent = '';
    }
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function parseExtraJson() {
    var raw = (extraInput && extraInput.value || '').trim();
    if (!raw) return {};
    try {
      var obj = JSON.parse(raw);
      return obj && typeof obj === 'object' && !Array.isArray(obj) ? obj : {};
    } catch (e) {
      return {};
    }
  }

  function writeExtraJson(obj) {
    if (!extraInput) return;
    var keys = Object.keys(obj);
    extraInput.value = keys.length ? JSON.stringify(obj, null, 2) : '';
    markAutodetected(extraInput, keys.length > 0);
  }

  function syncHiddenExtrasFromChecks() {
    if (!lastResult || !lastResult._appliedForm) return;
    var form = lastResult._appliedForm;
    var extras = parseExtraJson();
    (form.hidden_fields || []).forEach(function (hf) {
      var cb = panel.querySelector('[data-hidden-extra="' + CSS.escape(hf.name) + '"]');
      if (!cb) return;
      if (cb.checked) extras[hf.name] = hf.value;
      else delete extras[hf.name];
    });
    writeExtraJson(extras);
  }

  function applyForm(form, enteredUrl) {
    lastResult = lastResult || {};
    lastResult._appliedForm = form;
    clearAutodetected();

    if (form.username_field && form.username_field.name && userInput) {
      userInput.value = form.username_field.name;
      markAutodetected(userInput, true);
    }
    if (form.password_field && form.password_field.name && passInput) {
      passInput.value = form.password_field.name;
      markAutodetected(passInput, true);
    }
    if (methodSelect) {
      var method = (form.method || 'POST').toUpperCase();
      if (method === 'GET' || method === 'POST') {
        methodSelect.value = method;
        markAutodetected(methodSelect, true);
      }
      if (methodHint) {
        if (!form.method_explicit) {
          methodHint.hidden = false;
          methodHint.textContent = BastionI18n.t(
            "Méthode non explicite dans le HTML — POST supposé par convention (défaut vault). Vérifiez avant d'enregistrer."
          );
        } else {
          methodHint.hidden = true;
          methodHint.textContent = '';
        }
      }
    }

    var html = '';
    html += '<p class="analyze-status alert alert-ok" style="margin:0 0 var(--sp-2)">';
    html += BastionI18n.t("Auto-détecté — vérifiez avant d'enregistrer.");
    html += '</p>';

    if (form.username_field == null) {
      html +=
        '<p class="form-help" style="color:var(--warn)">' +
        BastionI18n.t('Champ utilisateur non détecté — renseignez-le manuellement.') +
        '</p>';
    }

    var action = form.action || '';
    var entered = (enteredUrl || urlInput.value || '').trim();
    var portalDomain = '';
    var fqdnEl = document.getElementById('public_fqdn');
    if (fqdnEl) portalDomain = (fqdnEl.dataset.portalDomain || '').trim().toLowerCase();
    var actionIsPortal = !!(action && portalDomain && absoluteUrlHostname(action) === portalDomain);
    if (action && entered && action !== entered && !actionIsPortal) {
      html +=
        '<p class="form-help">' +
        BastionI18n.t('Action détectée :') +
        ' <span class="mono">' +
        escapeHtml(action) +
        '</span></p>';
      html +=
        '<button type="button" class="btn btn-secondary btn-sm" data-use-detected-action="' +
        escapeHtml(action) +
        '">' +
        BastionI18n.t("Utiliser l'URL détectée à la place") +
        '</button>';
    } else if (actionIsPortal) {
      html += '<p class="form-help" style="color:var(--warn)">';
      html += BastionI18n.t(
        "L'action du formulaire pointe vers le portail Bastion — ignorée (ce n'est pas l'URL de l'application)."
      );
      html += '</p>';
    }

    var hidden = form.hidden_fields || [];
    if (hidden.length) {
      html +=
        '<p class="form-help" style="margin-top:var(--sp-3)">' +
        BastionI18n.t(
          'Champs cachés détectés. Un token CSRF dynamique ne doit pas être ajouté ici — le driver le récupère déjà automatiquement à chaque tentative via un GET préalable. N\'ajoutez ici que des champs à valeur fixe (ex. remember=1).'
        ) +
        '</p>';
      html += '<ul class="analyze-hidden-list">';
      hidden.forEach(function (hf) {
        var checked = hf.likely_dynamic ? '' : ' checked';
        html += '<li>';
        html += '<label class="form-check" style="margin:0">';
        html += '<input type="checkbox" data-hidden-extra="' + escapeHtml(hf.name) + '"' + checked + '> ';
        html += BastionI18n.t('Ajouter aux champs supplémentaires');
        html += '</label>';
        html += ' <span class="mono">' + escapeHtml(hf.name) + '</span>=';
        html += '<span class="mono">' + escapeHtml(hf.value) + '</span>';
        if (hf.likely_dynamic) {
          html +=
            ' <span class="badge badge-warn">' +
            BastionI18n.t('probablement dynamique') +
            '</span>';
        }
        html += '</li>';
      });
      html += '</ul>';
    }

    panel.innerHTML = html;  // nosemgrep: scanoria-js-inner-html -- every dynamic value is HTML-escaped
    panel.hidden = false;

    // Apply default checkbox state to extra fields
    var extras = parseExtraJson();
    hidden.forEach(function (hf) {
      if (!hf.likely_dynamic) extras[hf.name] = hf.value;
      else delete extras[hf.name];
    });
    writeExtraJson(extras);

    panel.querySelectorAll('[data-hidden-extra]').forEach(function (cb) {
      cb.addEventListener('change', syncHiddenExtrasFromChecks);
    });
    var useBtn = panel.querySelector('[data-use-detected-action]');
    if (useBtn) {
      useBtn.addEventListener('click', function () {
        urlInput.value = useBtn.dataset.useDetectedAction || '';
        syncAnalyzeButton();
        useBtn.remove();
      });
    }
  }

  function showFormPicker(forms, enteredUrl) {
    var html =
      '<p class="analyze-status">' +
      BastionI18n.t(
        'Plusieurs formulaires avec mot de passe détectés — choisissez lequel appliquer :'
      ) +
      '</p>';
    forms.forEach(function (form, idx) {
      var label =
        '#' +
        (idx + 1) +
        ' — ' +
        (form.field_count || '?') +
        ' ' +
        BastionI18n.t('champs, action') +
        ' ' +
        (form.action || BastionI18n.t('(page)'));
      html +=
        '<button type="button" class="btn btn-secondary btn-sm analyze-form-choice" data-form-idx="' +
        idx +
        '">' +
        escapeHtml(label) +
        '</button>';
    });
    panel.innerHTML = html;  // nosemgrep: scanoria-js-inner-html -- every dynamic value is HTML-escaped
    panel.hidden = false;
    panel.querySelectorAll('[data-form-idx]').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var idx = Number.parseInt(btn.dataset.formIdx, 10);
        applyForm(forms[idx], enteredUrl);
      });
    });
  }

  analyzeBtn.addEventListener('click', async function () {
    var url = (urlInput.value || '').trim();
    if (!isValidHttpUrl(url)) return;
    clearAutodetected();
    analyzeBtn.disabled = true;
    panel.hidden = false;
    panel.innerHTML =  // nosemgrep: scanoria-js-inner-html -- every dynamic value is HTML-escaped
      '<p class="analyze-status form-help">' +
      BastionI18n.t('Analyse en cours…') +
      '</p>';
    try {
      var resp = await fetch('/admin/apps/analyze-login-form', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
          'X-CSRF-Token': document.querySelector('meta[name="csrf-token"]')?.content || '',
        },
        body: JSON.stringify({
          url: url,
          tls_verify: !!(document.getElementById('upstream_tls_verify') || {}).checked,
        }),
      });
      var data = await resp.json().catch(function () {
        return {};
      });
      if (!resp.ok) {
        panel.innerHTML =  // nosemgrep: scanoria-js-inner-html -- every dynamic value is HTML-escaped
          '<div class="alert alert-warn"><div class="alert-body">' +
          escapeHtml(
            data.message || data.detail || BastionI18n.t('Analyse impossible.')
          ) +
          '</div></div>';
        return;
      }
      lastResult = data;
      var forms = data.forms || [];
      if (forms.length === 1) {
        applyForm(forms[0], url);
      } else if (forms.length > 1) {
        showFormPicker(forms, url);
      } else {
        panel.innerHTML =  // nosemgrep: scanoria-js-inner-html -- every dynamic value is HTML-escaped
          '<div class="alert alert-warn"><div class="alert-body">' +
          BastionI18n.t('Aucun formulaire détecté.') +
          '</div></div>';
      }
    } catch (e) {
      panel.innerHTML =  // nosemgrep: scanoria-js-inner-html -- every dynamic value is HTML-escaped
        '<div class="alert alert-err"><div class="alert-body">' +
        BastionI18n.t("Erreur réseau pendant l'analyse.") +
        '</div></div>';
    } finally {
      syncAnalyzeButton();
    }
  });

  urlInput.addEventListener('input', syncAnalyzeButton);
  urlInput.addEventListener('change', syncAnalyzeButton);
  syncAnalyzeButton();
}

document.addEventListener('DOMContentLoaded', function () {
  document.querySelectorAll('[data-form-accordion]').forEach(function (section) {
    var head = section.querySelector('[data-form-accordion-toggle]');
    var expandBtn = section.querySelector('.ds-accordion-expand');
    if (!head) return;
    if (section.dataset.openDefault != null) {
      section.classList.add('is-open');
      if (expandBtn) expandBtn.setAttribute('aria-expanded', 'true');
    }
    head.addEventListener('click', function () {
      var open = !section.classList.contains('is-open');
      section.classList.toggle('is-open', open);
      if (expandBtn) expandBtn.setAttribute('aria-expanded', open ? 'true' : 'false');
    });
  });
});

/* Off-canvas admin sidebar (< 1024px). Opens from #sidebar-toggle, closes on
   Escape, scrim click, or when the viewport grows back to desktop. Focus moves
   into the drawer on open and back to the toggle on close. */
document.addEventListener('DOMContentLoaded', function () {
  var toggle = document.getElementById('sidebar-toggle');
  var sidebar = document.getElementById('app-sidebar');
  var scrim = document.querySelector('[data-sidebar-scrim]');
  if (!toggle || !sidebar) return;
  var mq = window.matchMedia('(max-width: 1023.98px)');

  function isOpen() { return document.body.classList.contains('sidebar-open'); }

  function setOpen(open, restoreFocus) {
    document.body.classList.toggle('sidebar-open', open);
    toggle.setAttribute('aria-expanded', String(open));
    toggle.setAttribute('aria-label', open ? toggle.dataset.labelClose : toggle.dataset.labelOpen);
    if (open) {
      var target = sidebar.querySelector('.nav-item.active') || sidebar.querySelector('a, input, button');
      if (target) window.setTimeout(function () { target.focus(); }, 60);
    } else if (restoreFocus) {
      toggle.focus();
    }
  }

  toggle.addEventListener('click', function () { setOpen(!isOpen(), false); });
  if (scrim) scrim.addEventListener('click', function () { setOpen(false, true); });
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape' && isOpen() && mq.matches) setOpen(false, true);
  });
  var onChange = function () { if (!mq.matches && isOpen()) setOpen(false, false); };
  if (mq.addEventListener) mq.addEventListener('change', onChange);
  else if (mq.addListener) mq.addListener(onChange);
});
