// websecs — pelindung keamanan background untuk GitHub Pages dan Next.js.
(function (global) {
  'use strict';

  var DEFAULTS = {
    enabled: true,
    consoleWarn: true,
    frameBust: true,
    trustedTypes: false,
    watchDom: true,
    checkResources: true,
    neutralizeJsUrls: true,
    allowedFormHosts: [],
    allowedMessageOrigins: [],
    report: null
  };

  var state = { config: null, observer: null, started: false };
  var reported = new Set();
  var findings = [];

  function emit(level, code, message, detail) {
    var payload = {
      t: new Date().toISOString(),
      level: level,
      code: code,
      message: message,
      detail: detail || null,
      url: global.location ? global.location.href : ''
    };
    findings.push(payload);
    if (findings.length > 200) findings.shift();
    if (state.config && state.config.consoleWarn) {
      var fn = level === 'error' ? console.error : level === 'warn' ? console.warn : console.log;
      fn('[websec] ' + code + ' — ' + message, detail || '');
    }
    if (state.config && typeof state.config.report === 'function') {
      try { state.config.report(payload); } catch (e) { /* reporter tidak boleh merusak halaman */ }
    }
  }

  function once(key, level, code, message, detail) {
    if (reported.has(key)) return;
    reported.add(key);
    emit(level, code, message, detail);
  }

  function sameOrigin(url) {
    try { return new URL(url, global.location.href).origin === global.location.origin; } catch (e) { return false; }
  }

  function isJsUrl(v) { return typeof v === 'string' && /^\s*javascript\s*:/i.test(v); }
  function isMixedHttp(url) {
    return global.location && global.location.protocol === 'https:' && /^http:\/\//i.test(url || '');
  }

  function selfXssWarning() {
    try {
      console.log('%cSTOP%c Jangan tempel kode apa pun ke konsol ini kecuali kamu paham risikonya — kode dari orang asing bisa mengambil alih akun dan data kamu.',
        'font-size:28px;font-weight:bold;color:#d32f2f', 'font-size:14px;color:#333');
    } catch (e) { /* console tidak tersedia */ }
  }

  function frameBust() {
    if (global.top === global.self) return;
    var src = '(frame eksternal)';
    try { src = global.top.location.href; } catch (e) { /* cross-origin: href tidak bisa dibaca */ }
    emit('warn', 'CLICKJACKING', 'Situs dimuat di dalam frame lain; mencoba keluar dari frame.', src);
    try { global.top.location = global.self.location.href; } catch (e) {
      emit('warn', 'CLICKJACKING_BLOCKED', 'Frame-bust diblokir browser (cross-origin).');
    }
  }

  function trustedTypesPolicy() {
    if (!global.trustedTypes || typeof global.trustedTypes.createPolicy !== 'function') return;
    try {
      global.trustedTypes.createPolicy('default', {
        // shortcut: pass-through report-only; ganti dengan sanitizer (DOMPurify) sebelum enforce via CSP/header
        createHTML: function (v) { emit('warn', 'TT_HTML', 'createHTML dipanggil Trusted Types.', String(v).slice(0, 120)); return v; },
        createScript: function (v) { emit('warn', 'TT_SCRIPT', 'createScript dipanggil Trusted Types.', String(v).slice(0, 120)); return v; },
        createScriptURL: function (v) { emit('warn', 'TT_SCRIPTURL', 'createScriptURL dipanggil Trusted Types.', String(v).slice(0, 120)); return v; }
      });
    } catch (e) {
      emit('warn', 'TT_POLICY', 'Default Trusted Types policy tidak bisa dibuat: ' + e.message);
    }
  }

  function inspectNode(node) {
    if (!node || node.nodeType !== 1) return;
    var cfg = state.config || DEFAULTS;
    var tag = node.tagName;

    if (node.attributes) {
      for (var i = 0; i < node.attributes.length; i++) {
        var a = node.attributes[i];
        if (/^on/i.test(a.name)) {
          once('on:' + tag + ':' + a.name, 'warn', 'INLINE_HANDLER', '<' + tag + '> memakai atribut handler inline ' + a.name + '.', a.value.slice(0, 120));
        }
        if ((a.name === 'href' || a.name === 'src' || a.name === 'action') && isJsUrl(a.value)) {
          once('jsurl:' + tag + ':' + a.name, 'error', 'JAVASCRIPT_URL', '<' + tag + '> ' + a.name + ' memakai javascript:.', a.value.slice(0, 120));
          if (cfg.neutralizeJsUrls) node.removeAttribute(a.name);
        }
      }
    }

    if (tag === 'SCRIPT' && node.src) {
      if (isMixedHttp(node.src)) once('mixs:' + node.src, 'error', 'MIXED_SCRIPT', 'Script http:// dimuat di halaman https://.', node.src);
      if (!sameOrigin(node.src) && !node.integrity) once('sri:' + node.src, 'warn', 'SCRIPT_NO_SRI', 'Script cross-origin tanpa integrity (SRI).', node.src);
    }

    var resUrl = node.src || node.href || '';
    if ((tag === 'IMG' || tag === 'LINK' || tag === 'IFRAME') && isMixedHttp(resUrl)) {
      once('mix:' + tag + ':' + resUrl, 'warn', 'MIXED_CONTENT', '<' + tag + '> memuat http:// di halaman https://.', resUrl);
    }

    if (tag === 'IFRAME' || tag === 'OBJECT' || tag === 'EMBED') {
      var embedSrc = String(node.src || node.data || '');
      if (/^\s*(javascript|data:text\/html)/i.test(embedSrc)) {
        once('embed:' + tag + ':' + embedSrc.slice(0, 60), 'error', 'DANGEROUS_EMBED', '<' + tag + '> dengan sumber berbahaya.', embedSrc.slice(0, 120));
        node.removeAttribute(node.getAttribute('src') ? 'src' : 'data');
      }
    }

    if (tag === 'FORM') {
      var action = node.getAttribute('action') || '';
      if (action && !sameOrigin(action)) {
        var host = '';
        try { host = new URL(action, global.location.href).hostname; } catch (e) { /* abaikan action tak valid */ }
        if (cfg.allowedFormHosts.indexOf(host) === -1) {
          once('form:' + action, 'warn', 'FORM_EXTERNAL', 'Form mengirim data ke host eksternal: ' + host + '.', action);
        }
        if (node.querySelector && node.querySelector('input[type="password"]')) {
          once('formpw:' + action, 'error', 'PASSWORD_EXTERNAL_FORM', 'Form berisi password mengirim ke host eksternal: ' + host + '.', action);
        }
      }
    }
  }

  function scanSubtree(root) {
    if (!root || typeof root.querySelectorAll !== 'function') return;
    var all = root.querySelectorAll('*');
    for (var i = 0; i < all.length; i++) inspectNode(all[i]);
    inspectNode(root);
  }

  function watchDom() {
    scanSubtree(global.document.documentElement);
    state.observer = new MutationObserver(function (mutations) {
      mutations.forEach(function (m) {
        if (m.type === 'childList') {
          m.addedNodes.forEach(function (n) {
            if (n.nodeType === 1) { inspectNode(n); scanSubtree(n); }
          });
        } else if (m.type === 'attributes') {
          var attr = m.attributeName || '';
          if (attr === 'href' || attr === 'src' || attr === 'action' || attr === 'data' || attr.indexOf('on') === 0) inspectNode(m.target);
        }
      });
    });
    state.observer.observe(global.document.documentElement, { childList: true, subtree: true, attributes: true });
  }

  function auditServiceWorkers() {
    var nav = global.navigator;
    if (!nav || !nav.serviceWorker || typeof nav.serviceWorker.getRegistrations !== 'function') return;
    nav.serviceWorker.getRegistrations().then(function (regs) {
      regs.forEach(function (r) {
        var w = r.active || r.installing || r.waiting;
        var url = w ? w.scriptURL || '' : '';
        if (url && !sameOrigin(url)) {
          once('sw:' + url, 'error', 'SW_EXTERNAL', 'Service worker dari origin lain terdaftar.', url);
        }
      });
    }).catch(function () { /* daftar service worker tidak terbaca */ });
  }

  function auditMessages() {
    if (typeof global.addEventListener !== 'function') return;
    state.onMessage = function (e) {
      if (!e.origin || e.origin === global.location.origin) return;
      if ((state.config.allowedMessageOrigins || []).indexOf(e.origin) !== -1) return;
      once('msg:' + e.origin, 'warn', 'POSTMESSAGE', 'Pesan postMessage dari origin tak dikenal: ' + e.origin + '.', String(e.data).slice(0, 120));
    };
    global.addEventListener('message', state.onMessage);
  }

  function init(userCfg) {
    state.config = Object.assign({}, state.config || DEFAULTS, userCfg || {});
    if (state.started || !state.config.enabled || !global.document) return api;
    state.started = true;

    if (state.config.consoleWarn) selfXssWarning();
    if (state.config.frameBust) frameBust();
    if (state.config.trustedTypes) trustedTypesPolicy();
    if (state.config.watchDom && typeof MutationObserver !== 'undefined') watchDom();
    else if (state.config.checkResources) scanSubtree(global.document.documentElement);
    auditServiceWorkers();
    auditMessages();

    if (typeof global.open === 'function' && !state.origOpen) {
      state.origOpen = global.open.bind(global);
      global.open = function (url) {
        if (isJsUrl(url) || /^\s*data:/i.test(String(url || ''))) {
          emit('error', 'POPUP_BLOCKED', 'window.open dengan URL berbahaya diblokir.', String(url).slice(0, 120));
          return null;
        }
        return state.origOpen.apply(null, arguments);
      };
    }

    if (typeof global.document.addEventListener === 'function') {
      state.onViolation = function (e) {
        emit('error', 'CSP_VIOLATION', 'CSP memblokir ' + e.blockedURI + '.', e.violatedDirective);
      };
      global.document.addEventListener('securitypolicyviolation', state.onViolation);
    }
    emit('info', 'READY', 'websecs aktif.');
    return api;
  }

  function destroy() {
    if (state.observer) state.observer.disconnect();
    state.observer = null;
    if (state.onMessage) global.removeEventListener('message', state.onMessage);
    if (state.onViolation && global.document) global.document.removeEventListener('securitypolicyviolation', state.onViolation);
    state.onMessage = null;
    state.onViolation = null;
    if (state.origOpen) global.open = state.origOpen;
    state.started = false;
  }

  function features() {
    var c = state.config || DEFAULTS, on = state.started;
    return {
      frameBust: on && c.frameBust,
      domWatch: on && c.watchDom,
      inlineHandler: on && (c.watchDom || c.checkResources),
      jsUrlNeutralize: on && c.neutralizeJsUrls && (c.watchDom || c.checkResources),
      embedBlock: on && (c.watchDom || c.checkResources),
      formWatch: on && (c.watchDom || c.checkResources),
      resourceCheck: on && c.checkResources,
      serviceWorkers: on,
      postMessage: on,
      popupGuard: on,
      trustedTypes: on && c.trustedTypes,
      cspListener: on,
      selfXssWarn: on && c.consoleWarn
    };
  }

  var api = { init: init, destroy: destroy, version: '1.3.0', findings: function () { return findings.slice(); }, features: features };

  if (typeof module !== 'undefined' && module.exports) module.exports = api;
  global.WebSec = api;

  if (global.document) {
    if (global.document.readyState === 'loading') {
      global.document.addEventListener('DOMContentLoaded', function () { init(global.WEBSEC_CONFIG); });
    } else {
      init(global.WEBSEC_CONFIG);
    }
  }
})(typeof window !== 'undefined' ? window : globalThis);
