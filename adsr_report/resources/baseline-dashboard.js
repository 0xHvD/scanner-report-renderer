/* Baseline-Security Scanner dashboard: draws the views from the embedded results (#dashboard-data). No external resources. */
(function () {
  'use strict';

  var D = JSON.parse(document.getElementById('dashboard-data').textContent);
  var L = D.labels;
  var M = D.meta;
  var P = D.posture;
  var byId = {};
  D.results.forEach(function (r) { byId[r.id] = r; });
  var areaById = {};
  D.areas.forEach(function (a) { areaById[a.id] = a; });
  var kindInfo = {};
  D.impl.items.forEach(function (k) { kindInfo[k.kind] = k; });
  var HAS_IMPL = D.impl.enabled;
  var SEV = ['high', 'medium', 'low'];
  /* the display statuses in their sort order: deviation, not configured, review by hand, risk accepted, not assessable, not applicable, met */
  var STATUS = ['fail', 'warn', 'open', 'acc', 'na', 'nr', 'pass'];
  var ORDER = {};
  STATUS.forEach(function (s, i) { ORDER[s] = i; });
  var OPEN = { fail: 1, warn: 1 };
  var NS = 'http://www.w3.org/2000/svg';

  // ------------------------------------------------------------ helpers

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
  function sevLabel(s) { return L['sev' + cap(s)] || s; }
  function sq(status, small) { return '<span class="sq ' + status + (small ? ' sm' : '') + '" aria-hidden="true"></span>'; }
  function statusChip(r) { return '<span class="status-chip">' + sq(r.status, true) + esc(r.label || L[r.status]) + '</span>'; }
  function sevChip(sev) { return '<span class="sev ' + sev + '"><i aria-hidden="true"></i>' + esc(sevLabel(sev)) + '</span>'; }
  function isOpen(r) { return OPEN[r.status] === 1; }
  function num(n) { return Number(n).toLocaleString(M.language === 'de' ? 'de-DE' : 'en-GB'); }
  function nSettings(n) { return num(n) + ' ' + (n === 1 ? L.nSettingsOne : L.nSettings); }
  function tip(title, line) { return ' data-tt="' + esc(title) + '"' + (line ? ' data-tm="' + esc(line) + '"' : ''); }
  function badge(kind) { var k = kindInfo[kind] || kindInfo.Unknown; return '<span class="impl ' + k.css + '"' + tip(k.label, k.text) + '>' + esc(k.label) + '</span>'; }
  function implLine(impl) {
    if (!impl) { return ''; }
    var by = impl.layer ? '<span>' + esc(impl.layer.name) + '</span>' : impl.overridden.length ? '<span>' + esc(impl.overridden[0].layer.name) + ' → ' + esc(impl.overridden[0].value) + '</span>' : '';
    return '<div class="impl-line">' + badge(impl.kind) + by + (impl.confidence !== 'confirmed' ? '<span class="inf">' + esc(impl.confLabel) + '</span>' : '') + '</div>';
  }
  function pct(v) { return v == null ? '–' : v + ' %'; }
  function areaName(id) { var a = areaById[id]; return a ? a.name : id; }
  function areaCss(a) { return a.failed > 0 ? 'fail' : a.notConfigured > 0 ? 'warn' : a.assessed > 0 ? 'pass' : 'na'; }
  function counts(a) { return '✓ ' + a.passed + '  ✗ ' + a.failed + '  ○ ' + a.notConfigured + '  — ' + (a.manual + a.accepted + a.notAssessed + a.notApplicable); }
  function allResults() { return D.results; }

  // ------------------------------------------------------------ export

  function fileBase() {
    var d = new Date();
    var stamp = d.getFullYear() + ('0' + (d.getMonth() + 1)).slice(-2) + ('0' + d.getDate()).slice(-2) + '-' + ('0' + d.getHours()).slice(-2) + ('0' + d.getMinutes()).slice(-2);
    // the beginning of the name comes from the scanner (reportContent.filePrefix)
    return ((M.filePrefix ? M.filePrefix + '-' : '') + M.customer).replace(/[^A-Za-z0-9ÄÖÜäöüß._-]+/g, '_') + '-' + stamp;
  }
  function saveFile(name, content, mime) {
    var url = URL.createObjectURL(new Blob([content], { type: mime }));
    var a = document.createElement('a');
    a.href = url; a.download = name; a.style.display = 'none';
    document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(url); a.remove(); }, 1000);
  }
  function exportColumns() {
    return [L.idCol, L.cisCol, L.area, L.title, L.status, L.severity, L.expected, L.actual, L.implementation, L.gpoCol, L.confidence, L.recCol];
  }
  function exportRows(list) {
    return list.map(function (r) {
      return [r.id, r.cisId, r.areaName, r.title, r.label, sevLabel(r.severity), r.expected, r.actual, r.impl ? r.impl.label : '',
        r.impl && r.impl.layer ? r.impl.layer.name : '', r.impl ? r.impl.confLabel : '', r.recommendation];
    });
  }
  function exportList(format, list) {
    var out = ADSSExport.buildTable(format, { meta: M, labels: L, exportedAt: new Date().toISOString() },
      { id: M.baselineId, title: M.baseline, columns: exportColumns(), rows: exportRows(list), omitted: 0 });
    saveFile(fileBase() + '-' + L.settingsFile + '.' + out.ext, out.content, out.mime);
  }
  function exportBar() {
    return '<div class="export-bar"><span class="lbl">' + esc(L.export) + '</span>' + ADSSExport.formats.map(function (f) {
      return '<button type="button" class="toggle" data-export="' + f + '" title="' + esc(L.export + ': ' + f.toUpperCase()) + '">' + (f === 'md' ? 'Markdown' : f.toUpperCase()) + '</button>';
    }).join('') + '<label class="scope"><input type="checkbox" id="x-scope"> ' + esc(L.exportScope) + '</label></div>';
  }
  var filtered = null;

  var ICON = {
    overview: '<path d="M3 3h6v8H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 13h6v4H3z"/>',
    areas: '<path d="M3 4h14M3 10h14M3 16h14"/><path d="M3 4h2M3 10h2M3 16h2" stroke-width="3"/>',
    settings: '<circle cx="8.5" cy="8.5" r="5"/><path d="M12.5 12.5L17 17"/>',
    impl: '<circle cx="5" cy="5" r="2"/><circle cx="15" cy="5" r="2"/><circle cx="10" cy="15" r="2"/><path d="M6.5 6.5L9 13M13.5 6.5L11 13M7 5h6"/>',
    plan: '<path d="M3 16l4-5 4 2 6-8"/><path d="M13 5h4v4"/>',
    method: '<circle cx="10" cy="10" r="7"/><path d="M10 9v5M10 6v.5"/>'
  };
  function icon(name) { return '<svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">' + ICON[name] + '</svg>'; }

  // ------------------------------------------------------------ shell

  var openCount = D.results.filter(isOpen).length;

  function navItem(route, name, label, count, crit) {
    return '<a class="nav-item" href="#/' + route + '" data-route="' + route + '">' + icon(name) + '<span>' + esc(label) + '</span>' +
      (count != null ? '<span class="n' + (crit ? ' crit' : '') + '" data-badge="' + route + '">' + count + '</span>' : '') + '</a>';
  }

  var side = '<div class="brand">' + (M.subject ? '<div class="kicker">' + esc(M.subject) + '</div>' : '') + '<div class="product">' + esc(M.title) + '</div>' +
    (M.badge ? '<span class="profile">' + esc(M.badge.toUpperCase()) + '</span>' : '') + '<div class="customer">' + esc(M.customer) + '</div>' +
    '<div class="date">' + esc(M.baseline) + '<br>' + esc(M.date) + '</div></div><nav aria-label="' + esc(L.menu) + '">' +
    navItem('overview', 'overview', L.navOverview) +
    navItem('areas', 'areas', L.navAreas, D.areas.length) +
    '<div class="nav-sub">' + D.areas.map(function (a) {
      return '<a class="nav-item" href="#/area/' + encodeURIComponent(a.id) + '" data-route="area/' + esc(a.id) + '" title="' + esc(a.name) + '">' +
        '<span class="code">' + esc(a.id) + '</span>' + sq(areaCss(a), true) + '<span class="label">' + esc(a.name) + '</span><span class="n">' + (a.percent == null ? '–' : a.percent) + '</span></a>';
    }).join('') + '</div>' +
    navItem('settings', 'settings', L.navSettings, openCount, P.high > 0) +
    (HAS_IMPL ? navItem('impl', 'impl', L.navImpl) : '') +
    navItem('plan', 'plan', L.navPlan, D.packages.length) +
    navItem('method', 'method', L.navMethod) +
    '</nav><div class="side-foot"><img alt="' + esc(M.company) + '" src="' + M.logo + '">' + esc(L.confidential) + ' · ' + esc(M.version) + '</div>';

  document.getElementById('app').innerHTML =
    '<div class="spectrum"></div>' +
    '<div class="topbar"><button type="button" id="menu-btn" aria-controls="side" aria-expanded="false">☰ ' + esc(L.menu) + '</button><span class="t">' + esc(M.title) + '</span></div>' +
    '<div class="shell"><aside class="side" id="side">' + side + '</aside><main class="main" id="main" tabindex="-1"></main></div>' +
    '<div class="scrim" id="scrim"></div>' +
    '<aside class="drawer" id="drawer" role="dialog" aria-modal="true" aria-labelledby="dr-title" aria-hidden="true"></aside>' +
    '<div id="tip" role="tooltip"></div>';

  var main = document.getElementById('main');
  var sideEl = document.getElementById('side');
  var drawer = document.getElementById('drawer');
  var scrim = document.getElementById('scrim');
  var tipEl = document.getElementById('tip');
  var menuBtn = document.getElementById('menu-btn');

  menuBtn.addEventListener('click', function () {
    var open = !sideEl.classList.contains('open');
    sideEl.classList.toggle('open', open);
    scrim.classList.toggle('on', open);
    menuBtn.setAttribute('aria-expanded', String(open));
  });

  // ------------------------------------------------------------ routing

  var current = { key: null, path: null, list: [] };

  function parse() {
    var hash = (location.hash || '').replace(/^#\/?/, '');
    var q = hash.indexOf('?');
    var path = q < 0 ? hash : hash.slice(0, q);
    var params = new URLSearchParams(q < 0 ? '' : hash.slice(q + 1));
    return { path: decodeURIComponent(path || 'overview'), params: params };
  }
  function hrefWith(path, params) { var s = params.toString(); return '#/' + path + (s ? '?' + s : ''); }
  function go(path, params) { location.hash = hrefWith(path, params || new URLSearchParams()); }
  function settingsHref(o) { var p = new URLSearchParams(); Object.keys(o).forEach(function (k) { p.set(k, o[k]); }); return hrefWith('settings', p); }
  function setResult(id) {
    var r = parse();
    if (id) { r.params.set('f', id); } else { r.params.delete('f'); }
    location.hash = hrefWith(r.path, r.params);
  }

  function route() {
    var r = parse();
    var viewKey = r.path + '?' + (function () { var p = new URLSearchParams(r.params); p.delete('f'); return p.toString(); })();
    if (viewKey !== current.key) {
      var first = current.key == null;
      current.key = viewKey;
      current.path = r.path;
      render(r);
      if (!first) { window.scrollTo(0, 0); main.focus({ preventScroll: true }); }
      sideEl.classList.remove('open');
      menuBtn.setAttribute('aria-expanded', 'false');
      if (!r.params.get('f')) { scrim.classList.remove('on'); }
    }
    syncDrawer(r.params.get('f'));
  }

  var titles = { overview: L.navOverview, areas: L.navAreas, area: L.area, settings: L.navSettings, impl: L.navImpl, plan: L.navPlan, method: L.navMethod };

  function render(r) {
    var parts = r.path.split('/');
    var view = parts[0];
    hideTip();
    Array.prototype.forEach.call(sideEl.querySelectorAll('.nav-item'), function (a) {
      var on = a.getAttribute('data-route') === r.path;
      a.classList.toggle('on', on);
      if (on) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
    current.list = D.results.map(function (f) { return f.id; });
    filtered = null;
    switch (view) {
      case 'areas': viewAreas(); break;
      case 'area': viewArea(parts.slice(1).join('/')); break;
      case 'settings': viewSettings(r.params); break;
      case 'impl': if (HAS_IMPL) { viewImpl(); } else { viewOverview(); } break;
      case 'plan': viewPlan(); break;
      case 'method': viewMethod(); break;
      default: viewOverview();
    }
    document.title = M.title + ' · ' + (titles[view] || L.navOverview) + ' · ' + M.customer;
  }

  function head(eyebrow, title, right) {
    return '<header class="view-head"><div class="title-row"><div><div class="eyebrow">' + esc(eyebrow) + (M.simulated ? '<span class="sim-banner">' + esc(L.simulationBanner) + '</span>' : '') +
      (!M.fits ? '<span class="sim-banner">' + esc(L.notFitBanner) + '</span>' : '') + '</div><h1>' + esc(title) + '</h1></div></div>' + (right || '') + '</header>';
  }
  function metaRight() { return '<div class="meta">' + esc(M.customer) + '<br>' + esc(M.baseline) + '<br>' + esc(M.date) + '</div>'; }

  // ------------------------------------------------------------ charts

  function donut(index, grade, size) {
    var r = 40, c = 2 * Math.PI * r, share = (index == null ? 0 : index) / 100;
    return '<svg viewBox="0 0 100 100" width="' + size + '" height="' + size + '" role="img" aria-label="' + esc(L.conformity + ': ' + (index == null ? '–' : index) + ' / 100, ' + L.grade + ' ' + grade) + '">' +
      '<circle cx="50" cy="50" r="40" fill="none" stroke="#e8e6e1" stroke-width="9"/>' +
      '<circle cx="50" cy="50" r="40" fill="none" stroke="#6e2dc8" stroke-width="9" stroke-dasharray="' + (c * share).toFixed(2) + ' ' + c.toFixed(2) + '" transform="rotate(-90 50 50)"/>' +
      '<text x="50" y="52" text-anchor="middle" font-family="Arial" font-weight="700" font-size="21" fill="#1a1a1a">' + (index == null ? '–' : index) + '</text>' +
      '<text x="50" y="66" text-anchor="middle" font-family="DM Mono, monospace" font-size="7" fill="#646463">/ 100 · ' + esc(grade) + '</text></svg>';
  }

  function stackSegments(parts, total, width) {
    return parts.filter(function (p) { return p.n > 0; }).map(function (p) {
      return '<i class="' + p.k + '" style="width:' + (width * p.n / total).toFixed(2) + '%"' + tip(p.label, nSettings(p.n)) + '></i>';
    }).join('');
  }
  function statusParts(a) {
    return [{ k: 'fail', n: a.failed, label: L.fail }, { k: 'warn', n: a.notConfigured, label: L.warn }, { k: 'open', n: a.manual, label: L.open }, { k: 'pass', n: a.passed, label: L.pass },
      { k: 'acc', n: a.accepted, label: L.acc }, { k: 'na', n: a.notAssessed, label: L.na }, { k: 'nr', n: a.notApplicable, label: L.nr }];
  }
  function shownStatuses() {
    var n = { fail: P.failed, warn: P.notConfigured, open: P.manual, pass: P.passed, acc: P.accepted, na: P.notAssessed, nr: P.notApplicable };
    return ['fail', 'warn', 'open', 'pass', 'acc', 'na', 'nr'].filter(function (s) { return n[s] > 0 || s === 'fail' || s === 'pass'; });
  }
  function statusLegend(keys) { return '<div class="legend">' + keys.map(function (k) { return '<span>' + sq(k, true) + esc(L[k]) + '</span>'; }).join('') + '</div>'; }

  function areaBars() {
    return D.areas.map(function (a) {
      return '<button type="button" class="stackrow" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.name + ': ' + pct(a.percent)) + '">' +
        '<span class="lbl"><b>' + esc(a.id) + '</b>' + esc(a.name) + '</span><span class="stack"><i class="gp" style="width:' + (a.percent || 0) + '%"' + tip(a.name, L.met + ' ' + pct(a.percent) + '   ' + counts(a)) + '></i></span>' +
        '<span class="val">' + (a.percent == null ? '–' : a.percent) + '</span></button>';
    }).join('');
  }
  function areaStacks() {
    var max = Math.max.apply(null, D.areas.map(function (a) { return a.total; }).concat([1]));
    return D.areas.map(function (a) {
      return '<button type="button" class="stackrow" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.name + ': ' + counts(a)) + '">' +
        '<span class="lbl"><b>' + esc(a.id) + '</b>' + esc(a.name) + '</span><span class="stack">' + stackSegments(statusParts(a), a.total || 1, 100 * (a.total || 1) / max) + '</span>' +
        '<span class="val">' + a.total + '</span></button>';
    }).join('') + statusLegend(shownStatuses());
  }
  function implStack() {
    var total = D.impl.items.reduce(function (n, k) { return n + k.n; }, 0) || 1;
    return '<div class="stack" style="height:22px">' + D.impl.items.filter(function (k) { return k.n > 0; }).map(function (k) {
      return '<i class="' + k.css + '" style="width:' + (100 * k.n / total).toFixed(2) + '%"' + tip(k.label, nSettings(k.n)) + '></i>';
    }).join('') + '</div><table class="data-table" style="margin-top:12px">' + D.impl.items.filter(function (k) { return k.n > 0; }).map(function (k) {
      return '<tr class="click" data-href="' + esc(settingsHref({ impl: k.kind })) + '"><td>' + badge(k.kind) + '</td><td class="num">' + k.n + '</td><td class="num">' + Math.round(100 * k.n / total) + ' %</td></tr>';
    }).join('') + '</table>';
  }
  function barPath(x, y, w, h) {
    var r = Math.min(4, w / 2, h / 2);
    return 'M' + x + ',' + y + 'h' + (w - r) + 'a' + r + ',' + r + ' 0 0 1 ' + r + ',' + r + 'v' + (h - 2 * r) + 'a' + r + ',' + r + ' 0 0 1 -' + r + ',' + r + 'h-' + (w - r) + 'z';
  }
  function severityBars() {
    var data = SEV.map(function (s) { return { s: s, n: D.results.filter(function (f) { return isOpen(f) && f.severity === s; }).length }; });
    var max = Math.max.apply(null, data.map(function (d) { return d.n; }).concat([1]));
    var W = 330, rowH = 34, H = data.length * rowH, lx = 72;
    var s = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(L.openBySeverity) + '">';
    data.forEach(function (d, i) {
      var y = i * rowH, w = (W - lx - 46) * d.n / max;
      s += '<g class="hit" tabindex="0" role="link" data-href="' + esc(settingsHref({ status: 'fail,warn', sev: d.s })) + '"' + tip(sevLabel(d.s), nSettings(d.n)) + ' aria-label="' + esc(sevLabel(d.s) + ': ' + d.n) + '">' +
        '<rect x="0" y="' + y + '" width="' + W + '" height="' + rowH + '" fill="transparent"/>' +
        '<text x="0" y="' + (y + 21) + '" font-size="13" fill="#1a1a1a">' + esc(sevLabel(d.s)) + '</text>' +
        (d.n > 0 ? '<path class="mark" d="' + barPath(lx, y + 8, Math.max(w, 4), 18) + '" style="fill:var(--sev-' + d.s + ')"/>' : '<rect x="' + lx + '" y="' + (y + 16) + '" width="2" height="2" fill="#c9c8c4"/>') +
        '<text x="' + (lx + Math.max(w, 2) + 8) + '" y="' + (y + 21) + '" font-family="DM Mono, monospace" font-size="12" fill="#646463">' + d.n + '</text></g>';
    });
    return s + '</svg>';
  }
  function statusSplit() {
    var n = { fail: P.failed, warn: P.notConfigured, open: P.manual, pass: P.passed, acc: P.accepted, na: P.notAssessed, nr: P.notApplicable };
    var parts = shownStatuses().map(function (k) { return { k: k, n: n[k], label: L[k] }; });
    return '<div class="stack" style="height:22px">' + stackSegments(parts, P.total || 1, 100) + '</div><table class="data-table" style="margin-top:12px">' + parts.map(function (p) {
      return '<tr class="click" data-href="' + esc(settingsHref({ status: p.k })) + '"><td><span class="status-chip">' + sq(p.k, true) + esc(L[p.k]) + '</span></td><td class="num">' + p.n + '</td><td class="num">' +
        Math.round(100 * p.n / (P.total || 1)) + ' %</td></tr>';
    }).join('') + '</table>';
  }

  // ------------------------------------------------------------ settings tables and rows

  function settingTable(list, sortable, sort) {
    if (!list.length) { return '<p class="empty">' + esc(L.noMatch) + '</p>'; }
    function th(key, label, cls) {
      if (!sortable) { return '<th class="' + (cls || '') + '">' + esc(label) + '</th>'; }
      var on = sort && sort.key === key;
      return '<th class="' + (cls || '') + '" aria-sort="' + (on ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none') + '"><button type="button" class="link-btn" style="color:inherit" data-sort="' + key + '">' +
        esc(label) + (on ? (sort.dir > 0 ? ' ↑' : ' ↓') : '') + '</button></th>';
    }
    return '<table class="data-table"><thead><tr>' + th('status', '', '') + th('id', 'ID', '') + th('title', L.title, '') + th('area', L.area, 'hide-sm') + th('severity', L.severity, '') +
      (HAS_IMPL ? th('impl', L.implementation, 'hide-sm') : '') + '</tr></thead><tbody>' + list.map(function (r) {
        return '<tr class="click" data-finding="' + esc(r.id) + '"><td>' + sq(r.status) + '</td><td class="id">' + esc(r.id) + '</td><td><div class="t">' + esc(r.title) + '</div>' +
          '<div class="sub-line">' + esc(L.expected) + ': <b>' + esc(r.expected) + '</b> · ' + esc(L.actual) + ': <b>' + esc(r.actual || '–') + '</b></div></td>' +
          '<td class="hide-sm">' + esc(r.areaName) + '</td><td>' + (isOpen(r) ? sevChip(r.severity) : statusChip(r)) + '</td>' +
          (HAS_IMPL ? '<td class="hide-sm">' + (r.impl ? badge(r.impl.kind) + (r.impl.layer ? '<div class="s">' + esc(r.impl.layer.name) + '</div>' : '') : '') + '</td>' : '') + '</tr>';
      }).join('') + '</tbody></table>';
  }

  function frow(r, compact) {
    if (compact) {
      return '<button type="button" class="frow compact" data-finding="' + esc(r.id) + '"><span class="id">' + esc(r.id) + '</span><span>' + sq(r.status, true) + '</span><h4>' + esc(r.title) + '</h4>' +
        '<span>' + (r.impl ? badge(r.impl.kind) : statusChip(r)) + '</span></button>';
    }
    return '<button type="button" class="frow" data-finding="' + esc(r.id) + '"><span class="id">' + esc(r.id) + '</span><span>' + sq(r.status) + '</span>' +
      '<span><h4>' + esc(r.title) + '</h4><div class="sub-line">' + esc(L.expected) + ': <b>' + esc(r.expected) + '</b> · ' + esc(L.actual) + ': <b>' + esc(r.actual || '–') + '</b></div>' + implLine(r.impl) + '</span>' +
      '<span class="rec"><span class="lbl">' + statusChip(r) + (isOpen(r) ? sevChip(r.severity) : '') + '</span>' + esc(r.recommendation || '—') + '</span></button>';
  }

  // ------------------------------------------------------------ views: overview

  function viewOverview() {
    var kpi = function (k, v, href, cls) { return '<a class="kpi" href="' + esc(href) + '"><div class="k">' + esc(k) + '</div><div class="v ' + (cls || '') + '">' + esc(v) + '</div></a>'; };
    var top = D.results.filter(function (f) { return f.status === 'fail'; }).slice(0, 8);
    var html = head(M.profileTitle, L.managementSummary, metaRight()) + '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="hero"><div class="donut-wrap">' + donut(P.index, P.grade, 190) + '<div class="cap">' + esc(L.conformity) + '</div></div>' +
      '<div><p class="summary-text">' + esc(D.summary) + '</p><div class="kpis">' +
      kpi(L.settings, P.total, '#/settings') + kpi(L.assessed, P.assessed, settingsHref({ status: 'fail,warn,acc,pass' })) + kpi(L.met, P.passed, settingsHref({ status: 'pass' })) +
      kpi(L.deviations, P.failed, settingsHref({ status: 'fail' }), P.high > 0 ? 'crit' : '') + kpi(L.high, P.high, settingsHref({ status: 'fail', sev: 'high' }), P.high > 0 ? 'crit' : '') +
      kpi(L.notConfiguredKpi, P.notConfigured, settingsHref({ status: 'warn' })) + '</div></div></div></section>' +
      '<section class="panel span-5"><div class="panel-head"><div><h3>' + esc(L.confPerArea) + '</h3><div class="sub">' + esc(L.confPerAreaSub) + '</div></div></div><div class="chart">' + areaBars() + '</div></section>' +
      '<section class="panel span-7"><div class="panel-head"><div><h3>' + esc(L.resultsPerArea) + '</h3><div class="sub">' + esc(L.resultsPerAreaSub) + '</div></div>' +
      '<a class="link-btn" href="#/areas">' + esc(L.showAll) + ' →</a></div><div class="chart">' + areaStacks() + '</div></section>' +
      (HAS_IMPL ? '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.implSplit) + '</h3><div class="sub">' + esc(L.implSplitSub) + '</div></div><a class="link-btn" href="#/impl">' + esc(L.showAll) + ' →</a></div>' + implStack() + '</section>' : '') +
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.openBySeverity) + '</h3><div class="sub">' + esc(L.openBySeveritySub) + '</div></div></div><div class="chart">' + severityBars() + '</div></section>' +
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.statusSplit) + '</h3><div class="sub">' + esc(nSettings(P.total)) + '</div></div></div>' + statusSplit() + '</section>' +
      '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.topDeviations) + '</h3><div class="sub">' + esc(L.topDeviationsSub) + '</div></div>' +
      '<a class="link-btn" href="' + esc(settingsHref({ status: 'fail,warn' })) + '">' + esc(L.showAll) + ' →</a></div>' + settingTable(top, false) + '</section></div>';
    main.innerHTML = html;
    current.list = top.map(function (f) { return f.id; });
  }

  // ------------------------------------------------------------ views: areas

  function viewAreas() {
    main.innerHTML = head(M.profileTitle, L.navAreas, metaRight()) + '<p class="lead">' + esc(L.confPerAreaSub) + '</p>' +
      '<section class="panel"><table class="data-table"><thead><tr><th>ID</th><th></th><th>' + esc(L.area) + '</th><th>' + esc(L.met) + '</th><th class="hide-sm">' + esc(L.resultsPerAreaSub) +
      '</th><th class="num">' + esc(L.openSettings) + '</th></tr></thead><tbody>' + D.areas.map(function (a) {
        return '<tr class="click" data-go="area/' + esc(a.id) + '"><td class="id">' + esc(a.id) + '</td><td>' + sq(areaCss(a)) + '</td><td><div class="t">' + esc(a.name) + '</div></td>' +
          '<td><div class="bar-cell"><span class="bar"><i style="width:' + (a.percent || 0) + '%"></i></span><span class="mono">' + pct(a.percent) + '</span></div></td>' +
          '<td class="hide-sm" style="min-width:160px"><div class="stack">' + stackSegments(statusParts(a), a.total || 1, 100) + '</div><div class="s mono">' + esc(counts(a)) + '</div></td>' +
          '<td class="num">' + (a.failed + a.notConfigured) + '</td></tr>';
      }).join('') + '</tbody></table>' + statusLegend(shownStatuses()) + '</section>';
  }

  function viewArea(id) {
    var a = areaById[id];
    if (!a) { viewAreas(); return; }
    var pos = D.areas.indexOf(a);
    var results = D.results.filter(function (r) { return r.area === id; });
    function only(statuses) { return results.filter(function (f) { return statuses.indexOf(f.status) >= 0; }); }
    var open = only(['fail', 'warn']);
    var rest = [['open', L.open], ['acc', L.acc], ['na', L.na], ['nr', L.nr]];
    var box = '<div class="scorebox"><div class="pct">' + (a.percent == null ? '–' : a.percent) + '<small>%</small></div><div class="sub">' + a.assessed + ' ' + esc(L.ofTotal) + ' ' + a.total + ' ' + esc(L.nSettings) + '</div>' +
      '<div class="bar"><i style="width:' + (a.percent || 0) + '%"></i></div><div class="counts"><span>✓ ' + a.passed + '</span><span>✗ ' + a.failed + '</span><span>○ ' + a.notConfigured + '</span><span>— ' +
      (a.manual + a.accepted + a.notAssessed + a.notApplicable) + '</span></div></div>';
    var html = head(a.id + ' · ' + L.areaLabel + ' ' + (pos + 1) + ' ' + L.ofTotal + ' ' + D.areas.length, a.name, box) +
      '<div class="stack" style="height:12px;max-width:900px">' + stackSegments(statusParts(a), a.total || 1, 100) + '</div>' +
      '<div class="subhead">' + esc(L.openSettings) + ' (' + open.length + ')</div>' +
      (open.length ? open.map(function (f) { return frow(f, false); }).join('') : '<p class="empty">' + esc(L.noOpen) + '</p>');
    rest.forEach(function (x) { var l = only([x[0]]); if (l.length) { html += '<div class="subhead">' + esc(x[1]) + ' (' + l.length + ')</div>' + l.map(function (f) { return frow(f, x[0] === 'open' ? false : true); }).join(''); } });
    var passed = only(['pass']);
    if (passed.length) { html += '<div class="subhead">' + esc(L.requirementsMet) + ' (' + passed.length + ')</div>' + passed.map(function (f) { return frow(f, true); }).join(''); }
    var prev = D.areas[pos - 1], next = D.areas[pos + 1];
    html += '<div style="display:flex;justify-content:space-between;margin-top:30px;gap:12px">' +
      (prev ? '<a class="link-btn" href="#/area/' + encodeURIComponent(prev.id) + '">← ' + esc(prev.id + ' ' + prev.name) + '</a>' : '<span></span>') +
      (next ? '<a class="link-btn" href="#/area/' + encodeURIComponent(next.id) + '">' + esc(next.id + ' ' + next.name) + ' →</a>' : '<span></span>') + '</div>';
    main.innerHTML = html;
    current.list = open.concat(results.filter(function (f) { return !isOpen(f); })).map(function (f) { return f.id; });
  }

  // ------------------------------------------------------------ views: settings

  var sortState = { key: null, dir: 1 };

  function matchesGpo(r, name) {
    if (!r.impl) { return false; }
    if (r.impl.layer && r.impl.layer.name === name) { return true; }
    return r.impl.overridden.some(function (o) { return o.layer.name === name; });
  }

  function viewSettings(params) {
    var statusSel = (params.get('status') || '').split(',').filter(function (s) { return STATUS.indexOf(s) >= 0; });
    var implSel = (params.get('impl') || '').split(',').filter(function (k) { return kindInfo[k]; });
    var state = { status: statusSel, impl: implSel, sev: params.get('sev') || '', area: params.get('area') || '', gpo: params.get('gpo') || '', q: params.get('q') || '' };
    var everything = D.results;
    var countBy = {};
    STATUS.forEach(function (s) { countBy[s] = everything.filter(function (f) { return f.status === s; }).length; });
    var kindCount = {};
    D.impl.items.forEach(function (k) { kindCount[k.kind] = everything.filter(function (f) { return f.impl && f.impl.kind === k.kind; }).length; });
    main.innerHTML = head(M.profileTitle, L.navSettings, metaRight()) +
      '<div class="filters" role="search"><input type="search" id="f-q" placeholder="' + esc(L.search) + '" aria-label="' + esc(L.search) + '" value="' + esc(state.q) + '">' +
      '<select id="f-sev" aria-label="' + esc(L.severity) + '"><option value="">' + esc(L.allSeverities) + '</option>' + SEV.map(function (s) { return '<option value="' + s + '"' + (s === state.sev ? ' selected' : '') + '>' + esc(sevLabel(s)) + '</option>'; }).join('') + '</select>' +
      '<select id="f-area" aria-label="' + esc(L.area) + '"><option value="">' + esc(L.allAreas) + '</option>' + D.areas.map(function (a) { return '<option value="' + esc(a.id) + '"' + (a.id === state.area ? ' selected' : '') + '>' + esc(a.name) + '</option>'; }).join('') + '</select>' +
      (HAS_IMPL && D.impl.gpos.length ? '<select id="f-gpo" aria-label="' + esc(L.gpo) + '"><option value="">' + esc(L.allGpos) + '</option>' + D.impl.gpos.map(function (g) { return '<option value="' + esc(g) + '"' + (g === state.gpo ? ' selected' : '') + '>' + esc(g) + '</option>'; }).join('') + '</select>' : '') +
      '<button type="button" class="toggle" id="f-reset">' + esc(L.resetFilters) + '</button></div>' + exportBar() +
      '<div class="chips" style="margin-bottom:8px">' + STATUS.map(function (s) {
        return '<button type="button" class="chip" data-status="' + s + '" aria-pressed="' + (statusSel.indexOf(s) >= 0) + '">' + sq(s, true) + esc(L[s]) + ' <span class="c">' + countBy[s] + '</span></button>';
      }).join('') + '</div>' + (HAS_IMPL ? '<div class="chips" style="margin-bottom:14px">' + D.impl.items.map(function (k) {
        return '<button type="button" class="chip" data-impl="' + k.kind + '" aria-pressed="' + (implSel.indexOf(k.kind) >= 0) + '">' + esc(k.label) + ' <span class="c">' + kindCount[k.kind] + '</span></button>';
      }).join('') + '</div>' : '') + '<p class="result-count" id="f-count" aria-live="polite"></p><section class="panel" id="f-list"></section>';

    function update(pushUrl) {
      var needle = state.q.trim().toLowerCase();
      var list = everything.filter(function (f) {
        if (state.status.length && state.status.indexOf(f.status) < 0) { return false; }
        if (state.impl.length && !(f.impl && state.impl.indexOf(f.impl.kind) >= 0)) { return false; }
        if (state.sev && f.severity !== state.sev) { return false; }
        if (state.area && f.area !== state.area) { return false; }
        if (state.gpo && !matchesGpo(f, state.gpo)) { return false; }
        if (needle) {
          var hay = (f.id + ' ' + f.cisId + ' ' + f.title + ' ' + f.expected + ' ' + f.actual + ' ' + f.areaName + ' ' + (f.impl && f.impl.layer ? f.impl.layer.name : '')).toLowerCase();
          if (hay.indexOf(needle) < 0) { return false; }
        }
        return true;
      });
      if (sortState.key) {
        var k = sortState.key, d = sortState.dir;
        list = list.slice().sort(function (x, y) {
          var a, b;
          switch (k) {
            case 'status': a = ORDER[x.status]; b = ORDER[y.status]; break;
            case 'severity': a = -x.severityRank; b = -y.severityRank; break;
            case 'area': a = x.areaName; b = y.areaName; break;
            case 'title': a = x.title.toLowerCase(); b = y.title.toLowerCase(); break;
            case 'impl': a = x.impl ? x.impl.label : ''; b = y.impl ? y.impl.label : ''; break;
            default: a = x.id; b = y.id;
          }
          return (a < b ? -1 : a > b ? 1 : 0) * d || x.id.localeCompare(y.id, 'en', { numeric: true });
        });
      }
      document.getElementById('f-list').innerHTML = settingTable(list, true, sortState);
      document.getElementById('f-count').textContent = L.entries + ': ' + list.length + ' ' + L.ofTotal + ' ' + everything.length;
      current.list = list.map(function (f) { return f.id; });
      filtered = list;
      var scope = document.getElementById('x-scope');
      if (scope) { scope.parentNode.lastChild.textContent = ' ' + L.exportScope + ' (' + list.length + ')'; }
      if (pushUrl) {
        var p = new URLSearchParams();
        if (state.status.length) { p.set('status', state.status.join(',')); }
        if (state.impl.length) { p.set('impl', state.impl.join(',')); }
        if (state.sev) { p.set('sev', state.sev); }
        if (state.area) { p.set('area', state.area); }
        if (state.gpo) { p.set('gpo', state.gpo); }
        if (state.q) { p.set('q', state.q); }
        current.key = 'settings?' + p.toString();
        history.replaceState(null, '', hrefWith('settings', p));
      }
    }
    var qEl = document.getElementById('f-q');
    var timer;
    qEl.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { state.q = qEl.value; update(true); }, 120); });
    document.getElementById('f-sev').addEventListener('change', function (e) { state.sev = e.target.value; update(true); });
    document.getElementById('f-area').addEventListener('change', function (e) { state.area = e.target.value; update(true); });
    var gpoEl = document.getElementById('f-gpo');
    if (gpoEl) { gpoEl.addEventListener('change', function (e) { state.gpo = e.target.value; update(true); }); }
    document.getElementById('f-reset').addEventListener('click', function () {
      state = { status: [], impl: [], sev: '', area: '', gpo: '', q: '' };
      sortState = { key: null, dir: 1 };
      qEl.value = ''; document.getElementById('f-sev').value = ''; document.getElementById('f-area').value = ''; if (gpoEl) { gpoEl.value = ''; }
      Array.prototype.forEach.call(main.querySelectorAll('.chip'), function (c) { c.setAttribute('aria-pressed', 'false'); });
      update(true);
    });
    function toggle(list, value, chip) {
      var i = list.indexOf(value);
      if (i >= 0) { list.splice(i, 1); } else { list.push(value); }
      chip.setAttribute('aria-pressed', String(i < 0));
      update(true);
    }
    Array.prototype.forEach.call(main.querySelectorAll('.chip[data-status]'), function (chip) { chip.addEventListener('click', function () { toggle(state.status, chip.getAttribute('data-status'), chip); }); });
    Array.prototype.forEach.call(main.querySelectorAll('.chip[data-impl]'), function (chip) { chip.addEventListener('click', function () { toggle(state.impl, chip.getAttribute('data-impl'), chip); }); });
    document.getElementById('f-list').addEventListener('click', function (e) {
      var b = e.target.closest('[data-sort]');
      if (!b) { return; }
      e.stopPropagation();
      var key = b.getAttribute('data-sort');
      sortState = sortState.key === key ? { key: key, dir: -sortState.dir } : { key: key, dir: 1 };
      update(false);
    });
    update(false);
  }

  // ------------------------------------------------------------ views: implementation

  function viewImpl() {
    var total = D.impl.items.reduce(function (n, k) { return n + k.n; }, 0) || 1;
    var pol = D.impl.policy;
    var html = head(M.profileTitle, L.implTitle, metaRight()) + (L.implLead ? '<p class="lead">' + esc(L.implLead) + '</p>' : '') + '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.implSplit) + '</h3><div class="sub">' + esc(L.implSplitSub) + '</div></div></div>' +
      '<div class="stack" style="height:22px">' + D.impl.items.filter(function (k) { return k.n > 0; }).map(function (k) { return '<i class="' + k.css + '" style="width:' + (100 * k.n / total).toFixed(2) + '%"' + tip(k.label, nSettings(k.n)) + '></i>'; }).join('') + '</div>' +
      '<table class="data-table" style="margin-top:14px"><thead><tr><th>' + esc(L.kind) + '</th><th class="num">' + esc(L.count) + '</th><th class="num">' + esc(L.share) + '</th><th>' + esc(L.meaning) + '</th></tr></thead><tbody>' +
      D.impl.items.filter(function (k) { return k.n > 0; }).map(function (k) {
        return '<tr class="click" data-href="' + esc(settingsHref({ impl: k.kind })) + '"><td>' + badge(k.kind) + '</td><td class="num">' + k.n + '</td><td class="num">' + Math.round(100 * k.n / total) + ' %</td><td>' + esc(k.text) + '</td></tr>';
      }).join('') + '</tbody></table></section>';
    if (pol) {
      var row = function (k, v) { return '<tr><td>' + esc(k) + '</td><td>' + esc(v) + '</td></tr>'; };
      html += '<section class="panel span-6"><div class="panel-head"><div><h3>' + esc(L.sources) + '</h3></div></div><table class="info-table">' +
        row(L.domainMember, pol.domainJoined ? L.yes : L.no) + row(L.appliedGpos.replace(/ \(.*\)/, ''), String(pol.gpos.length)) +
        row(L.localGpo, pol.localGpo ? L.present + ' (' + pol.localGpoSettings + ')' : L.none) + row(L.securityPolicy, pol.securityPolicy) +
        row(L.mdm, pol.mdm ? L.enrolled + (pol.mdmProvider ? ' (' + pol.mdmProvider + ')' : '') : L.notEnrolled) + row(L.complete, pol.complete && pol.readable ? L.yes : L.no) + '</table>' +
        (!pol.readable || !pol.complete ? '<div class="warn-box">' + esc(L.incompleteWarn) + (pol.problem ? ' ' + esc(pol.problem) : '') + '</div>' : '') + '</section>' +
        '<section class="panel span-6"><div class="panel-head"><div><h3>' + esc(L.appliedGpos) + '</h3></div></div>' + (pol.gpos.length ? '<table class="data-table"><thead><tr><th>#</th><th>' + esc(L.name) + '</th><th>' + esc(L.linkedTo) +
        '</th><th class="num">' + esc(L.count) + '</th></tr></thead><tbody>' + pol.gpos.map(function (g) {
          return '<tr class="click" data-href="' + esc(settingsHref({ gpo: g.name })) + '"><td class="num">' + g.precedence + '</td><td>' + esc(g.name) + '</td><td class="id" style="white-space:normal">' + esc(g.link || '–') + '</td><td class="num">' + g.settings + '</td></tr>';
        }).join('') + '</tbody></table>' : '<p class="empty">' + esc(L.noGpos) + '</p>') + '</section>';
    }
    html += '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.matrix) + '</h3></div></div><table class="data-table mini-matrix"><thead><tr><th>' + esc(L.area) + '</th>' +
      D.impl.items.map(function (k) { return '<th class="num">' + esc(k.label) + '</th>'; }).join('') + '</tr></thead><tbody>' + D.areas.map(function (a) {
        return '<tr class="click" data-href="' + esc(settingsHref({ area: a.id })) + '"><td>' + esc(a.name) + '</td>' + D.impl.items.map(function (k) { return '<td class="num">' + (a.impl ? a.impl[k.kind] : '') + '</td>'; }).join('') + '</tr>';
      }).join('') + '</tbody></table></section></div>';
    if (D.impl.hints.length) { html += '<div class="subhead">' + esc(L.hints) + '</div>' + D.impl.hints.map(function (h) { return '<p class="hint">' + esc(h.text) + '</p>'; }).join(''); }
    main.innerHTML = html;
  }

  // ------------------------------------------------------------ views: work packages

  function packageHref(p) {
    if (p.kind === 'gpo' || p.kind === 'override') { return settingsHref({ gpo: p.title, status: 'fail,warn' }); }
    if (p.kind === 'area') { var a = D.areas.filter(function (x) { return x.name === p.title; })[0]; return settingsHref({ area: a ? a.id : '', status: 'fail,warn' }); }
    return settingsHref({ impl: p.kind, status: 'fail,warn' });
  }

  function viewPlan() {
    var open = D.packages.reduce(function (n, p) { return n + p.count; }, 0);
    var html = head(M.profileTitle, L.planTitle, metaRight()) + (L.planLead ? '<p class="lead">' + esc(L.planLead) + '</p>' : '');
    if (!D.packages.length) { main.innerHTML = html + '<p class="empty">' + esc(L.noPackages) + '</p>'; return; }
    html += '<p class="hint">' + esc(nSettings(open) + ' · ' + D.packages.length + ' ' + L.packages) + '</p>';
    D.packages.forEach(function (p, i) {
      var items = p.ids.slice(0, 15).map(function (id) { return byId[id]; }).filter(Boolean);
      html += '<section class="pkg-card"><div class="pkg-head"><span class="no">' + (i + 1) + '</span><span><h3>' + esc(p.title) + '</h3><div class="goal">' + esc(p.goal) + '</div>' +
        (p.link ? '<div class="link">' + esc(p.link) + '</div>' : '') + '</span><span class="cnt">' + (p.css ? '<span class="impl ' + p.css + '">' + esc(p.kind === 'gpo' ? L.gpo : p.kind === 'override' ? kindInfo.LocalSetting.label : (kindInfo[p.kind] || kindInfo.Unknown).label) + '</span><br>' : '') +
        esc(nSettings(p.count)) + '<br>' + p.high + ' ' + esc(L.sevHigh.toLowerCase()) + ' · ' + p.medium + ' ' + esc(L.sevMedium.toLowerCase()) + ' · ' + p.low + ' ' + esc(L.sevLow.toLowerCase()) + '</span></div>' +
        '<table class="data-table"><tbody>' + items.map(function (r) {
          return '<tr class="click" data-finding="' + esc(r.id) + '"><td>' + sq(r.status, true) + '</td><td class="id">' + esc(r.id) + '</td><td>' + esc(r.title) + '</td><td class="id" style="white-space:normal">' +
            esc(L.expected) + ': ' + esc(r.expected) + ' · ' + esc(L.actual) + ': ' + esc(r.actual) + '</td></tr>';
        }).join('') + '</tbody></table><p style="margin-top:8px"><a class="link-btn" href="' + esc(packageHref(p)) + '">' + esc(L.openInList) + (p.count > 15 ? ' (' + p.count + ')' : '') + ' →</a></p></section>';
    });
    main.innerHTML = html;
    current.list = D.packages.reduce(function (acc, p) { return acc.concat(p.ids); }, []);
  }

  // ------------------------------------------------------------ views: method

  function viewMethod() {
    // the steps, the scale, the notes and the identifiers are the texts of the scanner (reportContent)
    var X = D.method;
    var steps = X.steps.map(function (s, i) {
      return '<div class="step"><div class="b">' + (i + 1) + '</div><h4>' + esc(s[0]) + '</h4><p>' + esc(s[1]) + '</p></div>';
    }).join('');
    var row = function (k, v) { return v ? '<tr><td>' + esc(k) + '</td><td>' + esc(v) + '</td></tr>' : ''; };
    var html = head(M.profileTitle, L.navMethod, metaRight()) +
      (steps ? '<div class="subhead" style="margin-top:0">' + esc(X.title || L.methodSteps) + '</div><div class="steps">' + steps + '</div>' : '') +
      '<div class="grid g-12" style="margin-top:10px"><div class="box scale span-6"><div class="t">' + esc(L.ratingScale) + '</div><ul>' +
      D.scale.map(function (s) { return '<li>' + sq(s[0]) + '<span><b>' + esc(L[s[0]]) + '</b> — ' + esc(s[1]) + '</span></li>'; }).join('') + '</ul></div>' +
      '<div class="box span-6"><div class="t">' + esc(L.interpretation) + '</div><ul>' + X.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>' +
      (X.identifiers.length ? '<div class="box span-12 ids"><div class="t">' + esc(L.idTable) + '</div><table class="data-table id-table"><thead><tr><th>' + esc(L.idColumn) + '</th><th>' + esc(L.idMeaning) + '</th></tr></thead><tbody>' +
        X.identifiers.map(function (r) { return '<tr><td class="mono">' + esc(r[0]) + '</td><td>' + esc(r[1]) + '</td></tr>'; }).join('') + '</tbody></table>' +
        X.identifierNotes.map(function (n) { return '<p class="id-note">' + esc(n) + '</p>'; }).join('') + '</div>' : '') +
      '<div class="box span-6"><div class="t">' + esc(L.runInfo) + '</div><table class="info-table">' +
      row(L.customer, M.customer) + row(L.computer, M.host) + row(L.domain, M.domain) + row(L.system, M.os) + row(L.role, M.role) + row(L.baseline, M.baselineLabel) + row(L.date, M.date) +
      row(L.author, M.author) + row(L.mode, M.mode) + row(L.product, M.product) + row(L.version, M.version) + row(L.excluded, (D.excluded.level + D.excluded.role + D.excluded.version) > 0 ?
        D.excluded.level + ' ' + L.byLevel + ', ' + D.excluded.role + ' ' + L.byRole + ', ' + D.excluded.version + ' ' + L.byVersion : '') + '</table></div>' +
      '<div class="box span-6"><div class="t">' + esc(L.contact) + '</div><img alt="' + esc(M.company) + '" src="' + M.logo + '" style="width:130px;display:block;margin-bottom:12px">' +
      esc(M.company) + '<br>' + M.address.map(esc).join('<br>') + '<br><span class="mono">' + esc(M.phone) + '<br>' + esc(M.email) + '<br>' + esc(M.web) + '</span></div></div>';
    if (D.collectors.length) {
      html += '<div class="box"><div class="t">' + esc(L.collectors) + '</div><table class="data-table"><thead><tr><th>' + esc(L.collector) + '</th><th class="num">' + esc(L.read) + '</th><th class="num">' + esc(L.notFound) + '</th><th class="num">' + esc(L.failed) + '</th></tr></thead><tbody>' +
        D.collectors.map(function (c) { return '<tr><td>' + esc(c.collector) + '</td><td class="num">' + c.read + '</td><td class="num">' + c.notFound + '</td><td class="num">' + c.failed + '</td></tr>'; }).join('') + '</tbody></table></div>';
    }
    if (D.notes.length) { html += '<div class="box"><div class="t">' + esc(L.notes) + ' (' + D.notes.length + ')</div><ul>' + D.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>'; }
    main.innerHTML = html;
  }

  // ------------------------------------------------------------ drawer

  var lastFocus = null;
  var drawerId = null;

  function syncDrawer(id) {
    var f = id ? byId[id] : null;
    if (!f) {
      if (drawerId) {
        drawer.classList.remove('on'); drawer.setAttribute('aria-hidden', 'true'); scrim.classList.remove('on'); document.body.classList.remove('locked');
        drawerId = null;
        if (lastFocus && document.contains(lastFocus)) { lastFocus.focus(); }
      }
      return;
    }
    if (!drawerId) { lastFocus = document.activeElement; }
    drawerId = id;
    var list = current.list.indexOf(id) >= 0 ? current.list : D.results.map(function (x) { return x.id; });
    var i = list.indexOf(id);
    var prev = list[i - 1], next = list[i + 1];
    var impl = f.impl;
    var html = '<div class="drawer-head"><div class="tools">' +
      '<button type="button" data-nav="' + esc(prev || '') + '" aria-label="' + esc(L.prev) + '" title="' + esc(L.prev) + '"' + (prev ? '' : ' disabled') + '>↑</button>' +
      '<button type="button" data-nav="' + esc(next || '') + '" aria-label="' + esc(L.next) + '" title="' + esc(L.next) + '"' + (next ? '' : ' disabled') + '>↓</button>' +
      '<button type="button" id="dr-close" aria-label="' + esc(L.close) + '" title="' + esc(L.close) + ' (Esc)">✕</button></div>' +
      '<div class="eyebrow">' + esc(f.id) + (f.profile ? ' · ' + esc(f.profile) : '') + ' · ' + esc(f.areaName) + (i >= 0 ? ' · ' + (i + 1) + ' / ' + list.length : '') + '</div>' +
      '<h2 id="dr-title">' + esc(f.title) + '</h2><div class="facts">' + statusChip(f) + (isOpen(f) ? sevChip(f.severity) : '') + (impl ? badge(impl.kind) : '') + '</div></div><div class="drawer-body">' +
      '<div class="k">' + esc(L.expected) + ' / ' + esc(L.actual) + '</div><dl class="vals"><dt>' + esc(L.expected) + '</dt><dd>' + esc(f.expected) + '</dd><dt>' + esc(L.actual) + '</dt><dd>' + esc(f.actual || '–') + '</dd></dl>';
    if (f.recommendation) { html += '<div class="k">' + esc(L.recommendation) + '</div><div class="rec md"><p>' + esc(f.recommendation) + '</p></div>'; }
    if (impl) {
      html += '<div class="k">' + esc(L.implDetails) + '</div>' + implLine(impl) + '<p style="margin-top:8px">' + esc(impl.basisText) + '</p>';
      if (impl.layer) {
        html += '<dl class="vals"><dt>' + esc(L.gpo) + '</dt><dd>' + esc(impl.layer.name) + '</dd>' + (impl.layer.link ? '<dt>' + esc(L.linkedTo) + '</dt><dd>' + esc(impl.layer.link) + '</dd>' : '') +
          '<dt>' + esc(L.precedence) + '</dt><dd>' + impl.layer.precedence + '</dd></dl>';
      }
      impl.overridden.forEach(function (o) { html += '<p class="sub-line">' + esc(L.overridden) + ': <b>' + esc(o.layer.name) + '</b> → ' + esc(o.value) + '</p>'; });
      if (impl.note) { html += '<p class="sub-line">' + esc(impl.note) + '</p>'; }
    }
    if (f.source) {
      html += '<div class="k">' + esc(L.source) + '</div><div class="src-line">' + esc([f.source.collector, f.source.path, f.source.name, f.source.type].filter(Boolean).join(' · ')) + '</div>' +
        (f.source.note && f.source.note !== f.note ? '<p class="sub-line">' + esc(f.source.note) + '</p>' : '');
    }
    if (f.note) { html += '<div class="k">' + esc(L.note) + '</div><p>' + esc(f.note) + '</p>'; }
    if (f.explanation) {
      [['description', L.description], ['why', L.why], ['impact', L.impact]].forEach(function (x) { if (f.explanation[x[0]]) { html += '<div class="k">' + esc(x[1]) + '</div><p>' + esc(f.explanation[x[0]]) + '</p>'; } });
    }
    if (f.controls.length) { html += '<div class="k">' + esc(L.controls) + '</div><div class="refs">' + esc(f.controls.join(', ')) + '</div>'; }
    html += '<div class="k">' + esc(L.area) + '</div><div class="area-links"><button type="button" data-area-link="' + esc(f.area) + '">' + esc(f.area + ' · ' + f.areaName) + '</button></div>';
    showDrawer(html + '</div>');
  }

  function showDrawer(html) {
    drawer.innerHTML = html;
    drawer.classList.add('on'); drawer.setAttribute('aria-hidden', 'false'); scrim.classList.add('on'); document.body.classList.add('locked');
    drawer.querySelector('.drawer-body').scrollTop = 0;
    document.getElementById('dr-close').focus();
  }

  drawer.addEventListener('click', function (e) {
    var t = e.target.closest('button, a');
    if (!t) { return; }
    if (t.id === 'dr-close') { setResult(null); return; }
    if (t.hasAttribute('data-nav') && t.getAttribute('data-nav')) {
      var r = parse(); r.params.set('f', t.getAttribute('data-nav'));
      history.replaceState(null, '', hrefWith(r.path, r.params));
      syncDrawer(t.getAttribute('data-nav'));
      return;
    }
    if (t.hasAttribute('data-area-link')) { go('area/' + t.getAttribute('data-area-link')); }
  });

  scrim.addEventListener('click', function () {
    if (sideEl.classList.contains('open')) { sideEl.classList.remove('open'); menuBtn.setAttribute('aria-expanded', 'false'); if (!drawerId) { scrim.classList.remove('on'); } return; }
    setResult(null);
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      if (drawerId) { setResult(null); } else if (sideEl.classList.contains('open')) { sideEl.classList.remove('open'); scrim.classList.remove('on'); menuBtn.setAttribute('aria-expanded', 'false'); }
      return;
    }
    if (drawerId && (e.key === 'ArrowDown' || e.key === 'ArrowUp') && !e.altKey && !e.ctrlKey && !e.metaKey) {
      var btn = drawer.querySelectorAll('[data-nav]')[e.key === 'ArrowUp' ? 0 : 1];
      if (btn && !btn.disabled) { e.preventDefault(); btn.click(); }
      return;
    }
    if (drawerId && e.key === 'Tab') {
      var focusable = Array.prototype.filter.call(drawer.querySelectorAll('button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'), function (el) { return el.getClientRects().length > 0; });
      if (!focusable.length) { return; }
      var first = focusable[0], last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); } else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('g.hit[tabindex], tr.click')) { e.preventDefault(); activate(e.target); }
  });

  // ------------------------------------------------------------ delegated clicks

  function activate(el) {
    var f = el.getAttribute('data-finding');
    if (f) { setResult(f); return true; }
    var g = el.getAttribute('data-go');
    if (g) { go(g); return true; }
    var h = el.getAttribute('data-href');
    if (h) { location.hash = h; return true; }
    var x = el.getAttribute('data-export');
    if (x) {
      var scope = document.getElementById('x-scope');
      exportList(x, scope && scope.checked && filtered ? filtered : allResults());
      return true;
    }
    return false;
  }

  main.addEventListener('click', function (e) {
    var el = e.target.closest('[data-finding], [data-go], [data-href], [data-export]');
    if (el && main.contains(el)) { if (activate(el)) { e.preventDefault(); } }
  });

  // ------------------------------------------------------------ tooltip

  function showTip(el, x, y) {
    var t = el.getAttribute('data-tt');
    if (!t) { return; }
    var m = el.getAttribute('data-tm');
    tipEl.innerHTML = '<b>' + esc(t) + '</b>' + (m ? '<span class="m">' + esc(m) + '</span>' : '');
    tipEl.classList.add('on');
    var w = tipEl.offsetWidth, h = tipEl.offsetHeight;
    var left = Math.min(window.innerWidth - w - 8, x + 14), top = y + 16;
    if (top + h > window.innerHeight - 8) { top = y - h - 12; }
    tipEl.style.left = Math.max(8, left) + 'px';
    tipEl.style.top = Math.max(8, top) + 'px';
  }
  function hideTip() { tipEl.classList.remove('on'); }

  document.addEventListener('mousemove', function (e) {
    var el = e.target.closest && e.target.closest('[data-tt]');
    if (el) { showTip(el, e.clientX, e.clientY); } else { hideTip(); }
  });
  document.addEventListener('focusin', function (e) {
    var el = e.target.closest && e.target.closest('[data-tt]');
    if (el) { var r = el.getBoundingClientRect(); showTip(el, r.left + r.width / 2, r.bottom); } else { hideTip(); }
  });
  window.addEventListener('scroll', hideTip, { passive: true });

  window.addEventListener('hashchange', route);
  route();
})();
