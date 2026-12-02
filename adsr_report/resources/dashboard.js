/* AD-Security Scanner dashboard: draws the views from the embedded results (#dashboard-data). No external resources. */
(function () {
  'use strict';

  var D = JSON.parse(document.getElementById('dashboard-data').textContent);
  var L = D.labels;
  var M = D.meta;
  var findingById = {};
  D.findings.forEach(function (f) { findingById[f.id] = f; });
  var areaById = {};
  D.areas.forEach(function (a) { areaById[a.id] = a; });
  var SEV = ['critical', 'high', 'medium', 'low'];
  /* the display statuses in their sort order: not met, partly met, partly assessed, risk accepted, not assessable, not applicable, met */
  var STATUS = ['fail', 'warn', 'partial', 'acc', 'na', 'nr', 'pass'];
  var ORDER = {};
  STATUS.forEach(function (s, i) { ORDER[s] = i; });
  var OPEN = { fail: 1, warn: 1 };
  /* severity and CVSS of these statuses are not rated: greyed out, never counted by severity */
  var UNRATED = { partial: 1, na: 1, nr: 1 };
  var groupByKey = {};
  (D.groups || []).forEach(function (g) { groupByKey[g.key] = g; });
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
  function statusChip(status, manual) { return '<span class="status-chip">' + sq(status, true) + esc(manual && status === 'na' ? L.reviewNa : L[status]) + '</span>'; }
  function sevChip(sev) { return '<span class="sev ' + sev + '"><i aria-hidden="true"></i>' + esc(sevLabel(sev)) + '</span>'; }
  /* the severity as a value of its own, next to the status: not rated for a partly assessed, not assessable or not applicable check;
     a manual review item has a severity only when the auditor rated it not or partly met */
  function sevCell(f) {
    if (f.manual) { return isOpen(f) && f.severity ? sevChip(f.severity) : '<span class="muted">–</span>'; }
    if (UNRATED[f.status]) { return '<span class="unrated"' + tip(L.notRated, L.notRatedTip) + '><span class="nr-txt">' + esc(L.notRated) + '</span></span>'; }
    return sevChip(f.severity);
  }
  function isOpen(f) { return OPEN[f.status] === 1; }
  function num(n) { return Number(n).toLocaleString(M.language === 'de' ? 'de-DE' : 'en-GB'); }
  /* the singular label (key + 'One') for exactly one, else the plural label: never "Bewertung(en)" */
  function plural(n, one, many) { return n === 1 ? one : many; }
  function pl(n, key) { return plural(n, L[key + 'One'] != null ? L[key + 'One'] : L[key], L[key]); }
  function cnt(n, key) { return num(n) + ' ' + pl(n, key); }
  function tip(title, line) { return ' data-tt="' + esc(title) + '"' + (line ? ' data-tm="' + esc(line) + '"' : ''); }
  function areaShort(id) { var a = areaById[id]; return a ? a.short : id; }
  function counts(a) {
    return '✓ ' + a.passed + '  ~ ' + a.warnings + '  ✗ ' + a.failed + (a.partial ? '  ◐ ' + a.partial : '') + '  — ' + (a.notAssessed + (a.notPresent || 0) + a.accepted);
  }
  /* the statuses of stacked bars, their legends and the status table, in the order of the bar segments: the five of every file,
     partly assessed and not applicable only when they occur */
  function shownStatuses() {
    return ['fail', 'warn', 'partial', 'pass', 'acc', 'na', 'nr'].filter(function (s) { return (s !== 'partial' || D.posture.partial > 0) && (s !== 'nr' || D.posture.notPresent > 0); });
  }
  /* the members of a collective note stand together at the place of the first member, in the order of their ids */
  function groupTogether(list) {
    var out = [], placed = {};
    list.forEach(function (f) {
      if (!f.group) { out.push(f); return; }
      if (placed[f.group]) { return; }
      placed[f.group] = true;
      out.push.apply(out, list.filter(function (x) { return x.group === f.group; }).sort(function (x, y) { return x.id.localeCompare(y.id, 'en', { numeric: true }); }));
    });
    return out;
  }
  /* the collective note of the group of f, when f is the first of at least two members of the group in the list */
  function groupNoteBefore(f, list, noted) {
    if (!f.group || noted[f.group] || !groupByKey[f.group]) { return null; }
    if (list.filter(function (x) { return x.group === f.group; }).length < 2) { return null; }
    noted[f.group] = true;
    return groupByKey[f.group].text;
  }
  /* manual review items rated "not applicable" are stored as na and shown as nr */
  function reviewCss(s) { return s === 'na' ? 'nr' : s; }
  var store = {
    get: function (k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { if (v == null) { window.localStorage.removeItem(k); } else { window.localStorage.setItem(k, v); } } catch (e) { /* storage blocked */ } }
  };
  var storeKey = 'adss:' + M.profile + ':' + M.customer + ':' + M.domain + ':';

  // ------------------------------------------------------------ manual review: ratings of the auditor, stored in this browser

  var SEVRANK = { critical: 3, high: 2, medium: 1, low: 0 };
  var REVIEW = ['open', 'pass', 'warn', 'fail', 'na'];
  var manualItems = [];
  D.areas.forEach(function (a) { a.manual.forEach(function (text, i) { manualItems.push({ id: a.id + '-M' + (i + 1), area: a.id, index: i, text: text }); }); });
  var manualById = {};
  manualItems.forEach(function (m) { manualById[m.id] = m; });
  var reviews = {};
  var manualFindings = {};
  var storageOk = (function () { try { var k = storeKey + 'probe'; window.localStorage.setItem(k, '1'); window.localStorage.removeItem(k); return true; } catch (e) { return false; } })();

  function reviewKey(id) { return storeKey + 'review:' + id; }
  function reviewLabel(s) { return s === 'open' ? L.reviewOpen : s === 'na' ? L.reviewNa : L[s]; }
  function cleanReview(r) {
    r = r || {};
    return {
      status: REVIEW.indexOf(r.status) >= 0 ? r.status : 'open',
      severity: Object.prototype.hasOwnProperty.call(SEVRANK, r.severity) ? r.severity : 'medium',
      comment: String(r.comment == null ? '' : r.comment).slice(0, 4000),
      updated: String(r.updated || '')
    };
  }
  function reviewOf(id) { return reviews[id] || cleanReview(null); }
  function rebuildManual() {
    manualFindings = {};
    manualItems.forEach(function (m) {
      var r = reviews[m.id];
      if (!r || r.status === 'open') { return; }
      manualFindings[m.id] = {
        id: m.id, manual: true, title: m.text, area: m.area, areas: [m.area], status: reviewCss(r.status), severity: r.severity, severityRank: SEVRANK[r.severity],
        cvss: 0, weight: 0, summary: r.comment, affected: 0, details: [], moreDetails: 0, riskHtml: '', mitigationHtml: '', remediation: '',
        remediationHtml: '', collectionNoteHtml: '', references: [], mitre: [], category: L.manualSource, comment: r.comment, updated: r.updated
      };
    });
  }
  function saveReview(id, r) {
    r = cleanReview(r);
    if (r.status === 'open' && !r.comment) { delete reviews[id]; store.set(reviewKey(id), null); } else { reviews[id] = r; store.set(reviewKey(id), JSON.stringify(r)); }
    store.set(storeKey + 'manual:' + manualById[id].area + ':' + manualById[id].index, null);   // the former tick box
    rebuildManual();
    updateBadges();
  }
  (function loadReviews() {
    manualItems.forEach(function (m) {
      var raw = store.get(reviewKey(m.id));
      if (raw) { try { reviews[m.id] = cleanReview(JSON.parse(raw)); } catch (e) { /* ignore a broken entry */ } } else if (store.get(storeKey + 'manual:' + m.area + ':' + m.index) === '1') { reviews[m.id] = cleanReview({ status: 'pass' }); }
    });
    rebuildManual();
  })();
  function ratedCount() { return Object.keys(reviews).filter(function (k) { return reviews[k].status !== 'open'; }).length; }

  /* the findings of the scan and the rated manual review items, ordered by status and severity */
  function allFindings() {
    var manual = Object.keys(manualFindings).map(function (k) { return manualFindings[k]; });
    return groupTogether(D.findings.concat(manual).sort(function (x, y) { return ORDER[x.status] - ORDER[y.status] || y.severityRank - x.severityRank; }));
  }
  function getFinding(id) { return findingById[id] || manualFindings[id] || null; }
  function fmtTime(iso) {
    var d = new Date(iso);
    return isNaN(d) ? '' : d.toLocaleString(M.language === 'de' ? 'de-DE' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });
  }

  // ------------------------------------------------------------ export

  var packageOf = (function () {
    var map = {};
    D.plan.phases.forEach(function (ph) { ph.packages.forEach(function (p, i) { p.findings.forEach(function (f) { if (!map[f]) { map[f] = ph.number + '.' + (i + 1) + ' ' + p.title; } }); }); });
    return function (id) { return map[id] || ''; };
  })();
  function reviewList() {
    return manualItems.map(function (m) { var r = reviewOf(m.id); return { id: m.id, area: m.area, text: m.text, status: r.status, severity: r.status === 'fail' || r.status === 'warn' ? r.severity : null, comment: r.comment, updated: r.updated || null }; });
  }
  function exportCtx() { return { meta: M, posture: D.posture, labels: L, areas: D.areas, packageOf: packageOf, exportedAt: new Date().toISOString() }; }
  function extraSheets() {
    return [
      { name: L.navAreas, columns: [{ key: 'id', label: 'ID', width: 8 }, { key: 'title', label: L.area, width: 50 }, { key: 'status', label: L.status, width: 18 }, { key: 'index', label: L.index, width: 8, number: true },
        { key: 'grade', label: L.grade, width: 7 }, { key: 'checks', label: L.checks, width: 8, number: true }, { key: 'passed', label: L.pass, width: 10, number: true }, { key: 'warnings', label: L.warn, width: 10, number: true },
        { key: 'failed', label: L.fail, width: 10, number: true }, { key: 'partial', label: L.partial, width: 10, number: true }, { key: 'acc', label: L.acc, width: 10, number: true },
        { key: 'na', label: L.na, width: 10, number: true }, { key: 'nr', label: L.nr, width: 10, number: true }],
        rows: D.areas.map(function (a) { return { id: a.id, title: a.title, status: L[a.status === 'warning' ? 'warn' : a.status === 'notAssessed' ? 'na' : a.status], index: a.index == null ? '' : a.index, grade: a.grade, checks: a.checks, passed: a.passed, warnings: a.warnings, failed: a.failed, partial: a.partial || 0, acc: a.accepted, na: a.notAssessed, nr: a.notPresent || 0 }; }) },
      { name: L.navPlan, columns: [{ key: 'no', label: 'Nr.', width: 6 }, { key: 'title', label: L.packages, width: 44 }, { key: 'goal', label: L.description, width: 60 }, { key: 'owner', label: L.owner, width: 26 },
        { key: 'effort', label: L.effort, width: 22 }, { key: 'failed', label: L.fail, width: 10, number: true }, { key: 'warnings', label: L.warn, width: 10, number: true },
        { key: 'before', label: L.indexToday, width: 10, number: true }, { key: 'after', label: L.indexAfter, width: 10, number: true }, { key: 'findings', label: L.findings, width: 50 }],
        rows: [].concat.apply([], D.plan.phases.map(function (ph) { return ph.packages.map(function (p, i) { return { no: ph.number + '.' + (i + 1), title: p.title, goal: p.goal, owner: p.owner, effort: p.effort, failed: p.failed, warnings: p.warnings, before: p.indexBefore, after: p.indexAfter, findings: p.findings.join(', ') }; }); })) },
      { name: L.navManual, columns: [{ key: 'id', label: 'ID', width: 10 }, { key: 'area', label: L.area, width: 8 }, { key: 'text', label: L.reviewItem, width: 70 }, { key: 'status', label: L.rating, width: 18 },
        { key: 'severity', label: L.severity, width: 11 }, { key: 'comment', label: L.comment, width: 60 }, { key: 'updated', label: L.lastChanged, width: 20 }],
        rows: reviewList().map(function (r) { return { id: r.id, area: r.area, text: r.text, status: reviewLabel(r.status), severity: r.severity ? sevLabel(r.severity) : '', comment: r.comment, updated: r.updated ? fmtTime(r.updated) : '' }; }) }
    ];
  }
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
  function exportFindings(format, list) {
    var out = ADSSExport.build(format, exportCtx(), list, { reviews: reviewList(), sheets: extraSheets() });
    saveFile(fileBase() + '-' + L.findingsFile + '.' + out.ext, out.content, out.mime);
  }
  function exportBar(scope) {
    return '<div class="export-bar"><span class="lbl">' + esc(L.export) + '</span>' + ADSSExport.formats.map(function (f) {
      return '<button type="button" class="toggle" data-export="' + f + '" title="' + esc(L.export + ': ' + f.toUpperCase()) + '">' + (f === 'md' ? 'Markdown' : f.toUpperCase()) + '</button>';
    }).join('') + (scope ? '<label class="scope"><input type="checkbox" id="x-scope"> ' + esc(L.exportScope) + '</label>' : '') + '</div>';
  }
  var filtered = null;

  /* the affected objects of a finding as shown: the table of the file (layout 3.1) or the details as one column "Object";
     more: rows that are in the findings JSON only (the dashboard embeds at most 250 per finding) */
  function objectTable(f) {
    if (f.table && f.table.rows.length) { return { columns: f.table.columns, rows: f.table.rows, more: f.table.more || 0 }; }
    return { columns: [L.objectColumn], rows: f.details.map(function (d) { return [d]; }), more: f.moreDetails || 0 };
  }
  /* one export button per table of affected objects; it offers the five formats of the findings export */
  function objectExportMenu() {
    return '<details class="xmenu"><summary class="toggle" title="' + esc(L.export + ': ' + L.affectedObjects) + '">' + esc(L.export) + ' ▾</summary><div class="xmenu-list">' +
      ADSSExport.formats.map(function (x) { return '<button type="button" data-obj-export="' + x + '">' + (x === 'md' ? 'Markdown' : x.toUpperCase()) + '</button>'; }).join('') + '</div></details>';
  }
  /* exports exactly the columns and rows shown, nothing else of the finding or the run (the file name carries the id) */
  function exportObjects(format, f) {
    var t = objectTable(f);
    var out = ADSSExport.buildTable(format, { meta: M, labels: L, exportedAt: new Date().toISOString() }, { id: f.id, title: f.title, columns: t.columns, rows: t.rows, omitted: t.more });
    saveFile(String(f.id).replace(/[^A-Za-z0-9._-]+/g, '_') + '-' + L.objectsFile + '.' + out.ext, out.content, out.mime);
  }

  var ICON = {
    overview: '<path d="M3 3h6v8H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 13h6v4H3z"/>',
    areas: '<path d="M3 4h14M3 10h14M3 16h14"/><path d="M3 4h2M3 10h2M3 16h2" stroke-width="3"/>',
    findings: '<circle cx="8.5" cy="8.5" r="5"/><path d="M12.5 12.5L17 17"/>',
    paths: '<circle cx="4" cy="15" r="2"/><circle cx="16" cy="5" r="2"/><path d="M5.5 13.5L9 10h2l3.5-3.5"/>',
    plan: '<path d="M3 16l4-5 4 2 6-8"/><path d="M13 5h4v4"/>',
    manual: '<path d="M4 3h12v14H4z"/><path d="M7 8l2 2 4-4M7 13h6"/>',
    method: '<circle cx="10" cy="10" r="7"/><path d="M10 9v5M10 6v.5"/>'
  };
  function icon(name) {
    return '<svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">' + ICON[name] + '</svg>';
  }

  // ------------------------------------------------------------ shell

  var openFindings = D.findings.filter(isOpen);
  var criticalOpen = D.findings.filter(function (f) { return f.status === 'fail' && f.severity === 'critical'; }).length;
  var manualTotal = D.areas.reduce(function (n, a) { return n + a.manual.length; }, 0);
  var packages = D.plan.phases.reduce(function (n, p) { return n + p.packages.length; }, 0);
  var hasPathCheck = D.findings.some(function (f) { return f.id === 'PC-PATH-001'; });

  function navItem(route, name, label, count, crit) {
    return '<a class="nav-item" href="#/' + route + '" data-route="' + route + '">' + icon(name) + '<span>' + esc(label) + '</span>' +
      (count != null ? '<span class="n' + (crit ? ' crit' : '') + '" data-badge="' + route + '">' + count + '</span>' : '') + '</a>';
  }

  var side = '<div class="brand">' + (M.subject ? '<div class="kicker">' + esc(M.subject) + '</div>' : '') + '<div class="product">' + esc(M.title) + '</div>' +
    (M.badge ? '<span class="profile">' + esc(M.badge.toUpperCase()) + '</span>' : '') + '<div class="customer">' + esc(M.customer) + '</div>' +
    '<div class="date">' + esc(M.domain) + '<br>' + esc(M.date) + '</div></div><nav aria-label="' + esc(L.menu) + '">' +
    navItem('overview', 'overview', L.navOverview) +
    navItem('areas', 'areas', L.navAreas, D.areas.length) +
    '<div class="nav-sub">' + D.areas.map(function (a) {
      return '<a class="nav-item" href="#/area/' + encodeURIComponent(a.id) + '" data-route="area/' + esc(a.id) + '" title="' + esc(a.title) + '">' +
        '<span class="code">' + esc(a.id) + '</span>' + sq(a.status === 'warning' ? 'warn' : a.status === 'notAssessed' ? 'na' : a.status, true) +
        '<span class="label">' + esc(a.short) + '</span><span class="n">' + (a.index == null ? '–' : a.index) + '</span></a>';
    }).join('') + '</div>' +
    navItem('findings', 'findings', L.navFindings, allFindings().filter(isOpen).length, criticalOpen > 0) +
    (hasPathCheck ? navItem('paths', 'paths', L.navPaths, D.attackPaths.length, D.attackPaths.length > 0) : '') +
    navItem('plan', 'plan', L.navPlan, packages) +
    navItem('manual', 'manual', L.navManual, ratedCount() + '/' + manualTotal) +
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

  function updateBadges() {
    var b = sideEl.querySelector('[data-badge="findings"]');
    if (b) { b.textContent = allFindings().filter(isOpen).length; }
    var m = sideEl.querySelector('[data-badge="manual"]');
    if (m) { m.textContent = ratedCount() + '/' + manualTotal; }
  }

  menuBtn.addEventListener('click', function () {
    var open = !sideEl.classList.contains('open');
    sideEl.classList.toggle('open', open);
    scrim.classList.toggle('on', open);
    menuBtn.setAttribute('aria-expanded', String(open));
  });

  // ------------------------------------------------------------ routing

  var current = { path: null, list: [] };
  var scrollTarget = null;

  function parse() {
    var hash = (location.hash || '').replace(/^#\/?/, '');
    var q = hash.indexOf('?');
    var path = q < 0 ? hash : hash.slice(0, q);
    var params = new URLSearchParams(q < 0 ? '' : hash.slice(q + 1));
    return { path: decodeURIComponent(path || 'overview'), params: params };
  }

  function hrefWith(path, params) {
    var s = params.toString();
    return '#/' + path + (s ? '?' + s : '');
  }

  function go(path, params) { location.hash = hrefWith(path, params || new URLSearchParams()); }

  function setFinding(id) {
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
      if (scrollTarget) { var target = document.getElementById(scrollTarget); scrollTarget = null; if (target) { target.scrollIntoView(); } }
      sideEl.classList.remove('open');
      menuBtn.setAttribute('aria-expanded', 'false');
      if (!r.params.get('f')) { scrim.classList.remove('on'); }
    }
    syncDrawer(r.params.get('f'));
  }

  function render(r) {
    var parts = r.path.split('/');
    var view = parts[0];
    hideTip();
    Array.prototype.forEach.call(sideEl.querySelectorAll('.nav-item'), function (a) {
      var on = a.getAttribute('data-route') === r.path;
      a.classList.toggle('on', on);
      if (on) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
    current.list = allFindings().map(function (f) { return f.id; });
    filtered = null;
    switch (view) {
      case 'areas': viewAreas(); break;
      case 'area': viewArea(parts.slice(1).join('/')); break;
      case 'findings': viewFindings(r.params); break;
      case 'paths': viewPaths(r.params); break;
      case 'plan': viewPlan(); break;
      case 'manual': viewManual(r.params); break;
      case 'method': viewMethod(); break;
      default: viewOverview();
    }
    document.title = M.title + ' · ' + (titles[view] || L.navOverview) + ' · ' + M.customer;
  }

  var titles = { overview: L.navOverview, areas: L.navAreas, area: L.area, findings: L.navFindings, paths: L.navPaths, plan: L.navPlan, manual: L.navManual, method: L.navMethod };

  function head(eyebrow, title, right, bigNum) {
    return '<header class="view-head"><div class="title-row">' + (bigNum ? '<div class="big-num">' + esc(bigNum) + '</div>' : '') +
      '<div><div class="eyebrow">' + esc(eyebrow) + (M.simulated ? '<span class="sim-banner">' + esc(L.simulationBanner) + '</span>' : '') + '</div>' +
      '<h1>' + esc(title) + '</h1></div></div>' + (right || '') + '</header>';
  }

  function metaRight() {
    return '<div class="meta">' + esc(M.customer) + '<br>' + esc(L.domain) + ': ' + esc(M.domain) + '<br>' + esc(M.date) + '</div>';
  }

  // ------------------------------------------------------------ charts

  function donut(index, grade, size) {
    var r = 40, c = 2 * Math.PI * r, share = (index == null ? 0 : index) / 100;
    return '<svg viewBox="0 0 100 100" width="' + size + '" height="' + size + '" role="img" aria-label="' + esc(L.overallIndex + ': ' + (index == null ? '–' : index) + ' / 100, ' + L.grade + ' ' + grade) + '">' +
      '<circle cx="50" cy="50" r="40" fill="none" stroke="#e8e6e1" stroke-width="9"/>' +
      '<circle cx="50" cy="50" r="40" fill="none" stroke="#6e2dc8" stroke-width="9" stroke-dasharray="' + (c * share).toFixed(2) + ' ' + c.toFixed(2) + '" transform="rotate(-90 50 50)"/>' +
      '<text x="50" y="52" text-anchor="middle" font-family="Arial" font-weight="700" font-size="21" fill="#1a1a1a">' + (index == null ? '–' : index) + '</text>' +
      '<text x="50" y="66" text-anchor="middle" font-family="DM Mono, monospace" font-size="7" fill="#646463">/ 100 · ' + esc(grade) + '</text></svg>';
  }

  function radar() {
    var n = D.areas.length;
    if (n < 3) { return areaIndexTable(); }
    var W = 540, H = 340, cx = W / 2, cy = 172, R = 112;
    function pt(i, v) { var a = -Math.PI / 2 + 2 * Math.PI * i / n; return [cx + Math.cos(a) * R * v, cy + Math.sin(a) * R * v]; }
    function poly(f) { var s = []; for (var i = 0; i < n; i++) { var p = pt(i, f(i)); s.push(p[0].toFixed(1) + ',' + p[1].toFixed(1)); } return s.join(' '); }
    var s = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(L.indexPerArea) + '">';
    [0.25, 0.5, 0.75, 1].forEach(function (ring) {
      s += '<polygon points="' + poly(function () { return ring; }) + '" fill="' + (ring === 1 ? '#f7f6f3' : 'none') + '" stroke="#e0deda" stroke-width="1"/>';
    });
    for (var i = 0; i < n; i++) { var e = pt(i, 1); s += '<line x1="' + cx + '" y1="' + cy + '" x2="' + e[0].toFixed(1) + '" y2="' + e[1].toFixed(1) + '" stroke="#e0deda" stroke-width="1"/>'; }
    s += '<text class="axis-label" x="' + (cx + 5) + '" y="' + (cy - R * 0.5 + 12) + '">50</text>';
    s += '<polygon points="' + poly(function (k) { return (D.areas[k].index || 0) / 100; }) + '" fill="#ece3f7" fill-opacity=".8" stroke="#6e2dc8" stroke-width="2" stroke-linejoin="round"/>';
    D.areas.forEach(function (a, k) {
      var p = pt(k, (a.index || 0) / 100), l = pt(k, 1.2);
      var anchor = Math.abs(l[0] - cx) < 10 ? 'middle' : l[0] < cx ? 'end' : 'start';
      var t = tip(a.id + ' · ' + a.title, L.index + ' ' + (a.index == null ? '–' : a.index + ' · ' + a.grade) + '   ' + counts(a));
      s += '<g class="hit" tabindex="0" role="link" data-go="area/' + esc(a.id) + '"' + t + ' aria-label="' + esc(a.title + ': ' + (a.index == null ? '–' : a.index)) + '">' +
        '<circle cx="' + p[0].toFixed(1) + '" cy="' + p[1].toFixed(1) + '" r="14" fill="transparent"/>' +
        '<circle class="mark" cx="' + p[0].toFixed(1) + '" cy="' + p[1].toFixed(1) + '" r="5" fill="#6e2dc8" stroke="#fff" stroke-width="2"/>' +
        '<text x="' + l[0].toFixed(1) + '" y="' + l[1].toFixed(1) + '" text-anchor="' + anchor + '" font-size="13" font-weight="700" fill="#1a1a1a">' + esc(a.short) + '</text>' +
        '<text x="' + l[0].toFixed(1) + '" y="' + (l[1] + 14).toFixed(1) + '" text-anchor="' + anchor + '" font-family="DM Mono, monospace" font-size="11" fill="#646463">' + esc(a.id) + ' · ' + (a.index == null ? '–' : a.index) + '</text></g>';
    });
    return s + '</svg>';
  }

  function areaIndexTable() {
    return '<table class="data-table"><thead><tr><th>' + esc(L.area) + '</th><th class="num">' + esc(L.index) + '</th><th class="num">' + esc(L.grade) + '</th></tr></thead><tbody>' +
      D.areas.map(function (a) {
        return '<tr class="click" data-go="area/' + esc(a.id) + '"><td><span class="id">' + esc(a.id) + '</span> ' + esc(a.title) + '</td><td class="num">' + (a.index == null ? '–' : a.index) + '</td><td class="num">' + esc(a.grade) + '</td></tr>';
      }).join('') + '</tbody></table>';
  }

  function stackSegments(parts, total, width) {
    return parts.filter(function (p) { return p.n > 0; }).map(function (p) {
      return '<i class="' + p.k + '" style="width:' + (width * p.n / total).toFixed(2) + '%"' + tip(L[p.k], cnt(p.n, 'nChecks')) + '></i>';
    }).join('');
  }

  function areaParts(a) {
    return [{ k: 'fail', n: a.failed }, { k: 'warn', n: a.warnings }, { k: 'partial', n: a.partial || 0 }, { k: 'pass', n: a.passed }, { k: 'acc', n: a.accepted },
      { k: 'na', n: a.notAssessed }, { k: 'nr', n: a.notPresent || 0 }];
  }

  function statusLegend(keys) {
    return '<div class="legend">' + keys.map(function (k) { return '<span>' + sq(k, true) + esc(L[k]) + '</span>'; }).join('') + '</div>';
  }

  function areaStacks() {
    var max = Math.max.apply(null, D.areas.map(function (a) { return a.checks; }).concat([1]));
    return D.areas.map(function (a) {
      return '<button type="button" class="stackrow" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.title + ': ' + counts(a)) + '">' +
        '<span class="lbl"><b>' + esc(a.id) + '</b>' + esc(a.short) + '</span><span class="stack">' + stackSegments(areaParts(a), a.checks || 1, 100 * (a.checks || 1) / max) + '</span>' +
        '<span class="val">' + a.checks + '</span></button>';
    }).join('') + statusLegend(shownStatuses());
  }

  function severityBars() {
    var data = SEV.map(function (s) { return { s: s, n: openFindings.filter(function (f) { return f.severity === s; }).length }; });
    var max = Math.max.apply(null, data.map(function (d) { return d.n; }).concat([1]));
    var W = 330, rowH = 34, H = data.length * rowH, lx = 72;
    var s = '<svg viewBox="0 0 ' + W + ' ' + H + '" role="img" aria-label="' + esc(L.openBySeverity) + '">';
    data.forEach(function (d, i) {
      var y = i * rowH, w = (W - lx - 46) * d.n / max;
      var params = new URLSearchParams(); params.set('status', 'fail,warn'); params.set('sev', d.s);
      s += '<g class="hit" tabindex="0" role="link" data-href="' + esc(hrefWith('findings', params)) + '"' + tip(sevLabel(d.s), cnt(d.n, 'nFindings')) + ' aria-label="' + esc(sevLabel(d.s) + ': ' + d.n) + '">' +
        '<rect x="0" y="' + y + '" width="' + W + '" height="' + rowH + '" fill="transparent"/>' +
        '<text x="0" y="' + (y + 21) + '" font-size="13" fill="#1a1a1a">' + esc(sevLabel(d.s)) + '</text>' +
        (d.n > 0 ? '<path class="mark" d="' + barPath(lx, y + 8, Math.max(w, 4), 18) + '" style="fill:var(--sev-' + d.s + ')"/>' : '<rect x="' + lx + '" y="' + (y + 16) + '" width="2" height="2" fill="#c9c8c4"/>') +
        '<text x="' + (lx + Math.max(w, 2) + 8) + '" y="' + (y + 21) + '" font-family="DM Mono, monospace" font-size="12" fill="#646463">' + d.n + '</text></g>';
    });
    return s + '</svg>';
  }

  /* a horizontal bar anchored at x with rounded data end */
  function barPath(x, y, w, h) {
    var r = Math.min(4, w / 2, h / 2);
    return 'M' + x + ',' + y + 'h' + (w - r) + 'a' + r + ',' + r + ' 0 0 1 ' + r + ',' + r + 'v' + (h - 2 * r) + 'a' + r + ',' + r + ' 0 0 1 -' + r + ',' + r + 'h-' + (w - r) + 'z';
  }

  function statusSplit() {
    var P = D.posture;
    var n = { fail: P.failed, warn: P.warnings, partial: P.partial || 0, pass: P.passed, acc: P.accepted, na: P.notAssessed, nr: P.notPresent || 0 };
    var parts = shownStatuses().map(function (k) { return { k: k, n: n[k] }; });
    return '<div class="stack" style="height:22px">' + stackSegments(parts, P.checks || 1, 100) + '</div>' +
      '<table class="data-table" style="margin-top:12px">' + parts.map(function (p) {
        var params = new URLSearchParams(); params.set('status', p.k);
        return '<tr class="click" data-href="' + esc(hrefWith('findings', params)) + '"><td>' + statusChip(p.k) + '</td><td class="num">' + p.n + '</td><td class="num">' +
          Math.round(100 * p.n / (P.checks || 1)) + ' %</td></tr>';
      }).join('') + '</table>';
  }

  function indexCourse(width, height, compact) {
    var pts = [{ label: L.now, title: L.indexToday, v: D.plan.indexNow, before: null }];
    D.plan.phases.forEach(function (ph) {
      ph.packages.forEach(function (p) { pts.push({ label: ph.number + '.' + (ph.packages.indexOf(p) + 1), title: p.title, v: p.indexAfter, before: p.indexBefore, phase: ph.number }); });
    });
    var padL = compact ? 26 : 34, padR = 12, padT = 12, padB = compact ? 20 : 30;
    var iw = width - padL - padR, ih = height - padT - padB;
    function x(i) { return padL + (pts.length === 1 ? iw / 2 : iw * i / (pts.length - 1)); }
    function y(v) { return padT + ih * (1 - v / 100); }
    var s = '<svg viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="' + esc(L.indexCourse) + '">';
    [0, 50, 100].forEach(function (g) {
      s += '<line x1="' + padL + '" x2="' + (width - padR) + '" y1="' + y(g) + '" y2="' + y(g) + '" stroke="#e8e6e1"/>' +
        '<text class="axis-label" x="' + (padL - 6) + '" y="' + (y(g) + 4) + '" text-anchor="end">' + g + '</text>';
    });
    var d = pts.map(function (p, i) { return (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(p.v).toFixed(1); }).join('');
    s += '<path d="' + d + '" fill="none" stroke="#6e2dc8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>';
    var step = pts.length > 1 ? iw / (pts.length - 1) : iw;
    pts.forEach(function (p, i) {
      var line = p.before == null ? String(p.v) : p.before + ' → ' + p.v;
      s += '<g class="hit"' + tip(p.label + ' · ' + p.title, L.index + ' ' + line) + '><rect x="' + (x(i) - step / 2).toFixed(1) + '" y="' + padT + '" width="' + Math.max(step, 10).toFixed(1) + '" height="' + ih + '" fill="transparent"/>' +
        '<circle class="mark" cx="' + x(i).toFixed(1) + '" cy="' + y(p.v).toFixed(1) + '" r="' + (i === 0 || i === pts.length - 1 ? 5 : 4) + '" fill="' + (i === 0 ? '#b40f82' : '#6e2dc8') + '" stroke="#fff" stroke-width="2"/></g>';
      if (!compact && (pts.length <= 16 || i % Math.ceil(pts.length / 16) === 0)) {
        s += '<text class="axis-label" x="' + x(i).toFixed(1) + '" y="' + (height - 8) + '" text-anchor="middle">' + esc(p.label) + '</text>';
      }
    });
    var last = pts[pts.length - 1];
    s += '<text x="' + (x(pts.length - 1) - 6).toFixed(1) + '" y="' + (y(last.v) - 10).toFixed(1) + '" text-anchor="end" font-family="DM Mono, monospace" font-size="12" fill="#1a1a1a">' + last.v + '</text>';
    s += '<text x="' + (x(0) + 6).toFixed(1) + '" y="' + (y(pts[0].v) + (pts[0].v > 85 ? 18 : -10)).toFixed(1) + '" font-family="DM Mono, monospace" font-size="12" fill="#1a1a1a">' + pts[0].v + '</text>';
    return s + '</svg>';
  }

  function finalIndex() {
    var phases = D.plan.phases;
    return phases.length ? phases[phases.length - 1].indexAfter : D.plan.indexNow;
  }

  // ------------------------------------------------------------ views: overview

  function viewOverview() {
    var P = D.posture;
    var params = function (o) { var p = new URLSearchParams(); Object.keys(o).forEach(function (k) { p.set(k, o[k]); }); return hrefWith('findings', p); };
    var kpi = function (k, v, href, cls) { return '<a class="kpi" href="' + esc(href) + '"><div class="k">' + esc(k) + '</div><div class="v ' + (cls || '') + '">' + esc(v) + '</div></a>'; };
    var top = D.findings.filter(function (f) { return f.status === 'fail'; }).slice(0, 8);
    var html = head(M.profileTitle, L.managementSummary, metaRight()) +
      '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="hero"><div class="donut-wrap">' + donut(P.index, P.grade, 190) + '<div class="cap">' + esc(L.overallIndex) + '</div></div>' +
      '<div><p class="summary-text">' + esc(D.summary) + '</p><div class="kpis">' +
      kpi(L.areas, D.areas.length, '#/areas') +
      kpi(L.checks, P.checks, '#/findings') +
      kpi(L.assessed, P.assessed, params({ status: 'fail,warn,partial,acc,pass' })) +
      kpi(L.findings, P.failed + P.warnings, params({ status: 'fail,warn' })) +
      kpi(L.criticalFindings, P.critical, params({ status: 'fail', sev: 'critical' }), P.critical > 0 ? 'crit' : '') +
      kpi(L.affectedObjects, num(P.objects), params({ status: 'fail,warn' })) +
      '</div></div></div></section>' +
      '<section class="panel span-5"><div class="panel-head"><div><h3>' + esc(L.indexPerArea) + '</h3><div class="sub">' + esc(L.indexPerAreaSub) + '</div></div>' +
      '<button type="button" class="toggle" data-toggle="radar">' + esc(L.tableView) + '</button></div><div class="chart" id="radar">' + radar() + '</div></section>' +
      '<section class="panel span-7"><div class="panel-head"><div><h3>' + esc(L.resultsPerArea) + '</h3><div class="sub">' + esc(L.resultsPerAreaSub) + '</div></div>' +
      '<a class="link-btn" href="#/areas">' + esc(L.showAll) + ' →</a></div><div class="chart">' + areaStacks() + '</div></section>' +
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.openBySeverity) + '</h3><div class="sub">' + esc(L.openBySeveritySub) + '</div></div></div><div class="chart">' + severityBars() + '</div></section>' +
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.statusSplit) + '</h3><div class="sub">' + esc(cnt(P.checks, 'nChecks')) + '</div></div></div>' + statusSplit() + '</section>' +
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.navPlan) + '</h3><div class="sub">' + esc(L.indexCourseSub) + '</div></div><a class="link-btn" href="#/plan">' + esc(L.showAll) + ' →</a></div>' +
      '<div class="kpis" style="margin-top:0;border-top:0">' + '<a class="kpi" href="#/plan"><div class="k">' + esc(L.indexToday) + '</div><div class="v">' + D.plan.indexNow + '</div></a>' +
      '<a class="kpi" href="#/plan"><div class="k">' + esc(L.indexAfterPlan) + '</div><div class="v">' + finalIndex() + '</div></a>' +
      (hasPathCheck ? '<a class="kpi" href="#/paths"><div class="k">' + esc(L.navPaths) + '</div><div class="v' + (D.attackPaths.length ? ' crit' : '') + '">' + D.attackPaths.length + '</div></a>' : '<a class="kpi" href="#/plan"><div class="k">' + esc(L.packages) + '</div><div class="v">' + packages + '</div></a>') +
      '</div><div class="chart">' + indexCourse(380, 120, true) + '</div></section>' +
      '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.topFindings) + '</h3><div class="sub">' + esc(L.topFindingsSub) + '</div></div>' +
      '<a class="link-btn" href="' + esc(params({ status: 'fail,warn' })) + '">' + esc(L.showAll) + ' →</a></div>' + findingTable(top, false) + '</section>' +
      '</div>';
    main.innerHTML = html;
    current.list = top.map(function (f) { return f.id; });
  }

  function findingTable(list, sortable, sort, withNotes) {
    if (!list.length) { return '<p class="empty">' + esc(L.noMatch) + '</p>'; }
    function th(key, label, cls) {
      if (!sortable) { return '<th class="' + (cls || '') + '">' + esc(label) + '</th>'; }
      var on = sort && sort.key === key;
      return '<th class="' + (cls || '') + '" aria-sort="' + (on ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none') + '"><button type="button" class="link-btn" style="color:inherit" data-sort="' + key + '">' +
        esc(label) + (on ? (sort.dir > 0 ? ' ↑' : ' ↓') : '') + '</button></th>';
    }
    var noted = {};
    return '<table class="data-table"><thead><tr>' + th('status', L.status, '') + th('id', 'ID', '') + th('title', L.title, '') + th('area', L.area, 'hide-sm') + th('severity', L.severity, '') + th('objects', L.objects, 'num hide-sm') +
      '</tr></thead><tbody>' + list.map(function (f) {
        var note = withNotes ? groupNoteBefore(f, list, noted) : null;
        return (note ? '<tr class="group-note"><td></td><td colspan="5">' + esc(note) + '</td></tr>' : '') +
          '<tr class="click" data-finding="' + esc(f.id) + '"><td>' + statusChip(f.status, f.manual) + '</td><td class="id">' + esc(f.id) + '</td><td><div class="t">' + esc(f.title) +
          (f.manual ? '<span class="basic-tag">' + esc(L.manualTag) + '</span>' : '') + '</div><div class="s">' + (f.manual ? (f.comment ? esc(L.comment) + ': ' + esc(f.comment) : '') : esc(f.summary)) + '</div></td>' +
          '<td class="hide-sm"><span class="id">' + esc(f.area) + '</span><br>' + esc(areaShort(f.area)) + '</td><td>' + sevCell(f) + '</td><td class="num hide-sm">' + (f.affected ? num(f.affected) : '–') + '</td></tr>';
      }).join('') + '</tbody></table>';
  }

  // ------------------------------------------------------------ views: areas

  function areaCss(a) { return a.status === 'warning' ? 'warn' : a.status === 'notAssessed' ? 'na' : a.status; }

  function viewAreas() {
    var html = head(M.profileTitle, L.navAreas, metaRight()) +
      '<p class="lead">' + esc(L.indexPerAreaSub) + '</p>' +
      '<section class="panel"><table class="data-table"><thead><tr><th>ID</th><th></th><th>' + esc(L.area) + '</th><th>' + esc(L.index) + '</th><th class="hide-sm">' + esc(L.resultsPerAreaSub) +
      '</th><th class="num">' + esc(L.openFindings) + '</th></tr></thead><tbody>' + D.areas.map(function (a) {
        return '<tr class="click" data-go="area/' + esc(a.id) + '"><td class="id">' + esc(a.id) + '</td><td>' + sq(areaCss(a)) + '</td><td><div class="t">' + esc(a.title) +
          (a.basic ? '<span class="basic-tag">BASIC</span>' : '') + '</div><div class="s">' + esc(a.summary) + '</div></td>' +
          '<td><div class="bar-cell"><span class="bar"><i style="width:' + (a.index || 0) + '%"></i></span><span class="mono">' + (a.index == null ? '–' : a.index + ' · ' + a.grade) + '</span></div></td>' +
          '<td class="hide-sm" style="min-width:160px"><div class="stack">' + stackSegments(areaParts(a), a.checks || 1, 100) + '</div><div class="s mono">' + esc(counts(a)) + '</div></td>' +
          '<td class="num">' + (a.failed + a.warnings) + '</td></tr>';
      }).join('') + '</tbody></table>' + statusLegend(shownStatuses()) + '</section>';
    main.innerHTML = html;
  }

  /* compact rows of a list; the collective note of a group stands above the first of its members */
  function compactRows(list) {
    var noted = {};
    return list.map(function (f) {
      var note = groupNoteBefore(f, list, noted);
      return (note ? '<p class="group-note">' + esc(note) + '</p>' : '') + frow(f, true);
    }).join('');
  }

  function viewArea(id) {
    var a = areaById[id];
    if (!a) { viewAreas(); return; }
    var pos = D.areas.indexOf(a);
    var results = a.checkIds.map(function (c) { return findingById[c]; }).filter(Boolean);
    results.sort(function (x, y) { return ORDER[x.status] - ORDER[y.status] || y.severityRank - x.severityRank || y.weight - x.weight || x.id.localeCompare(y.id); });
    results = groupTogether(results);
    function only(statuses) { return results.filter(function (f) { return statuses.indexOf(f.status) >= 0; }); }
    var open = only(['fail', 'warn', 'acc']);
    var partial = only(['partial']);
    var na = only(['na']);
    var nr = only(['nr']);
    var passed = only(['pass']);
    var box = '<div class="scorebox"><div class="pct">' + (a.index == null ? '–' : a.index) + '<small>/ 100 · ' + esc(a.grade) + '</small></div>' +
      '<div class="sub">' + a.assessed + ' ' + esc(L.ofTotal) + ' ' + a.checks + ' ' + esc(pl(a.checks, 'checksAssessed')) + '</div><div class="bar"><i style="width:' + (a.index || 0) + '%"></i></div>' +
      '<div class="counts"><span>✓ ' + a.passed + '</span><span>~ ' + a.warnings + '</span><span>✗ ' + a.failed + '</span>' + (a.partial ? '<span>◐ ' + a.partial + '</span>' : '') +
      '<span>— ' + (a.notAssessed + (a.notPresent || 0) + a.accepted) + '</span></div></div>';
    var html = head(a.id + ' · ' + L.area + ' ' + (pos + 1) + ' ' + L.ofTotal + ' ' + D.areas.length + (a.basic ? ' · BASIC' : ''), a.title, box) +
      '<p class="lead"><span class="muted">' + esc(L.scope) + ': </span>' + esc(a.summary) + '</p>' +
      '<div class="stack" style="height:12px;max-width:900px">' + stackSegments(areaParts(a), a.checks || 1, 100) + '</div>' +
      '<div class="subhead">' + esc(L.openFindings) + ' (' + open.length + ')</div>' +
      (open.length ? open.map(function (f) { return frow(f, false); }).join('') : '<p class="empty">' + esc(L.noOpen) + '</p>');
    if (a.checkIds.indexOf('PC-PATH-001') >= 0 && D.attackPaths.length) {
      html += '<div class="subhead">' + esc(L.navPaths) + ' (' + D.attackPaths.length + ')</div>' + D.attackPaths.slice(0, 8).map(pathRow).join('') +
        (D.attackPaths.length > 8 ? '<p style="margin-top:10px"><a class="link-btn" href="#/paths">' + esc(L.showAll) + ' →</a></p>' : '');
    }
    if (partial.length) { html += '<div class="subhead">' + esc(L.partialChecks) + ' (' + partial.length + ')</div>' + partial.map(function (f) { return frow(f, false); }).join(''); }
    if (na.length) { html += '<div class="subhead">' + esc(L.notAssessedChecks) + ' (' + na.length + ')</div>' + compactRows(na); }
    if (nr.length) { html += '<div class="subhead">' + esc(L.notPresentChecks) + ' (' + nr.length + ')</div>' + compactRows(nr); }
    if (passed.length) { html += '<div class="subhead">' + esc(L.requirementsMet) + ' (' + passed.length + ')</div>' + compactRows(passed); }
    if (a.manual.length) {
      html += '<div class="box"><div class="t">' + esc(L.manualReview) + '</div><ul class="rv-list">' + a.manual.map(function (m, i) {
        var id = a.id + '-M' + (i + 1), r = reviewOf(id);
        return '<li>' + (r.status === 'open' ? '<span class="sq sm open" aria-hidden="true"></span>' : sq(reviewCss(r.status), true)) + '<span><b>' + esc(reviewLabel(r.status)) + '</b>' +
          (r.status === 'fail' || r.status === 'warn' ? ' ' + sevChip(r.severity) : '') + ' — ' + esc(m) + (r.comment ? '<span class="rv-c">' + esc(L.comment) + ': ' + esc(r.comment) + '</span>' : '') + '</span></li>';
      }).join('') + '</ul><p style="margin-top:10px"><a class="link-btn" href="#/manual?area=' + encodeURIComponent(a.id) + '">' + esc(L.rateNow) + ' →</a></p></div>';
    }
    var prev = D.areas[pos - 1], next = D.areas[pos + 1];
    html += '<div style="display:flex;justify-content:space-between;margin-top:30px;gap:12px">' +
      (prev ? '<a class="link-btn" href="#/area/' + encodeURIComponent(prev.id) + '">← ' + esc(prev.id + ' ' + prev.short) + '</a>' : '<span></span>') +
      (next ? '<a class="link-btn" href="#/area/' + encodeURIComponent(next.id) + '">' + esc(next.id + ' ' + next.short) + ' →</a>' : '<span></span>') + '</div>';
    main.innerHTML = html;
    current.list = results.map(function (f) { return f.id; });
  }

  function frow(f, compact) {
    if (compact) {
      return '<button type="button" class="frow compact" data-finding="' + esc(f.id) + '"><span class="id">' + esc(f.id) + '</span><span>' + sq(f.status, true) + '</span><h4>' + esc(f.title) + '</h4>' + statusChip(f.status) + '</button>';
    }
    var details = f.details.slice(0, 3).map(esc).join('<br>');
    var more = f.details.length + f.moreDetails - 3;
    return '<button type="button" class="frow" data-finding="' + esc(f.id) + '"><span class="id">' + esc(f.id) + '</span><span>' + sq(f.status) + '</span>' +
      '<span><h4>' + esc(f.title) + '</h4><p class="desc">' + esc(f.summary) + '</p>' +
      (details ? '<p class="desc mono" style="font-size:12px">' + details + (more > 0 ? '<br>… +' + more : '') + '</p>' : '') + '</span>' +
      '<span class="rec"><span class="lbl">' + statusChip(f.status) + sevCell(f) + (f.affected ? '<span>' + esc(cnt(f.affected, 'nObjects')) + '</span>' : '') + '</span>' +
      esc((f.remediationHtml && f.remediation) || '—') + '</span></button>';
  }

  // ------------------------------------------------------------ views: findings

  var sortState = { key: null, dir: 1 };

  function viewFindings(params) {
    var statusSel = (params.get('status') || '').split(',').filter(function (s) { return STATUS.indexOf(s) >= 0; });
    var sev = params.get('sev') || '';
    var area = params.get('area') || '';
    var q = params.get('q') || '';
    var src = params.get('src') || '';
    var everything = allFindings();
    var countBy = {};
    STATUS.forEach(function (s) { countBy[s] = everything.filter(function (f) { return f.status === s; }).length; });
    main.innerHTML = head(M.profileTitle, L.navFindings, metaRight()) +
      '<div class="filters" role="search"><input type="search" id="f-q" placeholder="' + esc(L.search) + '" aria-label="' + esc(L.search) + '" value="' + esc(q) + '">' +
      '<select id="f-sev" aria-label="' + esc(L.severity) + '"><option value="">' + esc(L.allSeverities) + '</option>' + SEV.map(function (s) { return '<option value="' + s + '"' + (s === sev ? ' selected' : '') + '>' + esc(sevLabel(s)) + '</option>'; }).join('') + '</select>' +
      '<select id="f-area" aria-label="' + esc(L.area) + '"><option value="">' + esc(L.allAreas) + '</option>' + D.areas.map(function (a) { return '<option value="' + esc(a.id) + '"' + (a.id === area ? ' selected' : '') + '>' + esc(a.id + ' · ' + a.short) + '</option>'; }).join('') + '</select>' +
      '<select id="f-src" aria-label="' + esc(L.source) + '"><option value="">' + esc(L.allSources) + '</option><option value="auto"' + (src === 'auto' ? ' selected' : '') + '>' + esc(L.automatedSource) + '</option><option value="manual"' + (src === 'manual' ? ' selected' : '') + '>' + esc(L.manualSource) + '</option></select>' +
      '<button type="button" class="toggle" id="f-reset">' + esc(L.resetFilters) + '</button></div>' + exportBar(true) +
      '<div class="chips" style="margin-bottom:14px">' + STATUS.map(function (s) {
        return '<button type="button" class="chip" data-status="' + s + '" aria-pressed="' + (statusSel.indexOf(s) >= 0) + '">' + sq(s, true) + esc(L[s]) + ' <span class="c">' + countBy[s] + '</span></button>';
      }).join('') + '</div><p class="result-count" id="f-count" aria-live="polite"></p><section class="panel" id="f-list"></section>';

    var state = { status: statusSel, sev: sev, area: area, q: q, src: src };
    function update(pushUrl) {
      var needle = state.q.trim().toLowerCase();
      var list = everything.filter(function (f) {
        if (state.status.length && state.status.indexOf(f.status) < 0) { return false; }
        if (state.src && (state.src === 'manual') !== !!f.manual) { return false; }
        if (state.sev && f.severity !== state.sev) { return false; }
        if (state.area && f.areas.indexOf(state.area) < 0) { return false; }
        if (needle) {
          var hay = (f.id + ' ' + f.title + ' ' + (f.summary || '') + ' ' + f.category + ' ' + (f.comment || '') + ' ' + f.details.join(' ')).toLowerCase();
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
            // an unrated severity (partly assessed, not assessable, not applicable) sorts after low
            case 'severity': a = UNRATED[x.status] ? 1 : -x.severityRank; b = UNRATED[y.status] ? 1 : -y.severityRank; break;
            case 'objects': a = -x.affected; b = -y.affected; break;
            case 'area': a = x.area; b = y.area; break;
            case 'title': a = x.title.toLowerCase(); b = y.title.toLowerCase(); break;
            default: a = x.id; b = y.id;
          }
          return (a < b ? -1 : a > b ? 1 : 0) * d || x.id.localeCompare(y.id);
        });
      }
      document.getElementById('f-list').innerHTML = findingTable(list, true, sortState, true);
      document.getElementById('f-count').textContent = L.entries + ': ' + list.length + ' ' + L.ofTotal + ' ' + everything.length;
      current.list = list.map(function (f) { return f.id; });
      filtered = list;
      var scope = document.getElementById('x-scope');
      if (scope) { scope.parentNode.lastChild.textContent = ' ' + L.exportScope + ' (' + list.length + ')'; }
      if (pushUrl) {
        var p = new URLSearchParams();
        if (state.status.length) { p.set('status', state.status.join(',')); }
        if (state.sev) { p.set('sev', state.sev); }
        if (state.area) { p.set('area', state.area); }
        if (state.q) { p.set('q', state.q); }
        if (state.src) { p.set('src', state.src); }
        var url = hrefWith('findings', p);
        current.key = 'findings?' + p.toString();
        history.replaceState(null, '', url);
      }
    }
    var qEl = document.getElementById('f-q');
    var timer;
    qEl.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { state.q = qEl.value; update(true); }, 120); });
    document.getElementById('f-sev').addEventListener('change', function (e) { state.sev = e.target.value; update(true); });
    document.getElementById('f-area').addEventListener('change', function (e) { state.area = e.target.value; update(true); });
    document.getElementById('f-src').addEventListener('change', function (e) { state.src = e.target.value; update(true); });
    document.getElementById('f-reset').addEventListener('click', function () {
      state = { status: [], sev: '', area: '', q: '', src: '' };
      sortState = { key: null, dir: 1 };
      qEl.value = ''; document.getElementById('f-sev').value = ''; document.getElementById('f-area').value = ''; document.getElementById('f-src').value = '';
      Array.prototype.forEach.call(main.querySelectorAll('.chip[data-status]'), function (c) { c.setAttribute('aria-pressed', 'false'); });
      update(true);
    });
    Array.prototype.forEach.call(main.querySelectorAll('.chip[data-status]'), function (chip) {
      chip.addEventListener('click', function () {
        var s = chip.getAttribute('data-status');
        var i = state.status.indexOf(s);
        if (i >= 0) { state.status.splice(i, 1); } else { state.status.push(s); }
        chip.setAttribute('aria-pressed', String(i < 0));
        update(true);
      });
    });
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

  // ------------------------------------------------------------ views: attack paths

  function kindLabel(kind) { return L['kind' + cap(kind)] || L.kindPrincipal; }

  function pathRow(p) {
    var exposure = p.kind !== 'broad' && p.exposed > 0 ? ' · ' + cnt(p.exposed, 'viaMembership') : '';
    return '<div class="path"><div class="entry"><b>' + esc(p.entry) + '</b><span>' + esc(kindLabel(p.kind) + exposure) + ' · ' + esc(cnt(p.length, 'steps')) + '</span></div>' +
      '<div class="chain"><span class="node' + (p.kind === 'broad' ? ' broad' : '') + '">' + esc(p.entry) + '</span>' + p.steps.map(function (s) {
        return '<span class="rel">' + esc(s.relation) + '</span><span class="node' + (s.tier0 ? ' t0' : '') + '">' + esc(s.to) + '</span>';
      }).join('') + '</div></div>';
  }

  function viewPaths(params) {
    var paths = D.attackPaths;
    var html = head(M.profileTitle, L.navPaths, metaRight()) + '<p class="lead">' + esc(L.pathsLead) + '</p>';
    if (!hasPathCheck) { main.innerHTML = html + '<p class="empty">' + esc(L.pathsAdvancedOnly) + '</p>'; return; }
    if (!paths.length) { main.innerHTML = html + '<p class="empty">' + esc(L.noPaths) + '</p>'; return; }
    var kinds = [];
    paths.forEach(function (p) { if (kinds.indexOf(p.kind) < 0) { kinds.push(p.kind); } });
    var broad = paths.filter(function (p) { return p.kind === 'broad'; }).length;
    var shortest = Math.min.apply(null, paths.map(function (p) { return p.length; }));
    var kind = params.get('kind') || '';
    html += '<section class="panel" style="margin-bottom:18px"><div class="kpis" style="margin-top:0;border-top:0">' +
      '<div class="kpi"><div class="k">' + esc(L.paths) + '</div><div class="v crit">' + paths.length + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.broadPaths) + '</div><div class="v' + (broad ? ' crit' : '') + '">' + broad + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.shortest) + '</div><div class="v">' + shortest + ' <span class="mono" style="font-size:13px;font-weight:400">' + esc(pl(shortest, 'steps')) + '</span></div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.entry) + '</div><div class="v">' + kinds.length + '</div></div></div></section>' +
      '<div class="chips" style="margin-bottom:12px"><a class="chip" href="#/paths" aria-pressed="' + (!kind) + '">' + esc(L.allKinds) + ' <span class="c">' + paths.length + '</span></a>' +
      kinds.map(function (k) {
        var p = new URLSearchParams(); p.set('kind', k);
        return '<a class="chip" href="' + esc(hrefWith('paths', p)) + '" aria-pressed="' + (k === kind) + '">' + esc(kindLabel(k)) + ' <span class="c">' + paths.filter(function (x) { return x.kind === k; }).length + '</span></a>';
      }).join('') + '</div>' +
      '<section class="panel">' + paths.filter(function (p) { return !kind || p.kind === kind; }).map(pathRow).join('') + '</section>' +
      '<p style="margin-top:14px"><button type="button" class="link-btn" data-finding="PC-PATH-001">PC-PATH-001 · ' + esc((getFinding('PC-PATH-001') || {}).title || '') + ' →</button></p>';
    main.innerHTML = html;
    current.list = ['PC-PATH-001'];
  }

  // ------------------------------------------------------------ views: plan

  function viewPlan() {
    var html = head(M.profileTitle, L.navPlan, metaRight()) + (L.planLead ? '<p class="lead">' + esc(L.planLead) + '</p>' : '') +
      (packages && D.planNote ? '<p class="plan-note">' + esc(D.planNote) + '</p>' : '') + exportBar(false);
    var ids = [];
    if (!packages) {
      html += '<p class="empty">' + esc(L.noPlan) + '</p>';
    } else {
    html += '<div class="grid g-12"><section class="panel span-4"><div class="kpis" style="margin-top:0;border-top:0;grid-template-columns:1fr 1fr">' +
      '<div class="kpi"><div class="k">' + esc(L.indexToday) + '</div><div class="v">' + D.plan.indexNow + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.indexAfterPlan) + '</div><div class="v">' + finalIndex() + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.packages) + '</div><div class="v">' + packages + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.openFindings) + '</div><div class="v">' + allFindings().filter(isOpen).length + '</div></div></div></section>' +
      '<section class="panel span-8"><div class="panel-head"><div><h3>' + esc(L.indexCourse) + '</h3><div class="sub">' + esc(L.indexCourseSub) + '</div></div></div><div class="chart">' + indexCourse(760, 200, false) + '</div></section></div>';
    D.plan.phases.forEach(function (ph) {
      html += '<section class="phase"><div class="phase-head"><span class="num">' + ph.number + '</span><h3>' + esc(ph.title) + '</h3><span class="when">' + esc(ph.when) + ' · ' + esc(L.indexAfter) + ' ' + ph.indexAfter + '</span></div>' +
        '<div class="pkg pkg-head"><span>' + esc(L.packages) + '</span><span>' + esc(L.owner) + '</span><span>' + esc(L.effort) + '</span><span>' + esc(L.findings) + '</span><span>' + esc(L.indexAfter) + '</span></div>' +
        ph.packages.map(function (p, i) {
          ids = ids.concat(p.findings);
          return '<div class="pkg"><div><b>' + ph.number + '.' + (i + 1) + ' ' + esc(p.title) + '</b><span class="goal">' + esc(p.goal) + '</span><div class="fl">' +
            p.findings.map(function (f) { return '<button type="button" data-finding="' + esc(f) + '"' + tip(f, (findingById[f] || {}).title || '') + '>' + esc(f) + '</button>'; }).join('') + '</div></div>' +
            '<div><span class="k">' + esc(L.owner) + '</span>' + esc(p.owner) + '</div><div><span class="k">' + esc(L.effort) + '</span>' + esc(p.effort) + '</div>' +
            '<div class="num"><span class="k">' + esc(L.findings) + '</span>✗ ' + p.failed + ' · ~ ' + p.warnings + '</div>' +
            '<div class="num"><span class="k">' + esc(L.indexAfter) + '</span>' + p.indexBefore + ' → <b style="display:inline">' + p.indexAfter + '</b></div></div>';
        }).join('') + '</section>';
    });
    }
    var manual = allFindings().filter(function (f) { return f.manual && isOpen(f); });
    html += '<section class="phase" id="plan-manual"><div class="phase-head"><span class="num">M</span><h3>' + esc(L.manualActions) + '</h3><span class="when">' + esc(cnt(manual.length, 'nFindings')) + '</span></div>';
    if (!manual.length) {
      html += '<p class="empty">' + esc(L.noManualActions) + ' <a class="link-btn" href="#/manual">' + esc(L.rateNow) + ' →</a></p>';
    } else {
      html += '<p class="muted" style="margin:10px 0 0">' + esc(L.manualActionsLead) + '</p><div class="mrow head"><span>ID</span><span>' + esc(L.reviewItem) + '</span><span>' + esc(L.rating) + '</span><span>' + esc(L.severity) + '</span><span>' + esc(L.comment) + '</span></div>' +
        manual.map(function (f) {
          ids.push(f.id);
          return '<button type="button" class="mrow" data-finding="' + esc(f.id) + '"><span class="id">' + esc(f.id) + '</span><span><b>' + esc(f.title) + '</b><span class="goal">' + esc(f.area + ' · ' + areaShort(f.area)) + '</span></span>' +
            '<span>' + statusChip(f.status, true) + '</span><span>' + sevChip(f.severity) + '</span><span class="cm">' + (f.comment ? esc(f.comment) : '<span class="muted">—</span>') + '</span></button>';
        }).join('');
    }
    html += '</section>';
    main.innerHTML = html;
    current.list = ids;
  }

  // ------------------------------------------------------------ views: manual review

  function reviewItem(m) {
    var r = reviewOf(m.id);
    var rated = r.status === 'fail' || r.status === 'warn';
    return '<div class="review-item rv-' + r.status + '" id="rv-' + esc(m.id) + '" data-review="' + esc(m.id) + '">' +
      '<div class="rv-text"><span class="id">' + esc(m.id) + '</span><p>' + esc(m.text) + '</p></div>' +
      '<div class="rv-controls"><div class="seg" role="radiogroup" aria-label="' + esc(L.rating + ' ' + m.id) + '">' + REVIEW.map(function (s) {
        return '<button type="button" role="radio" data-rv-status="' + s + '" aria-checked="' + (r.status === s) + '">' + (s === 'open' ? '<span class="sq sm open" aria-hidden="true"></span>' : sq(reviewCss(s), true)) + esc(reviewLabel(s)) + '</button>';
      }).join('') + '</div><label class="rv-sev">' + esc(L.severity) + ' <select data-rv-sev' + (rated ? '' : ' disabled') + '>' + SEV.map(function (s) {
        return '<option value="' + s + '"' + (r.severity === s ? ' selected' : '') + '>' + esc(sevLabel(s)) + '</option>';
      }).join('') + '</select></label></div>' +
      '<textarea data-rv-comment rows="2" maxlength="4000" placeholder="' + esc(L.commentPlaceholder) + '" aria-label="' + esc(L.comment + ' ' + m.id) + '">' + esc(r.comment) + '</textarea>' +
      '<div class="rv-meta">' + (r.updated ? esc(L.lastChanged + ' ' + fmtTime(r.updated)) : '') + '</div></div>';
  }

  function refreshManualSummary() {
    var total = document.getElementById('m-total');
    if (!total) { return; }
    var by = { pass: 0, warn: 0, fail: 0, na: 0 };
    Object.keys(reviews).forEach(function (k) { if (by.hasOwnProperty(reviews[k].status)) { by[reviews[k].status]++; } });
    var rated = by.pass + by.warn + by.fail + by.na;
    total.textContent = rated + ' / ' + manualItems.length;
    var parts = ['fail', 'warn', 'pass', 'na'].filter(function (k) { return by[k] > 0; });
    document.getElementById('m-stack').innerHTML = parts.map(function (k) {
      return '<i class="' + reviewCss(k) + '" style="width:' + (100 * by[k] / manualItems.length).toFixed(2) + '%"' + tip(reviewLabel(k), by[k] + ' / ' + manualItems.length) + '></i>';
    }).join('');
    document.getElementById('m-legend').innerHTML = '<div class="legend">' + ['fail', 'warn', 'pass', 'na'].map(function (k) { return '<span>' + sq(reviewCss(k), true) + esc(reviewLabel(k)) + ' ' + by[k] + '</span>'; }).join('') +
      '<span><span class="sq sm open" aria-hidden="true"></span>' + esc(L.reviewOpen) + ' ' + (manualItems.length - rated) + '</span></div>';
    D.areas.forEach(function (a) {
      var el = main.querySelector('[data-cnt="' + a.id + '"]');
      if (!el) { return; }
      var n = a.manual.filter(function (m, i) { var r = reviews[a.id + '-M' + (i + 1)]; return r && r.status !== 'open'; }).length;
      el.textContent = n + ' / ' + a.manual.length + ' ' + L.reviewed;
    });
  }

  function viewManual(params) {
    var html = head(M.profileTitle, L.navManual, metaRight()) + '<p class="lead">' + esc(L.manualLead) + '</p>' +
      (storageOk ? '' : '<p class="warn-note">' + esc(L.storageWarning) + '</p>') +
      '<section class="panel"><div class="review-summary"><div class="kpi" style="cursor:default"><div class="k">' + esc(L.reviewed) + '</div><div class="v" id="m-total"></div></div>' +
      '<div class="stack" id="m-stack"></div></div><div id="m-legend"></div>' +
      '<div class="export-bar" style="margin-top:16px"><span class="lbl">' + esc(L.reviewsBackup) + '</span><button type="button" class="toggle" data-review-export>' + esc(L.saveReviews) + '</button>' +
      '<label class="toggle file">' + esc(L.importReviews) + '<input type="file" id="m-import" accept=".json,application/json"></label>' +
      '<a class="toggle" href="#/plan" style="text-decoration:none;color:inherit">' + esc(L.navPlan) + ' →</a><a class="toggle" href="#/findings?src=manual" style="text-decoration:none;color:inherit">' + esc(L.navFindings) + ' →</a>' +
      '<span id="m-msg" class="mono muted" role="status"></span></div></section>';
    D.areas.forEach(function (a) {
      if (!a.manual.length) { return; }
      html += '<section class="manual-area" id="ma-' + esc(a.id) + '"><h3><span class="code">' + esc(a.id) + '</span><a href="#/area/' + encodeURIComponent(a.id) + '" style="color:inherit;text-decoration:none">' + esc(a.title) + '</a><span class="cnt" data-cnt="' + esc(a.id) + '"></span></h3>' +
        manualItems.filter(function (m) { return m.area === a.id; }).map(reviewItem).join('') + '</section>';
    });
    main.innerHTML = html;
    refreshManualSummary();
    var areaParam = params && params.get('area');
    if (areaParam) { scrollTarget = 'ma-' + areaParam; }
    document.getElementById('m-import').addEventListener('change', importReviews);
  }

  function updateReviewItem(id) {
    var el = document.getElementById('rv-' + id);
    if (!el) { return; }
    var r = reviewOf(id);
    el.className = 'review-item rv-' + r.status;
    Array.prototype.forEach.call(el.querySelectorAll('[data-rv-status]'), function (b) { b.setAttribute('aria-checked', String(b.getAttribute('data-rv-status') === r.status)); });
    el.querySelector('[data-rv-sev]').disabled = !(r.status === 'fail' || r.status === 'warn');
    el.querySelector('.rv-meta').textContent = r.updated ? L.lastChanged + ' ' + fmtTime(r.updated) : '';
    refreshManualSummary();
  }

  function changeReview(id, change) {
    var r = reviewOf(id);
    var next = { status: r.status, severity: r.severity, comment: r.comment, updated: new Date().toISOString() };
    Object.keys(change).forEach(function (k) { next[k] = change[k]; });
    saveReview(id, next);
    updateReviewItem(id);
  }

  var commentTimers = {};
  main.addEventListener('click', function (e) {
    var b = e.target.closest('[data-rv-status]');
    if (b) {
      var id = b.closest('[data-review]').getAttribute('data-review');
      var status = b.getAttribute('data-rv-status');
      var change = { status: status };
      if ((status === 'fail' || status === 'warn') && !reviews[id]) { change.severity = status === 'fail' ? 'high' : 'medium'; }
      changeReview(id, change);
      return;
    }
    if (e.target.closest('[data-review-export]')) {
      var payload = { schema: 'ad-security-scanner/manual-review/1', product: M.product, tool: M.tool, version: M.toolVersion, profile: M.profile.toLowerCase(), customer: M.customer, domain: M.domain, exportedAt: new Date().toISOString(), manualReview: reviewList() };
      saveFile(fileBase() + '-' + L.reviewsFile + '.json', JSON.stringify(payload, null, 2), 'application/json;charset=utf-8');
    }
  });
  main.addEventListener('change', function (e) {
    if (e.target.matches && e.target.matches('[data-rv-sev]')) { changeReview(e.target.closest('[data-review]').getAttribute('data-review'), { severity: e.target.value }); }
  });
  main.addEventListener('input', function (e) {
    if (!(e.target.matches && e.target.matches('[data-rv-comment]'))) { return; }
    var t = e.target, id = t.closest('[data-review]').getAttribute('data-review');
    clearTimeout(commentTimers[id]);
    commentTimers[id] = setTimeout(function () { changeReview(id, { comment: t.value }); }, 350);
  });
  main.addEventListener('focusout', function (e) {
    if (!(e.target.matches && e.target.matches('[data-rv-comment]'))) { return; }
    var t = e.target, id = t.closest('[data-review]').getAttribute('data-review');
    if (commentTimers[id]) { clearTimeout(commentTimers[id]); commentTimers[id] = null; if (t.value !== reviewOf(id).comment) { changeReview(id, { comment: t.value }); } }
  });

  /* takes the ratings from a saved review file or from a JSON export of the findings (field manualReview) */
  function importReviews(e) {
    var file = e.target.files && e.target.files[0];
    var msg = document.getElementById('m-msg');
    if (!file) { return; }
    var reader = new FileReader();
    reader.onload = function () {
      var count = 0;
      try {
        var data = JSON.parse(String(reader.result).replace(/^﻿/, ''));
        var list = Array.isArray(data) ? data : data && Array.isArray(data.manualReview) ? data.manualReview : [];
        list.forEach(function (entry) {
          if (!entry || typeof entry !== 'object') { return; }
          var m = manualById[entry.id];
          if (!m || (entry.text && entry.text !== m.text)) { m = manualItems.filter(function (x) { return entry.text && x.text === entry.text; })[0] || m; }
          if (!m) { return; }
          var r = cleanReview(entry);
          if (r.status === 'open' && !r.comment) { return; }
          saveReview(m.id, r);
          count++;
        });
      } catch (err) { count = -1; }
      var keepMsg = count > 0 ? pl(count, 'importDone').replace('{0}', num(count)) : L.importFailed;
      current.key = null;
      route();
      var m2 = document.getElementById('m-msg');
      if (m2) { m2.textContent = keepMsg; }
    };
    reader.onerror = function () { if (msg) { msg.textContent = L.importFailed; } };
    reader.readAsText(file);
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
      D.scale.map(function (s) {
        return '<li>' + sq(s[0]) + '<span><b>' + esc(L[s[0]]) + '</b> — ' + esc(s[1]) + '</span></li>';
      }).join('') + '</ul></div>' +
      '<div class="box span-6"><div class="t">' + esc(L.interpretation) + '</div><ul>' + X.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>' +
      (X.identifiers.length ? '<div class="box span-12 ids"><div class="t">' + esc(L.idTable) + '</div><table class="data-table id-table"><thead><tr><th>' + esc(L.idColumn) + '</th><th>' + esc(L.idMeaning) + '</th></tr></thead><tbody>' +
        X.identifiers.map(function (r) { return '<tr><td class="mono">' + esc(r[0]) + '</td><td>' + esc(r[1]) + '</td></tr>'; }).join('') + '</tbody></table>' +
        X.identifierNotes.map(function (n) { return '<p class="id-note">' + esc(n) + '</p>'; }).join('') + '</div>' : '') +
      '<div class="box span-6"><div class="t">' + esc(L.runInfo) + '</div><table class="info-table">' +
      row(L.customer, M.customer) + row(L.domain, M.domain) + row(L.date, M.date) + row(L.profile, M.profileTitle) + row(L.checks, String(D.posture.checks)) +
      row(L.author, M.author) + row(L.mode, M.mode) + row(L.product, M.product) + row(L.version, M.version) + '</table></div>' +
      '<div class="box span-6"><div class="t">' + esc(L.contact) + '</div><img alt="' + esc(M.company) + '" src="' + M.logo + '" style="width:130px;display:block;margin-bottom:12px">' +
      esc(M.company) + '<br>' + M.address.map(esc).join('<br>') + '<br><span class="mono">' + esc(M.phone) + '<br>' + esc(M.email) + '<br>' + esc(M.web) + '</span></div></div>';
    if (D.notes.length) {
      html += '<div class="box"><div class="t">' + esc(L.notes) + ' (' + D.notes.length + ')</div><ul>' + D.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>';
    }
    main.innerHTML = html;
  }

  // ------------------------------------------------------------ finding drawer

  var lastFocus = null;
  var drawerId = null;

  function syncDrawer(id) {
    var f = id ? getFinding(id) : null;
    if (!f) {
      if (drawerId) {
        drawer.classList.remove('on');
        drawer.setAttribute('aria-hidden', 'true');
        scrim.classList.remove('on');
        document.body.classList.remove('locked');
        drawerId = null;
        if (lastFocus && document.contains(lastFocus)) { lastFocus.focus(); }
      }
      return;
    }
    if (!drawerId) { lastFocus = document.activeElement; }
    drawerId = id;
    var list = current.list.indexOf(id) >= 0 ? current.list : allFindings().map(function (x) { return x.id; });
    var i = list.indexOf(id);
    var prev = list[i - 1], next = list[i + 1];
    if (f.manual) { renderManualDrawer(f, list, i, prev, next); return; }
    var otherAreas = f.areas.filter(function (a) { return a !== f.area; });
    var cvss = f.cvss > 0 ? '<span class="pill">CVSS ' + Number(f.cvss).toFixed(1) + '</span>' : '';
    var passed = f.status === 'pass';
    var html = '<div class="drawer-head"><div class="tools">' +
      '<button type="button" data-nav="' + esc(prev || '') + '" aria-label="' + esc(L.prev) + '" title="' + esc(L.prev) + '"' + (prev ? '' : ' disabled') + '>↑</button>' +
      '<button type="button" data-nav="' + esc(next || '') + '" aria-label="' + esc(L.next) + '" title="' + esc(L.next) + '"' + (next ? '' : ' disabled') + '>↓</button>' +
      '<button type="button" id="dr-close" aria-label="' + esc(L.close) + '" title="' + esc(L.close) + ' (Esc)">✕</button></div>' +
      '<div class="eyebrow">' + esc(f.id) + (f.area ? ' · ' + esc(f.area + ' ' + areaShort(f.area)) : '') + (i >= 0 ? ' · ' + (i + 1) + ' / ' + list.length : '') + '</div>' +
      '<h2 id="dr-title">' + esc(f.title) + '</h2><div class="facts">' + statusChip(f.status) +
      // severity and CVSS of a partly assessed, not assessable or not applicable check: greyed out, "not rated"
      (UNRATED[f.status] ? '<span class="unrated"' + tip(L.notRated, L.notRatedTip) + '>' + sevChip(f.severity) + cvss + '<span class="nr-txt">' + esc(L.notRated) + '</span></span>'
        : sevChip(f.severity) + cvss) +
      (f.affected ? '<span class="pill">' + esc(cnt(f.affected, 'nObjects')) + '</span>' : '') +
      '</div></div><div class="drawer-body">' +
      '<div class="k">' + esc(L.description) + '</div><p>' + esc(f.summary || '—') + '</p>';
    var objects = objectTable(f);
    if (objects.rows.length) {
      html += '<div class="k">' + esc(L.affectedObjects) + ' (' + num(objects.rows.length + objects.more) + ')<button type="button" class="toggle" id="dr-copy">' + esc(L.copy) + '</button>' +
        objectExportMenu() + '</div>';
      if (f.table && f.table.rows.length) {
        html += '<div class="obj-table" id="dr-objs"><table class="data-table"><thead><tr>' + objects.columns.map(function (c) { return '<th>' + esc(c) + '</th>'; }).join('') + '</tr></thead><tbody>' +
          objects.rows.map(function (r) { return '<tr>' + objects.columns.map(function (c, k) { return '<td>' + esc(r[k]) + '</td>'; }).join('') + '</tr>'; }).join('') + '</tbody></table></div>' +
          (objects.more > 0 ? '<p class="obj-more">… ' + esc(cnt(objects.more, 'moreInJson')) + '</p>' : '');
      } else {
        html += '<div class="objs" id="dr-objs">' + esc(f.details.join('\n')) + (f.moreDetails > 0 ? '\n… ' + esc(cnt(f.moreDetails, 'moreInJson')) : '') + '</div>';
      }
    }
    if (f.id === 'PC-PATH-001' && D.attackPaths.length) {
      html += '<div class="k">' + esc(L.navPaths) + ' (' + D.attackPaths.length + ')</div>' + D.attackPaths.slice(0, 5).map(pathRow).join('') +
        '<p style="margin-top:8px"><a class="link-btn" href="#/paths">' + esc(L.showAll) + ' →</a></p>';
    }
    if (f.riskHtml) { html += '<div class="k">' + esc(passed ? L.riskIfDeviates : L.risk) + '</div><div class="md">' + f.riskHtml + '</div>'; }
    if (f.collectionNoteHtml) { html += '<div class="k">' + esc(L.collectionNote) + '</div><div class="md">' + f.collectionNoteHtml + '</div>'; }
    if (f.remediationHtml) { html += '<div class="k">' + esc(L.recommendation) + '</div><div class="rec md">' + f.remediationHtml + '</div>'; }
    if (f.mitigationHtml) { html += '<div class="k">' + esc(passed ? L.mitigationIfDeviates : L.mitigation) + '</div><div class="md">' + f.mitigationHtml + '</div>'; }
    if (f.references.length || f.mitre.length) {
      html += '<div class="k">' + esc(L.references) + '</div><div class="refs">' + f.references.map(esc).join('<br>') +
        (f.mitre.length ? (f.references.length ? '<br>' : '') + 'MITRE ATT&amp;CK: ' + esc(f.mitre.join(', ')) : '') + '</div>';
    }
    if (f.area || otherAreas.length) {
      html += '<div class="k">' + esc(L.area) + (otherAreas.length ? ' · ' + esc(L.alsoIn) : '') + '</div><div class="area-links">' +
        [f.area].concat(otherAreas).filter(Boolean).map(function (a) { return '<button type="button" data-area-link="' + esc(a) + '">' + esc(a + ' · ' + areaShort(a)) + '</button>'; }).join('') + '</div>';
    }
    showDrawer(html + '</div>');
  }

  function drawerTools(prev, next) {
    return '<div class="tools"><button type="button" data-nav="' + esc(prev || '') + '" aria-label="' + esc(L.prev) + '" title="' + esc(L.prev) + '"' + (prev ? '' : ' disabled') + '>↑</button>' +
      '<button type="button" data-nav="' + esc(next || '') + '" aria-label="' + esc(L.next) + '" title="' + esc(L.next) + '"' + (next ? '' : ' disabled') + '>↓</button>' +
      '<button type="button" id="dr-close" aria-label="' + esc(L.close) + '" title="' + esc(L.close) + ' (Esc)">✕</button></div>';
  }

  function renderManualDrawer(f, list, i, prev, next) {
    var html = '<div class="drawer-head">' + drawerTools(prev, next) +
      '<div class="eyebrow">' + esc(f.id) + ' · ' + esc(f.area + ' ' + areaShort(f.area)) + (i >= 0 ? ' · ' + (i + 1) + ' / ' + list.length : '') + '</div>' +
      '<h2 id="dr-title">' + esc(f.title) + '</h2><div class="facts">' + statusChip(f.status, true) + (isOpen(f) ? sevChip(f.severity) : '') +
      '<span class="pill">' + esc(L.manualSource) + '</span></div></div><div class="drawer-body">' +
      '<div class="k">' + esc(L.comment) + '</div><div class="rec">' + (f.comment ? esc(f.comment).replace(/\n/g, '<br>') : '<span class="muted">—</span>') + '</div>' +
      (f.updated ? '<div class="k">' + esc(L.lastChanged) + '</div><p class="mono">' + esc(fmtTime(f.updated)) + '</p>' : '') +
      '<div class="k">' + esc(L.area) + '</div><div class="area-links"><button type="button" data-area-link="' + esc(f.area) + '">' + esc(f.area + ' · ' + areaShort(f.area)) + '</button></div>' +
      '<p style="margin-top:22px"><a class="toggle" style="text-decoration:none;color:inherit" href="#/manual?area=' + encodeURIComponent(f.area) + '">' + esc(L.editReview) + ' →</a></p></div>';
    showDrawer(html);
  }

  function showDrawer(html) {
    drawer.innerHTML = html;
    drawer.classList.add('on');
    drawer.setAttribute('aria-hidden', 'false');
    scrim.classList.add('on');
    document.body.classList.add('locked');
    drawer.querySelector('.drawer-body').scrollTop = 0;
    document.getElementById('dr-close').focus();
  }

  drawer.addEventListener('click', function (e) {
    var t = e.target.closest('button, a');
    if (!t) { return; }
    if (t.id === 'dr-close') { setFinding(null); return; }
    if (t.hasAttribute('data-nav') && t.getAttribute('data-nav')) {
      var r = parse(); r.params.set('f', t.getAttribute('data-nav'));
      history.replaceState(null, '', hrefWith(r.path, r.params));
      syncDrawer(t.getAttribute('data-nav'));
      return;
    }
    if (t.hasAttribute('data-area-link')) { go('area/' + t.getAttribute('data-area-link')); return; }
    if (t.hasAttribute('data-obj-export')) {
      var f = getFinding(drawerId);
      if (f) { exportObjects(t.getAttribute('data-obj-export'), f); }
      var menu = t.closest('details');
      if (menu) { menu.open = false; }
      return;
    }
    if (t.id === 'dr-copy') {
      var shown = getFinding(drawerId);
      var o = shown ? objectTable(shown) : null;
      // a table is copied with tabs between the cells, so that it can be pasted into a spreadsheet
      var text = o && shown.table && shown.table.rows.length
        ? [o.columns].concat(o.rows).map(function (r) { return r.join('\t'); }).join('\n')
        : document.getElementById('dr-objs').textContent;
      var done = function () { t.textContent = L.copied; setTimeout(function () { t.textContent = L.copy; }, 1400); };
      if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function () { selectText(); }); } else { selectText(); }
      return;
    }
    if (t.tagName === 'A' && t.getAttribute('href') === '#/paths') { e.preventDefault(); go('paths'); }
  });

  function selectText() {
    var el = document.getElementById('dr-objs');
    var range = document.createRange(); range.selectNodeContents(el);
    var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
  }

  scrim.addEventListener('click', function () {
    if (sideEl.classList.contains('open')) { sideEl.classList.remove('open'); menuBtn.setAttribute('aria-expanded', 'false'); if (!drawerId) { scrim.classList.remove('on'); } return; }
    setFinding(null);
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') {
      if (drawerId) { setFinding(null); } else if (sideEl.classList.contains('open')) { sideEl.classList.remove('open'); scrim.classList.remove('on'); menuBtn.setAttribute('aria-expanded', 'false'); }
      return;
    }
    if (drawerId && (e.key === 'ArrowDown' || e.key === 'ArrowUp') && !e.altKey && !e.ctrlKey && !e.metaKey) {
      var btn = drawer.querySelectorAll('[data-nav]')[e.key === 'ArrowUp' ? 0 : 1];
      if (btn && !btn.disabled) { e.preventDefault(); btn.click(); }
      return;
    }
    if (drawerId && e.key === 'Tab') {
      // only what can get the focus now (not the buttons of a closed export menu)
      var focusable = Array.prototype.filter.call(drawer.querySelectorAll('button:not([disabled]), a[href], summary, [tabindex]:not([tabindex="-1"])'),
        function (el) { return el.getClientRects().length > 0; });
      if (!focusable.length) { return; }
      var first = focusable[0], last = focusable[focusable.length - 1];
      if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); } else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches && e.target.matches('g.hit[tabindex], tr.click')) { e.preventDefault(); activate(e.target); }
  });

  // ------------------------------------------------------------ delegated clicks

  function activate(el) {
    var f = el.getAttribute('data-finding');
    if (f) { setFinding(f); return true; }
    var g = el.getAttribute('data-go');
    if (g) { go(g); return true; }
    var h = el.getAttribute('data-href');
    if (h) { location.hash = h; return true; }
    var x = el.getAttribute('data-export');
    if (x) {
      var scope = document.getElementById('x-scope');
      exportFindings(x, scope && scope.checked && filtered ? filtered : allFindings());
      return true;
    }
    var t = el.getAttribute('data-toggle');
    if (t === 'radar') {
      var box = document.getElementById('radar');
      var table = el.getAttribute('data-state') === 'table';
      box.innerHTML = table ? radar() : areaIndexTable();
      el.setAttribute('data-state', table ? 'chart' : 'table');
      el.textContent = table ? L.tableView : L.chartView;
      return true;
    }
    return false;
  }

  main.addEventListener('click', function (e) {
    var el = e.target.closest('[data-finding], [data-go], [data-href], [data-toggle], [data-export]');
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
