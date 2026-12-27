/* r-tec Security Scanner dashboard, common to every scanner: draws the views from the embedded results (#dashboard-data). No external resources.
   The module of the scanner (dashboard-ad.js, dashboard-baseline.js) is loaded before this script and registers a factory in
   ADSSDashboardModules; the factory gets the helpers of this script (api) and returns its hooks (views, nav items, columns, drawer details ...). */
(function () {
  'use strict';

  var D = JSON.parse(document.getElementById('dashboard-data').textContent);
  var L = D.labels;
  var M = D.meta;
  /* the labels of the display statuses (the scale of the scanner) */
  var SL = D.statusLabels;
  var P = D.posture;
  var ROUTE = D.itemsRoute;
  var itemById = {};
  D.items.forEach(function (f) { itemById[f.id] = f; });
  var areaById = {};
  D.areas.forEach(function (a) { areaById[a.id] = a; });
  var SEV = D.severities;
  var SEVRANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
  /* the display statuses in their sort order: not met, risk accepted, to check by hand, not assessable, not applicable, met */
  var STATUS = ['fail', 'accepted', 'manual', 'notAssessable', 'notApplicable', 'pass'];
  var ORDER = {};
  STATUS.forEach(function (s, i) { ORDER[s] = i; });
  /* the order of the segments of stacked bars and of their legends */
  var STACK = ['fail', 'manual', 'pass', 'accepted', 'notAssessable', 'notApplicable'];
  /* severity of these statuses is not rated: greyed out, never counted by severity */
  var UNRATED = { notAssessable: 1, notApplicable: 1 };
  var groupByKey = {};
  (D.groups || []).forEach(function (g) { groupByKey[g.key] = g; });
  var INDEX = D.areaChart === 'radar';

  // ------------------------------------------------------------ helpers

  function esc(value) {
    return String(value == null ? '' : value).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function cap(s) { return s.charAt(0).toUpperCase() + s.slice(1); }
  function sevLabel(s) { return L['sev' + cap(s)] || s; }
  function sq(css, small) { return '<span class="sq ' + css + (small ? ' sm' : '') + '" aria-hidden="true"></span>'; }
  function tip(title, line) { return ' data-tt="' + esc(title) + '"' + (line ? ' data-tm="' + esc(line) + '"' : ''); }
  function sevChip(sev) { return '<span class="sev ' + sev + '"><i aria-hidden="true"></i>' + esc(sevLabel(sev)) + '</span>'; }
  function isOpen(f) { return f.status === 'fail'; }
  function num(n) { return Number(n).toLocaleString(M.language === 'de' ? 'de-DE' : 'en-GB'); }
  /* the singular label (key + 'One') for exactly one, else the plural label: never "Bewertung(en)" */
  function plural(n, one, many) { return n === 1 ? one : many; }
  function pl(n, key) { return plural(n, L[key + 'One'] != null ? L[key + 'One'] : L[key], L[key]); }
  function cnt(n, key) { return num(n) + ' ' + pl(n, key); }
  function areaShort(id) { var a = areaById[id]; return a ? a.short : id; }
  function areaCode(id) { var a = areaById[id]; return a ? a.code : id; }
  /* the area of an entry in lists: code and short title (AD) or the title (baseline) */
  function areaRef(id) { return D.listAreaCodes ? areaCode(id) + ' ' + areaShort(id) : areaShort(id); }
  function scoreText(v) { return v == null ? '–' : String(v); }
  function areaScore(a) { return a.index == null ? '–' : INDEX ? a.index + ' · ' + a.grade : a.index + ' %'; }
  /* the counter legend: met, not met, every other status */
  function counts(a) { return '✓ ' + a.pass + '  ✗ ' + a.fail + '  — ' + a.other; }

  /* the status of an entry: the square of its display status and the label of the scanner; a rated review item shows the rating of the auditor */
  function statusChip(f) {
    if (f.manual) { return '<span class="status-chip">' + rvSq(f.review, true) + esc(rvLabel(f.review)) + '</span>'; }
    return '<span class="status-chip">' + sq(f.status, true) + esc(f.label || SL[f.status]) + '</span>' + (f.tag ? ' <span class="assess-tag">' + esc(f.tag) + '</span>' : '');
  }
  /* the severity as a value of its own, next to the status: not rated for a not assessable or not applicable entry; a review item has a
     severity only when the auditor rated it not or partly met */
  function sevCell(f) {
    if (f.manual) { return isOpen(f) && f.severity ? sevChip(f.severity) : '<span class="muted">–</span>'; }
    if (UNRATED[f.status]) { return '<span class="unrated"' + tip(D.unrated.label, D.unrated.tip) + '><span class="unrated-txt">' + esc(D.unrated.label || '–') + '</span></span>'; }
    return sevChip(f.severity);
  }
  function statusLegend(keys) {
    return '<div class="legend">' + keys.map(function (k) { return '<span>' + sq(k, true) + esc(SL[k]) + '</span>'; }).join('') + '</div>';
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
  var store = {
    get: function (k) { try { return window.localStorage.getItem(k); } catch (e) { return null; } },
    set: function (k, v) { try { if (v == null) { window.localStorage.removeItem(k); } else { window.localStorage.setItem(k, v); } } catch (e) { /* storage blocked */ } }
  };
  var storeKey = 'adss:' + M.profile + ':' + M.customer + ':' + M.domain + ':';
  function hrefWith(path, params) { var s = params.toString(); return '#/' + path + (s ? '?' + s : ''); }
  function itemsHref(o) { var p = new URLSearchParams(); Object.keys(o || {}).forEach(function (k) { p.set(k, o[k]); });
    if (H.baselines) { p.set('base', 'system'); }   // the numbers with a link are those of the system
    return hrefWith(ROUTE, p); }

  // ------------------------------------------------------------ manual review: ratings of the auditor, stored in this browser

  /* the stored values of a rating; "warn" is "partly met" (the value is kept as it was stored, so that older ratings stay readable) */
  var REVIEW = ['open', 'pass', 'warn', 'fail', 'na'];
  var RV_CSS = { open: 'rv-open', pass: 'rv-pass', warn: 'rv-partial', fail: 'rv-fail', na: 'rv-na' };
  function rvLabel(s) { return { open: L.rvOpen, pass: L.rvPass, warn: L.rvPartial, fail: L.rvFail, na: L.rvNa }[s] || L.rvOpen; }
  function rvSq(s, small) { return sq(RV_CSS[s] || 'rv-open', small); }
  function rvOpen(s) { return s === 'fail' || s === 'warn'; }
  /* the review items of the areas (stable ids such as PG03-MR-01); oldId: the id before format 4.0 (area-M1) under which older ratings are stored */
  var reviewItems = D.manualReview.map(function (m) { return { id: m.id, area: m.area, index: m.index, title: m.title, text: m.text, oldId: m.area + '-M' + (m.index + 1) }; });
  var reviewById = {}, reviewByOld = {};
  reviewItems.forEach(function (m) { reviewById[m.id] = m; reviewByOld[m.oldId] = m; });
  /* the entries the scanner could not check and that are to be checked by hand */
  var manualEntries = D.items.filter(function (f) { return f.status === 'manual'; });
  var hasManualView = reviewItems.length > 0 || manualEntries.length > 0;
  var reviews = {};
  var manualFindings = {};
  var storageOk = (function () { try { var k = storeKey + 'probe'; window.localStorage.setItem(k, '1'); window.localStorage.removeItem(k); return true; } catch (e) { return false; } })();

  function reviewKey(id) { return storeKey + 'review:' + id; }
  function legacyKey(m) { return storeKey + 'manual:' + m.area + ':' + m.index; }
  function cleanReview(r) {
    r = r || {};
    return {
      status: REVIEW.indexOf(r.status) >= 0 ? r.status : 'open',
      severity: Object.prototype.hasOwnProperty.call(SEVRANK, r.severity) && r.severity !== 'info' ? r.severity : 'medium',
      comment: String(r.comment == null ? '' : r.comment).slice(0, 4000),
      updated: String(r.updated || '')
    };
  }
  function reviewOf(id) { return reviews[id] || cleanReview(null); }
  function rebuildManual() {
    manualFindings = {};
    reviewItems.forEach(function (m) {
      var r = reviews[m.id];
      if (!r || r.status === 'open') { return; }
      manualFindings[m.id] = {
        id: m.id, manual: true, review: r.status, title: m.title, area: m.area, areas: [m.area],
        // the display status only sorts and filters the rating: not and partly met are open, not applicable is not applicable
        status: rvOpen(r.status) ? 'fail' : r.status === 'pass' ? 'pass' : 'notApplicable', label: rvLabel(r.status),
        severity: rvOpen(r.status) ? r.severity : '', severityRank: rvOpen(r.status) ? SEVRANK[r.severity] : -1, summary: r.comment, comment: r.comment, updated: r.updated,
        cvss: 0, affected: 0, details: [], moreDetails: 0, references: [], mitre: [], category: L.manualSource, remediation: '', rec: ''
      };
    });
  }
  function saveReview(id, r) {
    var m = reviewById[id];
    r = cleanReview(r);
    if (r.status === 'open' && !r.comment) { delete reviews[id]; store.set(reviewKey(id), null); } else { reviews[id] = r; store.set(reviewKey(id), JSON.stringify(r)); }
    // the rating is now stored under the stable id: the keys of the older dashboards would otherwise bring back an older value
    if (m.oldId !== id) { store.set(reviewKey(m.oldId), null); }
    store.set(legacyKey(m), null);   // the former tick box
    rebuildManual();
    updateBadges();
  }
  (function loadReviews() {
    reviewItems.forEach(function (m) {
      // the stable id first, then the id of the older dashboards, then the former tick box; a stored value is read as it is
      var raw = store.get(reviewKey(m.id)) || (m.oldId !== m.id ? store.get(reviewKey(m.oldId)) : null);
      if (raw) { try { reviews[m.id] = cleanReview(JSON.parse(raw)); } catch (e) { /* ignore a broken entry */ } } else if (store.get(legacyKey(m)) === '1') { reviews[m.id] = cleanReview({ status: 'pass' }); }
    });
    rebuildManual();
  })();
  function ratedCount() { return Object.keys(reviews).filter(function (k) { return reviews[k].status !== 'open'; }).length; }

  /* the entries of the scan and the rated review items, ordered by status and severity */
  function allFindings() {
    var manual = Object.keys(manualFindings).map(function (k) { return manualFindings[k]; });
    return ordered(D.items.concat(manual));
  }
  function ordered(list) { return groupTogether(list.sort(function (x, y) { return ORDER[x.status] - ORDER[y.status] || y.severityRank - x.severityRank; })); }
  /* the list of all entries: in a baseline also those of the applications checked next to the system */
  function allEntries() { return H.moreItems ? ordered(allFindings().concat(H.moreItems)) : allFindings(); }
  function countOpen(list) { return list.filter(isOpen).length; }
  function getFinding(id) { return itemById[id] || manualFindings[id] || null; }
  function fmtTime(iso) {
    var d = new Date(iso);
    return isNaN(d) ? '' : d.toLocaleString(M.language === 'de' ? 'de-DE' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });
  }

  // ------------------------------------------------------------ export

  var packageOf = (function () {
    var map = {};
    D.plan.phases.forEach(function (ph) { ph.packages.forEach(function (p) { p.items.forEach(function (f) { if (!map[f]) { map[f] = p.no + ' ' + p.title; } }); }); });
    return function (id) { return map[id] || ''; };
  })();
  function reviewList() {
    return reviewItems.map(function (m) { var r = reviewOf(m.id); return { id: m.id, area: m.area, text: m.title, status: r.status, severity: rvOpen(r.status) ? r.severity : null, comment: r.comment, updated: r.updated || null }; });
  }
  /* the export files keep the status values of their format (schema dashboard-export/1): the export library reads them */
  var EXPORT_STATUS = { pass: 'pass', fail: 'fail', accepted: 'acc', manual: 'manual', notAssessable: 'na', notApplicable: 'nr' };
  var EXPORT_REVIEW = { pass: 'pass', warn: 'warn', fail: 'fail', na: 'na' };
  var exportLabels = (function () {
    var x = {};
    Object.keys(L).forEach(function (k) { x[k] = L[k]; });
    Object.keys(EXPORT_STATUS).forEach(function (s) { x[EXPORT_STATUS[s]] = SL[s]; });
    x.warn = L.rvPartial;
    return x;
  })();
  function exportView(f) {
    var x = {};
    Object.keys(f).forEach(function (k) { x[k] = f[k]; });
    x.status = f.manual ? EXPORT_REVIEW[f.review] || 'na' : EXPORT_STATUS[f.status] || f.status;
    return x;
  }
  function exportCtx() { return { meta: M, posture: P, labels: exportLabels, areas: D.areas, packageOf: packageOf, exportedAt: new Date().toISOString() }; }
  function extraSheets() {
    var n = function (key, label) { return { key: key, label: label, width: 10, number: true }; };
    var sheets = [
      { name: L.navAreas, columns: [{ key: 'id', label: 'ID', width: 8 }, { key: 'title', label: L.area, width: 50 }, { key: 'status', label: L.status, width: 18 }, { key: 'index', label: L.areaScore, width: 8, number: true },
        { key: 'grade', label: L.grade, width: 7 }, n('total', L.checks)].concat(STACK.map(function (s) { return n(s, SL[s]); })),
        rows: D.areas.map(function (a) {
          var row = { id: a.code, title: a.title, status: SL[a.status], index: a.index == null ? '' : a.index, grade: a.grade, total: a.total };
          STACK.forEach(function (s) { row[s] = a[s]; });
          return row;
        }) },
      { name: L.navPlan, columns: [{ key: 'no', label: 'Nr.', width: 6 }, { key: 'title', label: L.packages, width: 44 }, { key: 'goal', label: L.description, width: 60 }, { key: 'owner', label: L.owner, width: 26 },
        { key: 'effort', label: L.effort, width: 22 }, n('fail', SL.fail), n('before', L.scoreToday), n('after', L.scoreAfter), { key: 'findings', label: L.findings, width: 50 }],
        rows: [].concat.apply([], D.plan.phases.map(function (ph) { return ph.packages.map(function (p) { return { no: p.no, title: p.title, goal: p.goal, owner: p.owner, effort: p.effort, fail: p.fail, before: p.scoreBefore == null ? '' : p.scoreBefore, after: p.scoreAfter == null ? '' : p.scoreAfter, findings: p.items.join(', ') }; }); })) }
    ];
    if (reviewItems.length) {
      sheets.push({ name: L.navManual, columns: [{ key: 'id', label: 'ID', width: 12 }, { key: 'area', label: L.area, width: 8 }, { key: 'text', label: L.reviewItem, width: 70 }, { key: 'status', label: L.rating, width: 18 },
        { key: 'severity', label: L.severity, width: 11 }, { key: 'comment', label: L.comment, width: 60 }, { key: 'updated', label: L.lastChanged, width: 20 }],
        rows: reviewList().map(function (r) { return { id: r.id, area: r.area, text: r.text, status: rvLabel(r.status), severity: r.severity ? sevLabel(r.severity) : '', comment: r.comment, updated: r.updated ? fmtTime(r.updated) : '' }; }) });
    }
    return sheets;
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
  function exportItems(format, list) {
    if (H.exportItems) { H.exportItems(format, list); return; }
    var out = ADSSExport.build(format, exportCtx(), list.map(exportView), { reviews: reviewList(), sheets: extraSheets() });
    saveFile(fileBase() + '-' + L.itemsFile + '.' + out.ext, out.content, out.mime);
  }
  function exportBar(scope) {
    return '<div class="export-bar"><span class="lbl">' + esc(L.export) + '</span>' + ADSSExport.formats.map(function (f) {
      return '<button type="button" class="toggle" data-export="' + f + '" title="' + esc(L.export + ': ' + f.toUpperCase()) + '">' + (f === 'md' ? 'Markdown' : f.toUpperCase()) + '</button>';
    }).join('') + (scope ? '<label class="scope"><input type="checkbox" id="x-scope"> ' + esc(L.exportScope) + '</label>' : '') + '</div>';
  }
  var filtered = null;

  var ICON = {
    overview: '<path d="M3 3h6v8H3zM11 3h6v4h-6zM11 9h6v8h-6zM3 13h6v4H3z"/>',
    areas: '<path d="M3 4h14M3 10h14M3 16h14"/><path d="M3 4h2M3 10h2M3 16h2" stroke-width="3"/>',
    findings: '<circle cx="8.5" cy="8.5" r="5"/><path d="M12.5 12.5L17 17"/>',
    plan: '<path d="M3 16l4-5 4 2 6-8"/><path d="M13 5h4v4"/>',
    manual: '<path d="M4 3h12v14H4z"/><path d="M7 8l2 2 4-4M7 13h6"/>',
    method: '<circle cx="10" cy="10" r="7"/><path d="M10 9v5M10 6v.5"/>'
  };
  function icon(name) {
    return '<svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true">' + (ICON[name] || '') + '</svg>';
  }
  function navItem(route, name, label, count, crit, title) {
    return '<a class="nav-item" href="#/' + route + '" data-route="' + route + '"' + (title ? ' title="' + esc(title) + '"' : '') + '>' + icon(name) + '<span>' + esc(label) + '</span>' +
      (count != null ? '<span class="n' + (crit ? ' crit' : '') + '" data-badge="' + route + '">' + count + '</span>' : '') + '</a>';
  }
  /* an entry of the side bar whose list (rows of navRow) is shown on a click on its name */
  function navGroup(route, name, label, fail, rows) {
    return navItem(route, name, label, fail, fail > 0, failTitle(label, fail)).replace('<a class="nav-item"', '<a class="nav-item nav-group" aria-expanded="false" aria-controls="nav-' + route + '"') +
      '<div class="nav-sub" id="nav-' + route + '" hidden>' + rows + '</div>';
  }
  function failTitle(label, fail) { return label + ' · ' + SL.fail + ': ' + fail; }
  function navRow(route, a, code, label) {
    return '<a class="nav-item" href="#/' + route + encodeURIComponent(a.id) + '" data-route="' + esc(route + a.id) + '" title="' + esc(failTitle(a.title, a.fail)) + '">' +
      (code ? '<span class="code">' + esc(code) + '</span>' : '') + sq(a.status, true) + '<span class="label">' + esc(label) + '</span><span class="n' + (a.fail > 0 ? ' crit' : '') + '">' + a.fail + '</span></a>';
  }
  function areaRows() { return D.areas.map(function (a) { return navRow('area/', a, a.code, a.short); }).join(''); }

  // ------------------------------------------------------------ modules of the scanners

  var main = null;
  var current = { key: null, path: null, list: [] };
  var api = {
    D: D, L: L, M: M, SL: SL, P: P, SEV: SEV, UNRATED: UNRATED, esc: esc, cap: cap, sevLabel: sevLabel, sq: sq, tip: tip, sevChip: sevChip, sevCell: sevCell,
    statusChip: statusChip, statusLegend: statusLegend, isOpen: isOpen, num: num, plural: plural, pl: pl, cnt: cnt, areaById: areaById, areaShort: areaShort,
    areaCode: areaCode, areaRef: areaRef, hrefWith: hrefWith, itemsHref: itemsHref, getFinding: getFinding, allFindings: allFindings, countOpen: countOpen, navItem: navItem, navGroup: navGroup, navRow: navRow, areaRows: areaRows,
    saveFile: saveFile, fileBase: fileBase, exportBar: exportBar, groupNoteBefore: groupNoteBefore,
    head: function (eyebrow, title, right) { return head(eyebrow, title, right); },
    metaRight: function () { return metaRight(); },
    frow: function (f, compact) { return frow(f, compact); },
    itemTable: function (list, sortable, sort, withNotes) { return itemTable(list, sortable, sort, withNotes); },
    main: function () { return main; },
    setList: function (ids) { current.list = ids; },
    go: function (path, params) { go(path, params); }
  };
  /* the hooks of the modules; maps (icons, views, titles) are merged, every other hook is taken from the last module that has it */
  var H = { icons: {}, views: {}, titles: {} };
  (typeof ADSSDashboardModules !== 'undefined' ? ADSSDashboardModules : []).forEach(function (factory) {
    var hooks = factory(api) || {};
    Object.keys(hooks).forEach(function (k) {
      if (k === 'icons' || k === 'views' || k === 'titles') { Object.keys(hooks[k]).forEach(function (x) { H[k][x] = hooks[k][x]; }); } else { H[k] = hooks[k]; }
    });
  });
  (H.moreItems || []).forEach(function (f) { if (!itemById[f.id]) { itemById[f.id] = f; } });
  (H.moreAreas || []).forEach(function (a) { areaById[a.id] = a; });
  Object.keys(H.icons).forEach(function (k) { ICON[k] = H.icons[k]; });

  // ------------------------------------------------------------ shell

  var packages = D.plan.phases.reduce(function (n, p) { return n + p.packages.length; }, 0);

  function manualBadge() { return reviewItems.length ? ratedCount() + '/' + reviewItems.length : manualEntries.length; }

  var side = '<div class="brand">' + (M.subject ? '<div class="kicker">' + esc(M.subject) + '</div>' : '') + '<div class="product">' + esc(M.title) + '</div>' +
    (M.badge ? '<span class="profile">' + esc(M.badge.toUpperCase()) + '</span>' : '') + '<div class="customer">' + esc(M.customer) + '</div>' +
    '<div class="date">' + esc(M.context) + '<br>' + esc(M.date) + '</div></div><nav aria-label="' + esc(L.menu) + '">' +
    navItem('overview', 'overview', L.navOverview) +
    (H.navAreas ? H.navAreas() : navItem('areas', 'areas', L.navAreas, countOpen(allFindings()), countOpen(allFindings()) > 0, failTitle(L.navAreas, countOpen(allFindings()))) + '<div class="nav-sub">' + areaRows() + '</div>') +
    navItem(ROUTE, 'findings', L.navItems, countOpen(allEntries()), countOpen(allEntries()) > 0, failTitle(L.navItems, countOpen(allEntries()))) +
    (H.nav ? H.nav() : '') +
    navItem('plan', 'plan', L.navPlan, packages) +
    (hasManualView ? navItem('manual', 'manual', L.navManual, manualBadge()) : '') +
    navItem('method', 'method', L.navMethod) +
    '</nav><div class="side-foot"><img alt="' + esc(M.company) + '" src="' + M.logo + '">' + esc(L.confidential) + ' · ' + esc(M.version) + '</div>';

  document.getElementById('app').innerHTML =
    '<div class="spectrum"></div>' +
    '<div class="topbar"><button type="button" id="menu-btn" aria-controls="side" aria-expanded="false">☰ ' + esc(L.menu) + '</button><span class="t">' + esc(M.title) + '</span></div>' +
    '<div class="shell"><aside class="side" id="side">' + side + '</aside><main class="main" id="main" tabindex="-1"></main></div>' +
    '<div class="scrim" id="scrim"></div>' +
    '<aside class="drawer" id="drawer" role="dialog" aria-modal="true" aria-labelledby="dr-title" aria-hidden="true"></aside>' +
    '<div id="tip" role="tooltip"></div>';

  main = document.getElementById('main');
  var sideEl = document.getElementById('side');
  var drawer = document.getElementById('drawer');
  var scrim = document.getElementById('scrim');
  var tipEl = document.getElementById('tip');
  var menuBtn = document.getElementById('menu-btn');

  function updateBadges() {
    [[ROUTE, allEntries()], ['areas', allFindings()]].forEach(function (x) {
      var b = sideEl.querySelector('[data-badge="' + x[0] + '"]');
      if (b) { b.textContent = countOpen(x[1]); }
    });
    var m = sideEl.querySelector('[data-badge="manual"]');
    if (m) { m.textContent = manualBadge(); }
  }

  menuBtn.addEventListener('click', function () {
    var open = !sideEl.classList.contains('open');
    sideEl.classList.toggle('open', open);
    scrim.classList.toggle('on', open);
    menuBtn.setAttribute('aria-expanded', String(open));
  });

  /* a click on the name of a group opens its page and shows its list; on the open page it shows or hides the list */
  sideEl.addEventListener('click', function (e) {
    var group = e.target.closest('.nav-group');
    if (!group || e.ctrlKey || e.metaKey || e.shiftKey) { return; }
    var open = group.getAttribute('aria-expanded') !== 'true' || !group.classList.contains('on');
    group.setAttribute('aria-expanded', String(open));
    document.getElementById(group.getAttribute('aria-controls')).hidden = !open;
    keepMenu = !group.classList.contains('on');
  });

  // ------------------------------------------------------------ routing

  var scrollTarget = null;
  var keepMenu = false;   // the menu of a small screen stays open to show the list of a group

  function parse() {
    var hash = (location.hash || '').replace(/^#\/?/, '');
    var q = hash.indexOf('?');
    var path = q < 0 ? hash : hash.slice(0, q);
    var params = new URLSearchParams(q < 0 ? '' : hash.slice(q + 1));
    try { path = decodeURIComponent(path); } catch (e) { path = ''; }   // a broken escape in a typed address: the overview
    return { path: path || 'overview', params: params };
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
      if (!keepMenu) {
        sideEl.classList.remove('open');
        menuBtn.setAttribute('aria-expanded', 'false');
        if (!r.params.get('f')) { scrim.classList.remove('on'); }
      }
    }
    keepMenu = false;
    syncDrawer(r.params.get('f'));
  }

  var titles = { overview: L.navOverview, areas: L.navAreas, area: L.area, plan: L.navPlan, manual: L.navManual, method: L.navMethod };
  titles[ROUTE] = L.navItems;
  Object.keys(H.titles).forEach(function (k) { titles[k] = H.titles[k]; });

  function render(r) {
    var parts = r.path.split('/');
    var view = parts[0];
    hideTip();
    var items = Array.prototype.slice.call(sideEl.querySelectorAll('.nav-item'));
    var routes = items.map(function (a) { return a.getAttribute('data-route'); });
    var withArea = r.path + '?area=' + r.params.get('area');   // an area of an application is a filter of its page
    var active = routes.indexOf(withArea) >= 0 ? withArea : r.path;
    items.forEach(function (a, n) {
      var on = routes[n] === active;
      a.classList.toggle('on', on);
      if (on) { a.setAttribute('aria-current', 'page'); } else { a.removeAttribute('aria-current'); }
    });
    Array.prototype.forEach.call(sideEl.querySelectorAll('.nav-group'), function (g) {
      g.classList.toggle('within', !!document.getElementById(g.getAttribute('aria-controls')).querySelector('.on'));
    });
    current.list = allEntries().map(function (f) { return f.id; });
    filtered = null;
    if (view === 'findings' || view === 'settings') { view = ROUTE; }
    if (view === ROUTE) { viewItems(r.params); } else if (H.views[view]) { H.views[view](r.params, parts.slice(1).join('/')); } else {
      switch (view) {
        case 'areas': viewAreas(); break;
        case 'area': viewArea(parts.slice(1).join('/')); break;
        case 'plan': viewPlan(); break;
        case 'manual': if (hasManualView) { viewManual(r.params); } else { viewOverview(); } break;
        case 'method': viewMethod(); break;
        default: view = 'overview'; viewOverview();
      }
    }
    document.title = M.title + ' · ' + (titles[view] || L.navOverview) + ' · ' + M.customer;
  }

  function head(eyebrow, title, right, bigNum) {
    return '<header class="view-head"><div class="title-row">' + (bigNum ? '<div class="big-num">' + esc(bigNum) + '</div>' : '') +
      '<div><div class="eyebrow">' + esc(eyebrow) + D.banners.map(function (b) { return '<span class="sim-banner">' + esc(b) + '</span>'; }).join('') + '</div>' +
      '<h1>' + esc(title) + '</h1></div></div>' + (right || '') + '</header>';
  }

  function metaRight() {
    return '<div class="meta">' + esc(M.customer) + '<br>' + esc(M.contextLine) + '<br>' + esc(M.date) + '</div>';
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
    var W = 540, H2 = 340, cx = W / 2, cy = 172, R = 112;
    function pt(i, v) { var a = -Math.PI / 2 + 2 * Math.PI * i / n; return [cx + Math.cos(a) * R * v, cy + Math.sin(a) * R * v]; }
    function poly(f) { var s = []; for (var i = 0; i < n; i++) { var p = pt(i, f(i)); s.push(p[0].toFixed(1) + ',' + p[1].toFixed(1)); } return s.join(' '); }
    var s = '<svg viewBox="0 0 ' + W + ' ' + H2 + '" role="img" aria-label="' + esc(L.indexPerArea) + '">';
    [0.25, 0.5, 0.75, 1].forEach(function (ring) {
      s += '<polygon points="' + poly(function () { return ring; }) + '" fill="' + (ring === 1 ? '#f7f6f3' : 'none') + '" stroke="#e0deda" stroke-width="1"/>';
    });
    for (var i = 0; i < n; i++) { var e = pt(i, 1); s += '<line x1="' + cx + '" y1="' + cy + '" x2="' + e[0].toFixed(1) + '" y2="' + e[1].toFixed(1) + '" stroke="#e0deda" stroke-width="1"/>'; }
    s += '<text class="axis-label" x="' + (cx + 5) + '" y="' + (cy - R * 0.5 + 12) + '">50</text>';
    s += '<polygon points="' + poly(function (k) { return (D.areas[k].index || 0) / 100; }) + '" fill="#ece3f7" fill-opacity=".8" stroke="#6e2dc8" stroke-width="2" stroke-linejoin="round"/>';
    D.areas.forEach(function (a, k) {
      var p = pt(k, (a.index || 0) / 100), l = pt(k, 1.2);
      var anchor = Math.abs(l[0] - cx) < 10 ? 'middle' : l[0] < cx ? 'end' : 'start';
      var t = tip(a.code + ' · ' + a.title, L.index + ' ' + areaScore(a) + '   ' + counts(a));
      s += '<g class="hit" tabindex="0" role="link" data-go="area/' + esc(a.id) + '"' + t + ' aria-label="' + esc(a.title + ': ' + scoreText(a.index)) + '">' +
        '<circle cx="' + p[0].toFixed(1) + '" cy="' + p[1].toFixed(1) + '" r="14" fill="transparent"/>' +
        '<circle class="mark" cx="' + p[0].toFixed(1) + '" cy="' + p[1].toFixed(1) + '" r="5" fill="#6e2dc8" stroke="#fff" stroke-width="2"/>' +
        '<text x="' + l[0].toFixed(1) + '" y="' + l[1].toFixed(1) + '" text-anchor="' + anchor + '" font-size="13" font-weight="700" fill="#1a1a1a">' + esc(a.short) + '</text>' +
        '<text x="' + l[0].toFixed(1) + '" y="' + (l[1] + 14).toFixed(1) + '" text-anchor="' + anchor + '" font-family="DM Mono, monospace" font-size="11" fill="#646463">' + esc(a.code) + ' · ' + scoreText(a.index) + '</text></g>';
    });
    return s + '</svg>';
  }

  function areaIndexTable() {
    return '<table class="data-table"><thead><tr><th>' + esc(L.area) + '</th><th class="num">' + esc(L.areaScore) + '</th><th class="num">' + esc(L.grade) + '</th></tr></thead><tbody>' +
      D.areas.map(function (a) {
        return '<tr class="click" tabindex="0" data-go="area/' + esc(a.id) + '"><td><span class="id">' + esc(a.code) + '</span> ' + esc(a.title) + '</td><td class="num">' + scoreText(a.index) + '</td><td class="num">' + esc(a.grade) + '</td></tr>';
      }).join('') + '</tbody></table>';
  }

  /* the share of met entries per area as bars (percent) */
  function areaBars() {
    return D.areas.map(function (a) {
      return '<button type="button" class="stackrow" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.title + ': ' + areaScore(a)) + '">' +
        '<span class="lbl"><b>' + esc(a.code) + '</b>' + esc(a.short) + '</span><span class="stack"><i class="gp" style="width:' + (a.index || 0) + '%"' + tip(a.title, L.areaScore + ' ' + areaScore(a) + '   ' + counts(a)) + '></i></span>' +
        '<span class="val">' + scoreText(a.index) + '</span></button>';
    }).join('');
  }

  function stackSegments(parts, total, width) {
    return parts.filter(function (p) { return p.n > 0; }).map(function (p) {
      return '<i class="' + p.k + '" style="width:' + (width * p.n / total).toFixed(2) + '%"' + tip(p.label || SL[p.k], cnt(p.n, 'nItems')) + '></i>';
    }).join('');
  }

  function areaParts(a) { return STACK.map(function (k) { return { k: k, n: a[k] || 0 }; }); }

  function areaStacks() {
    var max = Math.max.apply(null, D.areas.map(function (a) { return a.total; }).concat([1]));
    return D.areas.map(function (a) {
      return '<button type="button" class="stackrow" data-go="area/' + esc(a.id) + '" aria-label="' + esc(a.title + ': ' + counts(a)) + '">' +
        '<span class="lbl"><b>' + esc(a.code) + '</b>' + esc(a.short) + '</span><span class="stack">' + stackSegments(areaParts(a), a.total || 1, 100 * (a.total || 1) / max) + '</span>' +
        '<span class="val">' + a.total + '</span></button>';
    }).join('') + statusLegend(D.statusShown);
  }

  function severityBars() {
    var data = SEV.map(function (s) { return { s: s, n: P.failBySeverity[s] || 0 }; });
    var max = Math.max.apply(null, data.map(function (d) { return d.n; }).concat([1]));
    var W = 330, rowH = 34, H2 = data.length * rowH, lx = 72;
    var s = '<svg viewBox="0 0 ' + W + ' ' + H2 + '" role="img" aria-label="' + esc(L.openBySeverity) + '">';
    data.forEach(function (d, i) {
      var y = i * rowH, w = (W - lx - 46) * d.n / max;
      s += '<g class="hit" tabindex="0" role="link" data-href="' + esc(itemsHref({ status: 'fail', sev: d.s })) + '"' + tip(sevLabel(d.s), cnt(d.n, 'nFindings')) + ' aria-label="' + esc(sevLabel(d.s) + ': ' + d.n) + '">' +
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
    var parts = D.statusShown.map(function (k) { return { k: k, n: P[k] || 0 }; });
    return '<div class="stack" style="height:22px">' + stackSegments(parts, P.total || 1, 100) + '</div>' +
      '<table class="data-table" style="margin-top:12px">' + parts.map(function (p) {
        return '<tr class="click" tabindex="0" data-href="' + esc(itemsHref({ status: p.k })) + '"><td><span class="status-chip">' + sq(p.k, true) + esc(SL[p.k]) + '</span></td><td class="num">' + p.n + '</td><td class="num">' +
          Math.round(100 * p.n / (P.total || 1)) + ' %</td></tr>';
      }).join('') + '</table>';
  }

  /* the score after each work package; only when the plan has a score before and after every package */
  function scoreCourse(width, height, compact) {
    var pts = [{ label: L.now, title: L.scoreToday, v: D.plan.scoreNow, before: null }];
    D.plan.phases.forEach(function (ph) {
      ph.packages.forEach(function (p) { pts.push({ label: p.no, title: p.title, v: p.scoreAfter, before: p.scoreBefore }); });
    });
    var padL = compact ? 26 : 34, padR = 12, padT = 12, padB = compact ? 20 : 30;
    var iw = width - padL - padR, ih = height - padT - padB;
    function x(i) { return padL + (pts.length === 1 ? iw / 2 : iw * i / (pts.length - 1)); }
    function y(v) { return padT + ih * (1 - v / 100); }
    var s = '<svg viewBox="0 0 ' + width + ' ' + height + '" role="img" aria-label="' + esc(L.scoreCourse) + '">';
    [0, 50, 100].forEach(function (g) {
      s += '<line x1="' + padL + '" x2="' + (width - padR) + '" y1="' + y(g) + '" y2="' + y(g) + '" stroke="#e8e6e1"/>' +
        '<text class="axis-label" x="' + (padL - 6) + '" y="' + (y(g) + 4) + '" text-anchor="end">' + g + '</text>';
    });
    var d = pts.map(function (p, i) { return (i ? 'L' : 'M') + x(i).toFixed(1) + ',' + y(p.v).toFixed(1); }).join('');
    s += '<path d="' + d + '" fill="none" stroke="#6e2dc8" stroke-width="2" stroke-linejoin="round" stroke-linecap="round"/>';
    var step = pts.length > 1 ? iw / (pts.length - 1) : iw;
    pts.forEach(function (p, i) {
      var line = p.before == null ? String(p.v) : p.before + ' → ' + p.v;
      s += '<g class="hit"' + tip(p.label + ' · ' + p.title, L.areaScore + ' ' + line) + '><rect x="' + (x(i) - step / 2).toFixed(1) + '" y="' + padT + '" width="' + Math.max(step, 10).toFixed(1) + '" height="' + ih + '" fill="transparent"/>' +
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

  function course(before, after) { return before == null || after == null ? '–' : before + ' → <b style="display:inline">' + after + '</b>'; }

  // ------------------------------------------------------------ views: overview

  function viewOverview() {
    var kpi = function (k) { return '<a class="kpi" href="' + esc(k.href) + '"><div class="k">' + esc(k.label) + '</div><div class="v ' + (k.crit ? 'crit' : '') + '">' + esc(num(k.value)) + '</div></a>'; };
    var top = D.items.filter(isOpen).slice(0, 8);
    var areaPanel = INDEX
      ? '<section class="panel span-5"><div class="panel-head"><div><h3>' + esc(L.indexPerArea) + '</h3><div class="sub">' + esc(L.indexPerAreaSub) + '</div></div>' +
        '<button type="button" class="toggle" data-toggle="radar">' + esc(L.tableView) + '</button></div><div class="chart" id="radar">' + radar() + '</div></section>'
      : '<section class="panel span-5"><div class="panel-head"><div><h3>' + esc(L.indexPerArea) + '</h3><div class="sub">' + esc(L.indexPerAreaSub) + '</div></div></div><div class="chart">' + areaBars() + '</div></section>';
    var panels = [
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.openBySeverity) + '</h3><div class="sub">' + esc(L.openBySeveritySub) + '</div></div></div><div class="chart">' + severityBars() + '</div></section>',
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.statusSplit) + '</h3><div class="sub">' + esc(cnt(P.total, 'nItems')) + '</div></div></div>' + statusSplit() + '</section>',
      '<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.navPlan) + '</h3><div class="sub">' + esc(L.scoreCourseSub) + '</div></div><a class="link-btn" href="#/plan">' + esc(L.showAll) + ' →</a></div>' +
        '<div class="kpis" style="margin-top:0;border-top:0">' + '<a class="kpi" href="#/plan"><div class="k">' + esc(L.scoreToday) + '</div><div class="v">' + scoreText(D.plan.scoreNow) + '</div></a>' +
        '<a class="kpi" href="#/plan"><div class="k">' + esc(L.scoreAfterPlan) + '</div><div class="v">' + scoreText(D.plan.scoreAfter) + '</div></a>' +
        ((H.planKpi && H.planKpi()) || '<a class="kpi" href="#/plan"><div class="k">' + esc(L.packages) + '</div><div class="v">' + packages + '</div></a>') +
        '</div>' + (D.plan.course ? '<div class="chart">' + scoreCourse(380, 120, true) + '</div>' : '') + '</section>'
    ];
    if (H.overviewPanels) { panels = H.overviewPanels(panels); }
    main.innerHTML = head(M.profileTitle, L.managementSummary, metaRight()) +
      '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="hero"><div class="donut-wrap">' + donut(P.index, P.grade, 190) + '<div class="cap">' + esc(L.overallIndex) + '</div></div>' +
      '<div><p class="summary-text">' + esc(D.summary) + '</p><div class="kpis">' + D.kpis.map(kpi).join('') + '</div></div></div></section>' +
      areaPanel +
      '<section class="panel span-7"><div class="panel-head"><div><h3>' + esc(L.resultsPerArea) + '</h3><div class="sub">' + esc(L.resultsPerAreaSub) + '</div></div>' +
      '<a class="link-btn" href="#/areas">' + esc(L.showAll) + ' →</a></div><div class="chart">' + areaStacks() + '</div></section>' +
      panels.join('') +
      '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.topItems) + '</h3><div class="sub">' + esc(L.topItemsSub) + '</div></div>' +
      '<a class="link-btn" href="' + esc(itemsHref({ status: 'fail' })) + '">' + esc(L.showAll) + ' →</a></div>' + itemTable(top, false) + '</section>' +
      '</div>';
    current.list = top.map(function (f) { return f.id; });
  }

  /* the table of entries; a module adds a column (H.column) and the line under the title (H.tableSub) */
  function itemTable(list, sortable, sort, withNotes) {
    if (!list.length) { return '<p class="empty">' + esc(L.noMatch) + '</p>'; }
    function th(key, label, cls) {
      if (!sortable) { return '<th class="' + (cls || '') + '">' + esc(label) + '</th>'; }
      var on = sort && sort.key === key;
      return '<th class="' + (cls || '') + '" aria-sort="' + (on ? (sort.dir > 0 ? 'ascending' : 'descending') : 'none') + '"><button type="button" class="link-btn" style="color:inherit" data-sort="' + key + '">' +
        esc(label) + (on ? (sort.dir > 0 ? ' ↑' : ' ↓') : '') + '</button></th>';
    }
    var col = H.column;
    var noted = {};
    return '<table class="data-table"><thead><tr>' + th('status', L.status, '') + th('id', 'ID', '') + th('title', L.title, '') + th('area', L.area, 'hide-sm') + th('severity', L.severity, '') +
      (col ? th(col.key, col.label, col.cls) : '') + '</tr></thead><tbody>' + list.map(function (f) {
        var note = withNotes ? groupNoteBefore(f, list, noted) : null;
        var sub = f.manual ? (f.comment ? esc(L.comment) + ': ' + esc(f.comment) : '') : H.tableSub ? H.tableSub(f) : '<div class="s">' + esc(f.summary) + '</div>';
        return (note ? '<tr class="group-note"><td></td><td colspan="' + (col ? 5 : 4) + '">' + esc(note) + '</td></tr>' : '') +
          '<tr class="click" tabindex="0" data-finding="' + esc(f.id) + '"><td>' + statusChip(f) + '</td><td class="id">' + esc(f.id) + '</td><td><div class="t">' + esc(f.title) +
          (f.manual ? '<span class="basic-tag">' + esc(L.manualTag) + '</span>' : '') + '</div>' + (f.manual ? '<div class="s">' + sub + '</div>' : sub) + '</td>' +
          '<td class="hide-sm">' + (D.listAreaCodes ? '<span class="id">' + esc(areaCode(f.area)) + '</span><br>' + esc(areaShort(f.area)) : esc(areaShort(f.area))) + '</td><td>' + sevCell(f) + '</td>' +
          (col ? '<td class="' + (col.cls || '') + '">' + (f.manual ? '<span class="muted">–</span>' : col.cell(f)) + '</td>' : '') + '</tr>';
      }).join('') + '</tbody></table>';
  }

  // ------------------------------------------------------------ views: areas

  function viewAreas() {
    main.innerHTML = head(M.profileTitle, titles.areas, metaRight()) +
      '<p class="lead">' + esc(L.areasLead) + '</p>' +
      '<section class="panel"><table class="data-table"><thead><tr><th>ID</th><th></th><th>' + esc(L.area) + '</th><th>' + esc(L.areaScore) + '</th><th class="hide-sm">' + esc(L.resultsPerAreaSub) +
      '</th><th class="num">' + esc(L.openItems) + '</th></tr></thead><tbody>' + D.areas.map(function (a) {
        return '<tr class="click" tabindex="0" data-go="area/' + esc(a.id) + '"><td class="id">' + esc(a.code) + '</td><td>' + sq(a.status) + '</td><td><div class="t">' + esc(a.title) +
          (a.basic ? '<span class="basic-tag">BASIC</span>' : '') + '</div>' + (a.summary ? '<div class="s">' + esc(a.summary) + '</div>' : '') + '</td>' +
          '<td><div class="bar-cell"><span class="bar"><i style="width:' + (a.index || 0) + '%"></i></span><span class="mono">' + esc(areaScore(a)) + '</span></div></td>' +
          '<td class="hide-sm" style="min-width:160px"><div class="stack">' + stackSegments(areaParts(a), a.total || 1, 100) + '</div><div class="s mono">' + esc(counts(a)) + '</div></td>' +
          '<td class="num">' + a.fail + '</td></tr>';
      }).join('') + '</tbody></table>' + statusLegend(D.statusShown) + '</section>';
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
    var results = a.itemIds.map(function (c) { return itemById[c]; }).filter(Boolean);
    results.sort(function (x, y) { return ORDER[x.status] - ORDER[y.status] || y.severityRank - x.severityRank || D.items.indexOf(x) - D.items.indexOf(y); });
    results = groupTogether(results);
    function only(status) { return results.filter(function (f) { return f.status === status; }); }
    var open = only('fail');
    var box = '<div class="scorebox"><div class="pct">' + scoreText(a.index) + '<small>' + (INDEX ? '/ 100 · ' + esc(a.grade) : '%') + '</small></div>' +
      '<div class="sub">' + a.assessed + ' ' + esc(L.ofTotal) + ' ' + a.total + ' ' + esc(pl(a.total, 'assessedOfTotal')) + '</div><div class="bar"><i style="width:' + (a.index || 0) + '%"></i></div>' +
      '<div class="counts"><span>✓ ' + a.pass + '</span><span>✗ ' + a.fail + '</span><span>— ' + a.other + '</span></div></div>';
    var html = head(a.code + ' · ' + L.area + ' ' + (pos + 1) + ' ' + L.ofTotal + ' ' + D.areas.length + (a.basic ? ' · BASIC' : ''), a.title, box) +
      (a.summary ? '<p class="lead"><span class="muted">' + esc(L.scope) + ': </span>' + esc(a.summary) + '</p>' : '') +
      '<div class="stack" style="height:12px;max-width:900px">' + stackSegments(areaParts(a), a.total || 1, 100) + '</div>' +
      '<div class="subhead">' + esc(L.openItems) + ' (' + open.length + ')</div>' +
      (open.length ? open.map(function (f) { return frow(f, false); }).join('') : '<p class="empty">' + esc(L.noOpen) + '</p>');
    if (H.areaExtra) { html += H.areaExtra(a); }
    [['accepted', L.secAccepted, false], ['manual', L.secManual, false], ['notAssessable', L.secNotAssessable, true], ['notApplicable', L.secNotApplicable, true], ['pass', L.requirementsMet, true]].forEach(function (x) {
      var list = only(x[0]);
      if (list.length) { html += '<div class="subhead">' + esc(x[1]) + ' (' + list.length + ')</div>' + (x[2] ? compactRows(list) : list.map(function (f) { return frow(f, false); }).join('')); }
    });
    var review = reviewItems.filter(function (m) { return m.area === a.id; });
    if (review.length) {
      html += '<div class="box"><div class="t">' + esc(L.manualReview) + '</div><ul class="rv-list">' + review.map(function (m) {
        var r = reviewOf(m.id);
        return '<li>' + rvSq(r.status, true) + '<span><b>' + esc(rvLabel(r.status)) + '</b>' +
          (rvOpen(r.status) ? ' ' + sevChip(r.severity) : '') + ' — ' + esc(m.title) + (r.comment ? '<span class="rv-c">' + esc(L.comment) + ': ' + esc(r.comment) + '</span>' : '') + '</span></li>';
      }).join('') + '</ul><p style="margin-top:10px"><a class="link-btn" href="#/manual?area=' + encodeURIComponent(a.id) + '">' + esc(L.rateNow) + ' →</a></p></div>';
    }
    var prev = D.areas[pos - 1], next = D.areas[pos + 1];
    html += '<div style="display:flex;justify-content:space-between;margin-top:30px;gap:12px">' +
      (prev ? '<a class="link-btn" href="#/area/' + encodeURIComponent(prev.id) + '">← ' + esc(prev.code + ' ' + prev.short) + '</a>' : '<span></span>') +
      (next ? '<a class="link-btn" href="#/area/' + encodeURIComponent(next.id) + '">' + esc(next.code + ' ' + next.short) + ' →</a>' : '<span></span>') + '</div>';
    main.innerHTML = html;
    current.list = results.map(function (f) { return f.id; });
  }

  /* one entry as a row: the module adds the lines under the title (H.rowDetail), facts next to the status (H.rowFacts) and the tag of a
     compact row (H.compactTag) */
  function frow(f, compact) {
    if (compact) {
      return '<button type="button" class="frow compact" data-finding="' + esc(f.id) + '"><span class="id">' + esc(f.id) + '</span><span>' + sq(f.status, true) + '</span><h4>' + esc(f.title) + '</h4>' +
        (H.compactTag ? H.compactTag(f) : statusChip(f)) + '</button>';
    }
    return '<button type="button" class="frow" data-finding="' + esc(f.id) + '"><span class="id">' + esc(f.id) + '</span><span>' + sq(f.status) + '</span>' +
      '<span><h4>' + esc(f.title) + '</h4>' + (H.rowDetail ? H.rowDetail(f) : '<p class="desc">' + esc(f.summary) + '</p>') + '</span>' +
      '<span class="rec"><span class="lbl">' + statusChip(f) + sevCell(f) + (H.rowFacts ? H.rowFacts(f) : '') + '</span>' +
      esc(f.rec || '—') + '</span></button>';
  }

  // ------------------------------------------------------------ views: all entries

  var sortState = { key: null, dir: 1 };

  function viewItems(params) {
    var statusSel = (params.get('status') || '').split(',').filter(function (s) { return STATUS.indexOf(s) >= 0; });
    var X = H.filters || null;
    var state = { status: statusSel, sev: params.get('sev') || '', area: params.get('area') || '', q: params.get('q') || '', src: params.get('src') || '',
      st: params.get('st') || '', pkg: params.get('pkg') || '', base: params.get('base') || '' };
    if (X) { X.read(state, params); }
    var everything = allEntries();
    var option = function (value, label, on) { return '<option value="' + esc(value) + '"' + (on ? ' selected' : '') + '>' + esc(label) + '</option>'; };
    var countBy = {};
    STATUS.forEach(function (s) { countBy[s] = everything.filter(function (f) { return f.status === s; }).length; });
    var inScale = {};
    D.scale.forEach(function (s) { inScale[s[0]] = 1; });
    var pkgOf = {};
    D.plan.phases.forEach(function (ph) { ph.packages.forEach(function (p) { pkgOf[p.id] = p; }); });
    var stLabel = state.st ? (everything.filter(function (f) { return f.raw === state.st; })[0] || { label: state.st }).label : '';
    main.innerHTML = head(M.profileTitle, L.navItems, metaRight()) +
      '<div class="filters" role="search"><input type="search" id="f-q" placeholder="' + esc(L.search) + '" aria-label="' + esc(L.search) + '" value="' + esc(state.q) + '">' +
      '<select id="f-sev" aria-label="' + esc(L.severity) + '"><option value="">' + esc(L.allSeverities) + '</option>' + SEV.map(function (s) { return '<option value="' + s + '"' + (s === state.sev ? ' selected' : '') + '>' + esc(sevLabel(s)) + '</option>'; }).join('') + '</select>' +
      '<select id="f-area" aria-label="' + esc(L.area) + '"><option value="">' + esc(L.allAreas) + '</option>' + D.areas.concat(H.moreAreas || []).map(function (a) { return '<option value="' + esc(a.id) + '"' + (a.id === state.area ? ' selected' : '') + '>' + esc(D.listAreaCodes ? a.code + ' · ' + a.short : a.title) + '</option>'; }).join('') + '</select>' +
      (reviewItems.length ? '<select id="f-src" aria-label="' + esc(L.source) + '"><option value="">' + esc(L.allSources) + '</option><option value="auto"' + (state.src === 'auto' ? ' selected' : '') + '>' + esc(L.automatedSource) + '</option><option value="manual"' + (state.src === 'manual' ? ' selected' : '') + '>' + esc(L.manualSource) + '</option></select>' : '') +
      (H.baselines ? '<select id="f-base" aria-label="' + esc(M.baselineLabel) + '">' + option('', L.allBaselines, !state.base) + H.baselines.map(function (b) { return option(b.id, b.title, b.id === state.base); }).join('') + '</select>' : '') +
      (X ? X.selects(state) : '') +
      '<button type="button" class="toggle" id="f-reset">' + esc(L.resetFilters) + '</button></div>' + exportBar(true) +
      '<div class="chips" style="margin-bottom:' + (X && X.chips ? 8 : 14) + 'px">' + STATUS.filter(function (s) { return inScale[s] || countBy[s] > 0; }).map(function (s) {
        return '<button type="button" class="chip" data-status="' + s + '" aria-pressed="' + (state.status.indexOf(s) >= 0) + '">' + sq(s, true) + esc(SL[s]) + ' <span class="c">' + countBy[s] + '</span></button>';
      }).join('') +
      (state.st ? '<button type="button" class="chip" data-clear="st" aria-pressed="true">' + esc(stLabel) + ' ✕</button>' : '') +
      (state.pkg && pkgOf[state.pkg] ? '<button type="button" class="chip" data-clear="pkg" aria-pressed="true">' + esc(pkgOf[state.pkg].no + ' ' + pkgOf[state.pkg].title) + ' ✕</button>' : '') +
      '</div>' + (X && X.chips ? X.chips(state, everything) : '') + '<p class="result-count" id="f-count" aria-live="polite"></p><section class="panel" id="f-list"></section>';

    function update(pushUrl) {
      var needle = state.q.trim().toLowerCase();
      var inPackage = state.pkg && pkgOf[state.pkg] ? pkgOf[state.pkg].items : null;
      var list = everything.filter(function (f) {
        if (state.status.length && state.status.indexOf(f.status) < 0) { return false; }
        if (state.src && (state.src === 'manual') !== !!f.manual) { return false; }
        if (state.sev && f.severity !== state.sev) { return false; }
        if (state.base && (f.base || 'system') !== state.base) { return false; }
        if (state.area && f.areas.indexOf(state.area) < 0) { return false; }
        if (state.st && f.raw !== state.st) { return false; }
        if (inPackage && inPackage.indexOf(f.id) < 0) { return false; }
        if (X && !X.match(f, state)) { return false; }
        if (needle) {
          var hay = (f.id + ' ' + f.title + ' ' + (f.summary || '') + ' ' + (f.label || '') + ' ' + (f.comment || '') + ' ' + (f.manual ? '' : H.hay ? H.hay(f) : '')).toLowerCase();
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
            // an unrated severity (not assessable, not applicable) sorts after low
            case 'severity': a = UNRATED[x.status] && !x.manual ? 1 : -x.severityRank; b = UNRATED[y.status] && !y.manual ? 1 : -y.severityRank; break;
            case 'area': a = x.area; b = y.area; break;
            case 'title': a = x.title.localeCompare(y.title, M.language); b = 0; break;
            case 'id': a = x.id.localeCompare(y.id, 'en', { numeric: true }); b = 0; break;
            default: a = H.column && !x.manual ? H.column.sort(x) : ''; b = H.column && !y.manual ? H.column.sort(y) : '';
          }
          return (a < b ? -1 : a > b ? 1 : 0) * d || x.id.localeCompare(y.id, 'en', { numeric: true });
        });
      }
      document.getElementById('f-list').innerHTML = itemTable(list, true, sortState, true);
      document.getElementById('f-count').textContent = L.entries + ': ' + list.length + ' ' + L.ofTotal + ' ' + everything.length;
      current.list = list.map(function (f) { return f.id; });
      filtered = list;
      var scope = document.getElementById('x-scope');
      if (scope) { scope.parentNode.lastChild.textContent = ' ' + L.exportScope + ' (' + list.length + ')'; }
      if (pushUrl) {
        var p = new URLSearchParams();
        if (state.status.length) { p.set('status', state.status.join(',')); }
        if (X) { X.write(state, p); }
        if (state.sev) { p.set('sev', state.sev); }
        if (state.area) { p.set('area', state.area); }
        if (state.base) { p.set('base', state.base); }
        if (state.st) { p.set('st', state.st); }
        if (state.pkg) { p.set('pkg', state.pkg); }
        if (state.q) { p.set('q', state.q); }
        if (state.src) { p.set('src', state.src); }
        current.key = ROUTE + '?' + p.toString();
        history.replaceState(null, '', hrefWith(ROUTE, p));
      }
    }
    var qEl = document.getElementById('f-q');
    var timer;
    qEl.addEventListener('input', function () { clearTimeout(timer); timer = setTimeout(function () { state.q = qEl.value; update(true); }, 120); });
    document.getElementById('f-sev').addEventListener('change', function (e) { state.sev = e.target.value; update(true); });
    document.getElementById('f-area').addEventListener('change', function (e) { state.area = e.target.value; update(true); });
    var baseEl = document.getElementById('f-base');
    if (baseEl) { baseEl.addEventListener('change', function (e) { state.base = e.target.value; update(true); }); }
    var srcEl = document.getElementById('f-src');
    if (srcEl) { srcEl.addEventListener('change', function (e) { state.src = e.target.value; update(true); }); }
    document.getElementById('f-reset').addEventListener('click', function () {
      state.status = []; state.sev = ''; state.area = ''; state.q = ''; state.src = ''; state.st = ''; state.pkg = ''; state.base = '';
      if (baseEl) { baseEl.value = ''; }
      if (X) { X.reset(state); }
      sortState = { key: null, dir: 1 };
      qEl.value = ''; document.getElementById('f-sev').value = ''; document.getElementById('f-area').value = ''; if (srcEl) { srcEl.value = ''; }
      Array.prototype.forEach.call(main.querySelectorAll('.chip'), function (c) { c.setAttribute('aria-pressed', 'false'); });
      Array.prototype.forEach.call(main.querySelectorAll('.chip[data-clear]'), function (c) { c.remove(); });
      update(true);
    });
    function toggle(list, value, chip) {
      var i = list.indexOf(value);
      if (i >= 0) { list.splice(i, 1); } else { list.push(value); }
      chip.setAttribute('aria-pressed', String(i < 0));
      update(true);
    }
    Array.prototype.forEach.call(main.querySelectorAll('.chip[data-status]'), function (chip) { chip.addEventListener('click', function () { toggle(state.status, chip.getAttribute('data-status'), chip); }); });
    Array.prototype.forEach.call(main.querySelectorAll('.chip[data-clear]'), function (chip) {
      chip.addEventListener('click', function () { state[chip.getAttribute('data-clear')] = ''; chip.remove(); update(true); });
    });
    if (X) { X.bind(state, update, toggle); }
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

  // ------------------------------------------------------------ views: plan

  /* one work package as a row (the module of a scanner can draw it in its own way: H.packageView) */
  function packageRow(p) {
    return '<div class="pkg"><div><b>' + esc(p.no) + ' ' + esc(p.title) + '</b><span class="goal">' + esc(p.goal) + '</span>' +
      (p.gpo && p.gpo.link ? '<span class="goal mono">' + esc(p.gpo.link) + '</span>' : '') + '<div class="fl">' +
      p.items.map(function (f) { return '<button type="button" data-finding="' + esc(f) + '"' + tip(f, (itemById[f] || {}).title || '') + '>' + esc(f) + '</button>'; }).join('') + '</div></div>' +
      '<div><span class="k">' + esc(L.owner) + '</span>' + esc(p.owner || '–') + '</div><div><span class="k">' + esc(L.effort) + '</span>' + esc(p.effort || '–') + '</div>' +
      '<div class="num"><span class="k">' + esc(L.findings) + '</span>✗ ' + p.fail + '</div>' +
      '<div class="num"><span class="k">' + esc(L.scoreAfter) + '</span>' + course(p.scoreBefore, p.scoreAfter) + '</div></div>';
  }

  function viewPlan() {
    var html = head(M.profileTitle, L.planTitle, metaRight()) + (L.planLead ? '<p class="lead">' + esc(L.planLead) + '</p>' : '') +
      (packages && D.plan.note ? '<p class="plan-note">' + esc(D.plan.note) + '</p>' : '') + exportBar(false);
    var ids = [];
    if (!packages) {
      html += '<p class="empty">' + esc(L.noPlan) + '</p>';
    } else {
      html += '<div class="grid g-12"><section class="panel span-4"><div class="kpis" style="margin-top:0;border-top:0;grid-template-columns:1fr 1fr">' +
        '<div class="kpi"><div class="k">' + esc(L.scoreToday) + '</div><div class="v">' + scoreText(D.plan.scoreNow) + '</div></div>' +
        '<div class="kpi"><div class="k">' + esc(L.scoreAfterPlan) + '</div><div class="v">' + scoreText(D.plan.scoreAfter) + '</div></div>' +
        '<div class="kpi"><div class="k">' + esc(L.packages) + '</div><div class="v">' + packages + '</div></div>' +
        '<div class="kpi"><div class="k">' + esc(L.openItems) + '</div><div class="v">' + allFindings().filter(isOpen).length + '</div></div></div></section>' +
        (D.plan.course ? '<section class="panel span-8"><div class="panel-head"><div><h3>' + esc(L.scoreCourse) + '</h3><div class="sub">' + esc(L.scoreCourseSub) + '</div></div></div><div class="chart">' + scoreCourse(760, 200, false) + '</div></section>' : '') +
        '</div>';
      D.plan.phases.forEach(function (ph) {
        var when = [ph.when, ph.scoreAfter == null ? '' : L.scoreAfter + ' ' + ph.scoreAfter].filter(Boolean).join(' · ');
        html += '<section class="phase"><div class="phase-head"><span class="num">' + ph.number + '</span><h3>' + esc(ph.title) + '</h3>' + (when ? '<span class="when">' + esc(when) + '</span>' : '') + '</div>' +
          (H.packageView ? '' : '<div class="pkg pkg-head"><span>' + esc(L.packages) + '</span><span>' + esc(L.owner) + '</span><span>' + esc(L.effort) + '</span><span>' + esc(L.findings) + '</span><span>' + esc(L.scoreAfter) + '</span></div>') +
          ph.packages.map(function (p) { ids = ids.concat(p.items); return H.packageView ? H.packageView(p, ph) : packageRow(p); }).join('') + '</section>';
      });
    }
    if (reviewItems.length) {
      var manual = allFindings().filter(function (f) { return f.manual && isOpen(f); });
      html += '<section class="phase" id="plan-manual"><div class="phase-head"><span class="num">M</span><h3>' + esc(L.manualActions) + '</h3><span class="when">' + esc(cnt(manual.length, 'nFindings')) + '</span></div>';
      if (!manual.length) {
        html += '<p class="empty">' + esc(L.noManualActions) + ' <a class="link-btn" href="#/manual">' + esc(L.rateNow) + ' →</a></p>';
      } else {
        html += '<p class="muted" style="margin:10px 0 0">' + esc(L.manualActionsLead) + '</p><div class="mrow head"><span>ID</span><span>' + esc(L.reviewItem) + '</span><span>' + esc(L.rating) + '</span><span>' + esc(L.severity) + '</span><span>' + esc(L.comment) + '</span></div>' +
          manual.map(function (f) {
            ids.push(f.id);
            return '<button type="button" class="mrow" data-finding="' + esc(f.id) + '"><span class="id">' + esc(f.id) + '</span><span><b>' + esc(f.title) + '</b><span class="goal">' + esc(areaCode(f.area) + ' · ' + areaShort(f.area)) + '</span></span>' +
              '<span>' + statusChip(f) + '</span><span>' + sevChip(f.severity) + '</span><span class="cm">' + (f.comment ? esc(f.comment) : '<span class="muted">—</span>') + '</span></button>';
          }).join('');
      }
      html += '</section>';
    }
    main.innerHTML = html;
    current.list = ids;
  }

  // ------------------------------------------------------------ views: manual review

  function reviewItem(m) {
    var r = reviewOf(m.id);
    return '<div class="review-item ' + RV_CSS[r.status] + '" id="rv-' + esc(m.id) + '" data-review="' + esc(m.id) + '">' +
      '<div class="rv-text"><span class="id">' + esc(m.id) + '</span><p>' + esc(m.title) + (m.text ? '<span class="rv-c">' + esc(m.text) + '</span>' : '') + '</p></div>' +
      '<div class="rv-controls"><div class="seg" role="radiogroup" aria-label="' + esc(L.rating + ' ' + m.id) + '">' + REVIEW.map(function (s) {
        return '<button type="button" role="radio" data-rv-status="' + s + '" aria-checked="' + (r.status === s) + '">' + rvSq(s, true) + esc(rvLabel(s)) + '</button>';
      }).join('') + '</div><label class="rv-sev">' + esc(L.severity) + ' <select data-rv-sev' + (rvOpen(r.status) ? '' : ' disabled') + '>' + ['critical', 'high', 'medium', 'low'].map(function (s) {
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
    total.textContent = rated + ' / ' + reviewItems.length;
    var keys = ['fail', 'warn', 'pass', 'na'];
    document.getElementById('m-stack').innerHTML = keys.filter(function (k) { return by[k] > 0; }).map(function (k) {
      return '<i class="' + RV_CSS[k] + '" style="width:' + (100 * by[k] / reviewItems.length).toFixed(2) + '%"' + tip(rvLabel(k), by[k] + ' / ' + reviewItems.length) + '></i>';
    }).join('');
    document.getElementById('m-legend').innerHTML = '<div class="legend">' + keys.map(function (k) { return '<span>' + rvSq(k, true) + esc(rvLabel(k)) + ' ' + by[k] + '</span>'; }).join('') +
      '<span>' + rvSq('open', true) + esc(L.rvOpen) + ' ' + (reviewItems.length - rated) + '</span></div>';
    D.areas.forEach(function (a) {
      var el = main.querySelector('[data-cnt="' + a.id + '"]');
      if (!el) { return; }
      var mine = reviewItems.filter(function (m) { return m.area === a.id; });
      var n = mine.filter(function (m) { var r = reviews[m.id]; return r && r.status !== 'open'; }).length;
      el.textContent = n + ' / ' + mine.length + ' ' + L.reviewed;
    });
  }

  function viewManual(params) {
    var lead = [L.manualLead, reviewItems.length ? L.manualHowTo.replace('{0}', L.navItems) : ''].filter(Boolean).join(' ');
    var html = head(M.profileTitle, L.navManual, metaRight()) + (lead ? '<p class="lead">' + esc(lead) + '</p>' : '');
    if (reviewItems.length) {
      html += (storageOk ? '' : '<p class="storage-note">' + esc(L.storageWarning) + '</p>') +
        '<section class="panel"><div class="review-summary"><div class="kpi" style="cursor:default"><div class="k">' + esc(L.reviewed) + '</div><div class="v" id="m-total"></div></div>' +
        '<div class="stack" id="m-stack"></div></div><div id="m-legend"></div>' +
        '<div class="export-bar" style="margin-top:16px"><span class="lbl">' + esc(L.reviewsBackup) + '</span><button type="button" class="toggle" data-review-export>' + esc(L.saveReviews) + '</button>' +
        '<label class="toggle file">' + esc(L.importReviews) + '<input type="file" id="m-import" accept=".json,application/json"></label>' +
        '<a class="toggle" href="#/plan" style="text-decoration:none;color:inherit">' + esc(L.navPlan) + ' →</a><a class="toggle" href="#/' + ROUTE + '?src=manual" style="text-decoration:none;color:inherit">' + esc(L.navItems) + ' →</a>' +
        '<span id="m-msg" class="mono muted" role="status"></span></div></section>';
    }
    var ids = [];
    D.areas.forEach(function (a) {
      var review = reviewItems.filter(function (m) { return m.area === a.id; });
      var entries = manualEntries.filter(function (f) { return f.area === a.id; });
      if (!review.length && !entries.length) { return; }
      html += '<section class="manual-area" id="ma-' + esc(a.id) + '"><h3><span class="code">' + esc(a.code) + '</span><a href="#/area/' + encodeURIComponent(a.id) + '" style="color:inherit;text-decoration:none">' + esc(a.title) + '</a>' +
        (review.length ? '<span class="cnt" data-cnt="' + esc(a.id) + '"></span>' : '<span class="cnt">' + esc(cnt(entries.length, 'nItems')) + '</span>') + '</h3>' +
        review.map(reviewItem).join('') +
        (entries.length ? (review.length ? '<div class="subhead">' + esc(L.manualEntries) + ' (' + entries.length + ')</div>' : '') + entries.map(function (f) { ids.push(f.id); return frow(f, false); }).join('') : '') + '</section>';
    });
    main.innerHTML = html;
    current.list = ids;
    refreshManualSummary();
    var areaParam = params && params.get('area');
    if (areaParam) { scrollTarget = 'ma-' + areaParam; }
    var input = document.getElementById('m-import');
    if (input) { input.addEventListener('change', importReviews); }
  }

  function updateReviewItem(id) {
    var el = document.getElementById('rv-' + id);
    if (!el) { return; }
    var r = reviewOf(id);
    el.className = 'review-item ' + RV_CSS[r.status];
    Array.prototype.forEach.call(el.querySelectorAll('[data-rv-status]'), function (b) { b.setAttribute('aria-checked', String(b.getAttribute('data-rv-status') === r.status)); });
    var sev = el.querySelector('[data-rv-sev]');
    sev.disabled = !rvOpen(r.status);
    sev.value = r.severity;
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
      if (rvOpen(status) && reviewOf(id).status === 'open') { change.severity = status === 'fail' ? 'high' : 'medium'; }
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

  /* takes the ratings from a saved review file or from a JSON export of the findings (field manualReview): matched by the id, the id of the
     older dashboards (area-M1) or the text of the item */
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
          var m = reviewById[entry.id] || reviewByOld[entry.id];
          if (!m || (entry.text && entry.text !== m.title)) { m = reviewItems.filter(function (x) { return entry.text && x.title === entry.text; })[0] || m; }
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
    var row = function (r) { return '<tr><td>' + esc(r[0]) + '</td><td>' + esc(r[1]) + '</td></tr>'; };
    var html = head(M.profileTitle, L.navMethod, metaRight()) +
      (steps ? '<div class="subhead" style="margin-top:0">' + esc(X.title || L.methodSteps) + '</div><div class="steps">' + steps + '</div>' : '') +
      '<div class="grid g-12" style="margin-top:10px"><div class="box scale span-6"><div class="t">' + esc(L.ratingScale) + '</div><ul>' +
      D.scale.map(function (s) {
        return '<li>' + sq(s[0]) + '<span><b>' + esc(s[1]) + '</b> — ' + esc(s[2]) + '</span></li>';
      }).join('') + '</ul></div>' +
      '<div class="box span-6"><div class="t">' + esc(L.interpretation) + '</div><ul>' + X.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>' +
      (X.identifiers.length ? '<div class="box span-12 ids"><div class="t">' + esc(L.idTable) + '</div><table class="data-table id-table"><thead><tr><th>' + esc(L.idColumn) + '</th><th>' + esc(L.idMeaning) + '</th></tr></thead><tbody>' +
        X.identifiers.map(function (r) { return '<tr><td class="mono">' + esc(r[0]) + '</td><td>' + esc(r[1]) + '</td></tr>'; }).join('') + '</tbody></table>' +
        X.identifierNotes.map(function (n) { return '<p class="id-note">' + esc(n) + '</p>'; }).join('') + '</div>' : '') +
      '<div class="box span-6"><div class="t">' + esc(L.runInfo) + '</div><table class="info-table">' + D.runInfo.map(row).join('') + '</table></div>' +
      '<div class="box span-6"><div class="t">' + esc(L.contact) + '</div><img alt="' + esc(M.company) + '" src="' + M.logo + '" style="width:130px;display:block;margin-bottom:12px">' +
      esc(M.company) + '<br>' + M.address.map(esc).join('<br>') + '<br><span class="mono">' + esc(M.phone) + '<br>' + esc(M.email) + '<br>' + esc(M.web) + '</span></div></div>';
    if (H.methodExtra) { html += H.methodExtra(); }
    if (D.notes.length) {
      html += '<div class="box"><div class="t">' + esc(L.notes) + ' (' + D.notes.length + ')</div><ul>' + D.notes.map(function (n) { return '<li>' + esc(n) + '</li>'; }).join('') + '</ul></div>';
    }
    main.innerHTML = html;
  }

  // ------------------------------------------------------------ drawer of an entry

  var lastFocus = null;
  var drawerId = null;

  function drawerTools(prev, next) {
    return '<div class="tools"><button type="button" data-nav="' + esc(prev || '') + '" aria-label="' + esc(L.prev) + '" title="' + esc(L.prev) + '"' + (prev ? '' : ' disabled') + '>↑</button>' +
      '<button type="button" data-nav="' + esc(next || '') + '" aria-label="' + esc(L.next) + '" title="' + esc(L.next) + '"' + (next ? '' : ' disabled') + '>↓</button>' +
      '<button type="button" id="dr-close" aria-label="' + esc(L.close) + '" title="' + esc(L.close) + ' (Esc)">✕</button></div>';
  }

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
    var list = current.list.indexOf(id) >= 0 ? current.list : allEntries().map(function (x) { return x.id; });
    var i = list.indexOf(id);
    var prev = list[i - 1], next = list[i + 1];
    if (f.manual) { renderManualDrawer(f, list, i, prev, next); return; }
    var otherAreas = f.areas.filter(function (a) { return a !== f.area; });
    var rated = sevChip(f.severity) + (H.drawerScore ? H.drawerScore(f) : '');
    var html = '<div class="drawer-head">' + drawerTools(prev, next) +
      '<div class="eyebrow">' + esc(f.id) + (f.profile ? ' · ' + esc(f.profile) : '') + (f.area ? ' · ' + esc(areaRef(f.area)) : '') + (i >= 0 ? ' · ' + (i + 1) + ' / ' + list.length : '') + '</div>' +
      '<h2 id="dr-title">' + esc(f.title) + '</h2><div class="facts">' + statusChip(f) +
      // severity (and CVSS) of a not assessable or not applicable entry: greyed out, "not rated"
      (UNRATED[f.status] ? '<span class="unrated"' + tip(D.unrated.label, D.unrated.tip) + '>' + rated + '<span class="unrated-txt">' + esc(D.unrated.label) + '</span></span>' : rated) +
      (H.drawerFacts ? H.drawerFacts(f) : '') +
      '</div></div><div class="drawer-body">' +
      (H.drawerBody ? H.drawerBody(f) : '<div class="k">' + esc(L.description) + '</div><p>' + esc(f.summary || '—') + '</p>');
    if (f.area || otherAreas.length) {
      html += '<div class="k">' + esc(L.area) + (otherAreas.length ? ' · ' + esc(L.alsoIn) : '') + '</div><div class="area-links">' +
        [f.area].concat(otherAreas).filter(Boolean).map(function (a) { return '<button type="button" data-area-link="' + esc(a) + '">' + esc((areaCode(a) ? areaCode(a) + ' · ' : '') + areaShort(a)) + '</button>'; }).join('') + '</div>';
    }
    showDrawer(html + '</div>');
  }

  function renderManualDrawer(f, list, i, prev, next) {
    var html = '<div class="drawer-head">' + drawerTools(prev, next) +
      '<div class="eyebrow">' + esc(f.id) + ' · ' + esc(areaRef(f.area)) + (i >= 0 ? ' · ' + (i + 1) + ' / ' + list.length : '') + '</div>' +
      '<h2 id="dr-title">' + esc(f.title) + '</h2><div class="facts">' + statusChip(f) + (isOpen(f) ? sevChip(f.severity) : '') +
      '<span class="pill">' + esc(L.manualSource) + '</span></div></div><div class="drawer-body">' +
      (reviewById[f.id] && reviewById[f.id].text ? '<div class="k">' + esc(L.reviewItem) + '</div><p>' + esc(reviewById[f.id].text) + '</p>' : '') +
      '<div class="k">' + esc(L.comment) + '</div><div class="rec">' + (f.comment ? esc(f.comment).replace(/\n/g, '<br>') : '<span class="muted">—</span>') + '</div>' +
      (f.updated ? '<div class="k">' + esc(L.lastChanged) + '</div><p class="mono">' + esc(fmtTime(f.updated)) + '</p>' : '') +
      '<div class="k">' + esc(L.area) + '</div><div class="area-links"><button type="button" data-area-link="' + esc(f.area) + '">' + esc(areaCode(f.area) + ' · ' + areaShort(f.area)) + '</button></div>' +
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
    if (t.hasAttribute('data-area-link')) {
      var link = areaById[t.getAttribute('data-area-link')];
      if (link && link.route) { location.hash = '#/' + link.route; } else { go('area/' + t.getAttribute('data-area-link')); }
      return;
    }
    if (H.drawerClick) { H.drawerClick(t, getFinding(drawerId), e); }
  });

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
      exportItems(x, scope && scope.checked && filtered ? filtered : allEntries());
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
