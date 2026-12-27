/* r-tec Security Scanner dashboard, module of the Baseline-Security Scanner: how the settings are implemented (Group Policy, local policy,
   MDM ...), the details of a setting (expected and actual value, source, explanation), the work packages as cards and the export of the settings
   as a table, and one page per application checked next to the baseline of the system (Microsoft Office, Google Chrome ...). Registered for dashboard.js, which is loaded after it. */
var ADSSDashboardModules = typeof ADSSDashboardModules !== 'undefined' ? ADSSDashboardModules : [];
ADSSDashboardModules.push(function (api) {
  'use strict';

  var D = api.D, L = api.L, M = api.M, esc = api.esc, tip = api.tip, sq = api.sq, cnt = api.cnt;
  var B = D.baseline || { impl: { enabled: false, items: [], policy: null, gpos: [], hints: [] }, collectors: [] };
  var IMPL = B.impl;
  var HAS_IMPL = IMPL.enabled;
  var kindInfo = {};
  IMPL.items.forEach(function (k) { kindInfo[k.kind] = k; });
  var itemById = {};
  D.items.forEach(function (f) { itemById[f.id] = f; });

  function badge(kind) {
    var k = kindInfo[kind] || kindInfo.Unknown || { css: 'uk', label: kind, text: '' };
    return '<span class="impl ' + k.css + '"' + tip(k.label, k.text) + '>' + esc(k.label) + '</span>';
  }
  function implLine(impl) {
    if (!impl) { return ''; }
    var by = impl.layer ? '<span>' + esc(impl.layer.name) + '</span>' : impl.overridden.length ? '<span>' + esc(impl.overridden[0].layer.name) + ' → ' + esc(impl.overridden[0].value) + '</span>' : '';
    return '<div class="impl-line">' + badge(impl.kind) + by + (impl.confidence !== 'confirmed' ? '<span class="inf">' + esc(impl.confLabel) + '</span>' : '') + '</div>';
  }
  function values(f) {
    return '<div class="sub-line">' + esc(L.expected) + ': <b>' + esc(f.expected) + '</b> · ' + esc(L.actual) + ': <b>' + esc(f.actual || '–') + '</b></div>';
  }
  function matchesGpo(f, name) {
    if (!f.impl) { return false; }
    if (f.impl.layer && f.impl.layer.name === name) { return true; }
    return f.impl.overridden.some(function (o) { return o.layer && o.layer.name === name; });
  }
  var total = IMPL.items.reduce(function (n, k) { return n + k.n; }, 0) || 1;
  function implStackBar() {
    return '<div class="stack" style="height:22px">' + IMPL.items.filter(function (k) { return k.n > 0; }).map(function (k) {
      return '<i class="' + k.css + '" style="width:' + (100 * k.n / total).toFixed(2) + '%"' + tip(k.label, cnt(k.n, 'nItems')) + '></i>';
    }).join('') + '</div>';
  }

  // ------------------------------------------------------------ views: implementation

  function viewImpl() {
    var main = api.main();
    var pol = IMPL.policy;
    var html = api.head(M.profileTitle, L.implTitle, api.metaRight()) + (L.implLead ? '<p class="lead">' + esc(L.implLead) + '</p>' : '') + '<div class="grid g-12">' +
      '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.implSplit) + '</h3><div class="sub">' + esc(L.implSplitSub) + '</div></div></div>' + implStackBar() +
      '<table class="data-table" style="margin-top:14px"><thead><tr><th>' + esc(L.kind) + '</th><th class="num">' + esc(L.count) + '</th><th class="num">' + esc(L.share) + '</th><th>' + esc(L.meaning) + '</th></tr></thead><tbody>' +
      IMPL.items.filter(function (k) { return k.n > 0; }).map(function (k) {
        return '<tr class="click" tabindex="0" data-href="' + esc(api.itemsHref({ impl: k.kind })) + '"><td>' + badge(k.kind) + '</td><td class="num">' + k.n + '</td><td class="num">' + Math.round(100 * k.n / total) + ' %</td><td>' + esc(k.text) + '</td></tr>';
      }).join('') + '</tbody></table></section>';
    if (pol) {
      var row = function (k, v) { return '<tr><td>' + esc(k) + '</td><td>' + esc(v) + '</td></tr>'; };
      html += '<section class="panel span-6"><div class="panel-head"><div><h3>' + esc(L.sources) + '</h3></div></div><table class="info-table">' +
        row(L.domainMember, pol.domainJoined ? L.yes : L.no) + row(L.appliedGposShort, String(pol.gpos.length)) +
        row(L.localGpo, pol.localGpo ? L.present + ' (' + pol.localGpoSettings + ')' : L.none) + row(L.securityPolicy, pol.securityPolicy) +
        row(L.mdm, pol.mdm ? L.enrolled + (pol.mdmProvider ? ' (' + pol.mdmProvider + ')' : '') : L.notEnrolled) + row(L.complete, pol.complete && pol.readable ? L.yes : L.no) + '</table>' +
        // the note on incomplete sources is the text of the scanner (limitation policySourcesIncomplete)
        ((!pol.readable || !pol.complete) && (pol.incompleteNote || pol.problem) ? '<div class="alert-box">' + esc([pol.incompleteNote, pol.problem].filter(Boolean).join(' ')) + '</div>' : '') + '</section>' +
        '<section class="panel span-6"><div class="panel-head"><div><h3>' + esc(L.appliedGpos) + '</h3></div></div>' + (pol.gpos.length ? '<table class="data-table"><thead><tr><th>#</th><th>' + esc(L.name) + '</th><th>' + esc(L.linkedTo) +
        '</th><th class="num">' + esc(L.count) + '</th></tr></thead><tbody>' + pol.gpos.map(function (g) {
          return '<tr class="click" tabindex="0" data-href="' + esc(api.itemsHref({ gpo: g.name })) + '"><td class="num">' + g.precedence + '</td><td>' + esc(g.name) + '</td><td class="id" style="white-space:normal">' + esc(g.link || '–') + '</td><td class="num">' + g.settings + '</td></tr>';
        }).join('') + '</tbody></table>' : '<p class="empty">' + esc(L.noGpos) + '</p>') + '</section>';
    }
    html += '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(L.matrix) + '</h3></div></div><table class="data-table mini-matrix"><thead><tr><th>' + esc(L.area) + '</th>' +
      IMPL.items.map(function (k) { return '<th class="num">' + esc(k.label) + '</th>'; }).join('') + '</tr></thead><tbody>' + D.areas.map(function (a) {
        return '<tr class="click" tabindex="0" data-href="' + esc(api.itemsHref({ area: a.id })) + '"><td>' + esc(a.title) + '</td>' + IMPL.items.map(function (k) { return '<td class="num">' + (a.impl && a.impl[k.kind] != null ? a.impl[k.kind] : '') + '</td>'; }).join('') + '</tr>';
      }).join('') + '</tbody></table></section></div>';
    if (IMPL.hints.length) { html += '<div class="subhead">' + esc(L.hints) + '</div>' + IMPL.hints.map(function (h) { return '<p class="hint">' + esc(h.text) + '</p>'; }).join(''); }
    main.innerHTML = html;
    api.setList([]);
  }

  // ------------------------------------------------------------ views: the applications (Microsoft Office, ...)

  /* An application checked next to the baseline of the system: the installation, the rating of its baseline, the result per area of the
     benchmark (for Office per product) and the settings grouped by area and section. A row opens its details in
     the drawer, like a setting of the system. Each application has its own route (app.route: office, app-google-chrome ...). */
  var APPS = B.applications || [];
  function officeBar(pct) {
    return pct == null ? '<span class="sub-line">–</span>' : '<div class="o-bar"><i style="width:' + pct + '%"></i></div><span class="o-pct">' + pct + ' %</span>';
  }
  function viewApp(app, params) {
    var main = api.main();
    var area = params.get('area') || '';
    var open = params.get('open') === '1';
    var shown = [];
    var row = function (k, v) { return '<tr><td>' + esc(k) + '</td><td>' + esc(v) + '</td></tr>'; };
    var html = api.head(M.profileTitle, app.title, api.metaRight()) + '<p class="lead">' + esc(app.text) + '</p><div class="grid g-12">' +
      '<section class="panel span-5"><div class="panel-head"><div><h3>' + esc(L.officeInstallation) + '</h3></div></div><table class="info-table">' +
      app.facts.map(function (f) { return row(f[0], f[1]); }).join('') + '</table></section>';
    var p = app.posture;
    if (p) {
      var kpi = function (k, v, crit) { return '<div class="kpi" style="cursor:default"><div class="k">' + esc(k) + '</div><div class="v' + (crit ? ' crit' : '') + '">' + esc(v == null ? '–' : String(v)) + '</div></div>'; };
      html += '<section class="panel span-7"><div class="panel-head"><div><h3>' + esc(L.officeRating) + '</h3><div class="sub">' + esc(L.officeRatingSub) + '</div></div></div>' +
        '<div class="kpis" style="margin-top:0;border-top:0;grid-template-columns:repeat(3,1fr)">' + kpi(L.overallIndex, p.index) + kpi(L.grade, p.grade) + kpi(L.checks, p.total) +
        kpi(api.SL.pass, p.pass) + kpi(api.SL.fail, p.fail, p.fail > 0) + kpi(api.SL.notAssessable, p.notAssessable) + '</div></section>' +
        '<section class="panel span-12"><div class="panel-head"><div><h3>' + esc(app.areasTitle) + '</h3><div class="sub">' + esc(L.officeProductsSub) + '</div></div></div>' +
        '<table class="data-table"><thead><tr><th>' + esc(app.areaLabel) + '</th><th>' + esc(L.areaScore) + '</th><th class="num">' + esc(L.checks) + '</th><th class="num">' + esc(api.SL.pass) +
        '</th><th class="num">' + esc(api.SL.fail) + '</th><th class="num">' + esc(api.SL.notAssessable) + '</th></tr></thead><tbody>' + app.areas.map(function (a) {
          return '<tr class="click" tabindex="0" data-href="#/' + app.route + '?area=' + encodeURIComponent(a.id) + '"><td>' + sq(a.status, true) + ' ' + esc(a.title) + '</td><td><div class="o-cell">' + officeBar(a.index) +
            '</div></td><td class="num">' + a.total + '</td><td class="num">' + a.pass + '</td><td class="num">' + a.fail + '</td><td class="num">' + a.notAssessable + '</td></tr>';
        }).join('') + '</tbody></table></section>';
    }
    html += '</div>';
    if (app.items.length) {
      var filterHref = function (a, o) { var q = []; if (a) { q.push('area=' + encodeURIComponent(a)); } if (o) { q.push('open=1'); } return '#/' + app.route + (q.length ? '?' + q.join('&') : ''); };
      html += '<div class="subhead">' + esc(L.officeSettings) + '</div><div class="o-filters"><select id="o-area" aria-label="' + esc(app.areaLabel) + '"><option value="">' + esc(app.allAreas) + '</option>' +
        app.areas.map(function (a) { return '<option value="' + esc(a.id) + '"' + (a.id === area ? ' selected' : '') + '>' + esc(a.title) + '</option>'; }).join('') + '</select>' +
        '<button type="button" class="chip" id="o-open" aria-pressed="' + open + '">' + esc(L.officeOpenOnly) + '</button></div>';
      app.areas.filter(function (a) { return !area || a.id === area; }).forEach(function (a) {
        var list = app.items.filter(function (f) { return f.area === a.id && (!open || f.status === 'fail'); });
        if (!list.length) { return; }
        shown = shown.concat(list.map(function (f) { return f.id; }));
        html += '<section class="panel o-group"><div class="panel-head"><div><h3>' + esc(a.title) + '</h3><div class="sub">' + esc(cnt(list.length, 'nItems')) + '</div></div></div>' +
          list.map(function (f) {
            return '<button type="button" class="o-item" data-finding="' + esc(f.id) + '">' + sq(f.status, true) + '<span class="id">' + esc(f.id) + '</span><span class="t">' + esc(f.title) +
              (f.section ? '<span class="s">' + esc(f.section) + '</span>' : '') + '</span>' + values(f) + '</button>';
          }).join('') + '</section>';
      });
      main.innerHTML = html;
      var sel = document.getElementById('o-area');
      sel.addEventListener('change', function () { location.hash = filterHref(sel.value, open); });
      document.getElementById('o-open').addEventListener('click', function () { location.hash = filterHref(area, !open); });
    } else {
      main.innerHTML = html;
    }
    api.setList(shown);
  }

  // ------------------------------------------------------------ hooks

  /* the entries and areas of the applications for the list of all settings; the id of an area names the application, so it is never one of the system */
  var checked = APPS.filter(function (app) { return app.items.length; });
  function flat(list) { return [].concat.apply([], list); }

  var hooks = {
    baselines: checked.length ? [{ id: 'system', title: L.navSystem }].concat(checked.map(function (app) { return { id: app.id, title: app.title }; })) : null,
    moreItems: checked.length ? flat(checked.map(function (app) {
      return app.items.map(function (f) { return Object.assign({}, f, { base: app.id, area: app.id + '/' + f.area, areas: [app.id + '/' + f.area] }); });
    })) : null,
    moreAreas: flat(checked.map(function (app) {
      return app.areas.map(function (a) {
        var name = a.title === app.title ? a.title : app.title + ': ' + a.title;
        return { id: app.id + '/' + a.id, code: '', title: name, short: name, route: app.route + '?area=' + encodeURIComponent(a.id) };
      });
    })),
    icons: { office: '<rect x="3" y="3" width="14" height="14"/><path d="M3 8h14M8 8v9"/>', app: '<circle cx="10" cy="10" r="7"/><path d="M3 10h14M10 3c2.5 2.2 2.5 11.8 0 14M10 3c-2.5 2.2-2.5 11.8 0 14"/>', impl: '<circle cx="5" cy="5" r="2"/><circle cx="15" cy="5" r="2"/><circle cx="10" cy="15" r="2"/><path d="M6.5 6.5L9 13M13.5 6.5L11 13M7 5h6"/>' },
    /* the system and every application checked next to it, each with the list of its areas */
    navAreas: function () {
      return api.navGroup('areas', 'areas', L.navSystem, api.countOpen(api.allFindings()), api.areaRows()) + APPS.map(function (app) {
        if (!app.areas.length) { return api.navItem(app.route, app.icon, app.title); }
        return api.navGroup(app.route, app.icon, app.title, api.countOpen(app.items), app.areas.map(function (a) { return api.navRow(app.route + '?area=', a, '', a.title); }).join(''));
      }).join('');
    },
    nav: function () { return HAS_IMPL ? api.navItem('impl', 'impl', L.navImpl) : ''; },
    views: (function () {
      var v = {};
      if (HAS_IMPL) { v.impl = viewImpl; }
      APPS.forEach(function (app) { v[app.route] = function (params) { viewApp(app, params); }; });
      return v;
    })(),
    titles: (function () { var t = { impl: L.navImpl, areas: L.navSystem }; APPS.forEach(function (app) { t[app.route] = app.title; }); return t; })(),
    /* the implementation in place of the action plan panel of the overview */
    overviewPanels: function (panels) {
      if (!HAS_IMPL) { return panels; }
      return ['<section class="panel span-4"><div class="panel-head"><div><h3>' + esc(L.implSplit) + '</h3><div class="sub">' + esc(L.implSplitSub) + '</div></div><a class="link-btn" href="#/impl">' + esc(L.showAll) + ' →</a></div>' +
        implStackBar() + '<table class="data-table" style="margin-top:12px">' + IMPL.items.filter(function (k) { return k.n > 0; }).map(function (k) {
          return '<tr class="click" tabindex="0" data-href="' + esc(api.itemsHref({ impl: k.kind })) + '"><td>' + badge(k.kind) + '</td><td class="num">' + k.n + '</td><td class="num">' + Math.round(100 * k.n / total) + ' %</td></tr>';
        }).join('') + '</table></section>', panels[0], panels[1]];
    },
    tableSub: function (f) { return values(f); },
    rowDetail: function (f) { return values(f) + implLine(f.impl); },
    compactTag: function (f) { return '<span>' + (f.impl ? badge(f.impl.kind) : api.statusChip(f)) + '</span>'; },
    column: HAS_IMPL ? {
      key: 'impl', label: L.implementation, cls: 'hide-sm',
      cell: function (f) { return f.impl ? badge(f.impl.kind) + (f.impl.layer ? '<div class="s">' + esc(f.impl.layer.name) + '</div>' : '') : ''; },
      sort: function (f) { return f.impl ? f.impl.label : ''; }
    } : null,
    hay: function (f) { return f.cisId + ' ' + f.expected + ' ' + f.actual + ' ' + api.areaShort(f.area) + ' ' + (f.impl && f.impl.layer ? f.impl.layer.name : ''); },
    /* the filters of the list: kind of implementation (chips) and Group Policy object */
    filters: HAS_IMPL ? {
      read: function (state, params) {
        state.impl = (params.get('impl') || '').split(',').filter(function (k) { return kindInfo[k]; });
        state.gpo = params.get('gpo') || '';
      },
      selects: function (state) {
        return IMPL.gpos.length ? '<select id="f-gpo" aria-label="' + esc(L.gpo) + '"><option value="">' + esc(L.allGpos) + '</option>' + IMPL.gpos.map(function (g) {
          return '<option value="' + esc(g) + '"' + (g === state.gpo ? ' selected' : '') + '>' + esc(g) + '</option>';
        }).join('') + '</select>' : '';
      },
      chips: function (state, everything) {
        return '<div class="chips" style="margin-bottom:14px">' + IMPL.items.map(function (k) {
          var n = everything.filter(function (f) { return f.impl && f.impl.kind === k.kind; }).length;
          return '<button type="button" class="chip" data-impl="' + k.kind + '" aria-pressed="' + (state.impl.indexOf(k.kind) >= 0) + '">' + esc(k.label) + ' <span class="c">' + n + '</span></button>';
        }).join('') + '</div>';
      },
      match: function (f, state) {
        if (state.impl.length && !(f.impl && state.impl.indexOf(f.impl.kind) >= 0)) { return false; }
        if (state.gpo && !matchesGpo(f, state.gpo)) { return false; }
        return true;
      },
      write: function (state, p) {
        if (state.impl.length) { p.set('impl', state.impl.join(',')); }
        if (state.gpo) { p.set('gpo', state.gpo); }
      },
      reset: function (state) {
        state.impl = []; state.gpo = '';
        var el = document.getElementById('f-gpo');
        if (el) { el.value = ''; }
      },
      bind: function (state, update, toggle) {
        var main = api.main();
        var el = document.getElementById('f-gpo');
        if (el) { el.addEventListener('change', function (e) { state.gpo = e.target.value; update(true); }); }
        Array.prototype.forEach.call(main.querySelectorAll('.chip[data-impl]'), function (chip) { chip.addEventListener('click', function () { toggle(state.impl, chip.getAttribute('data-impl'), chip); }); });
      }
    } : null,
    /* the export of the settings: one table with the columns of the settings */
    exportItems: function (format, list) {
      var columns = [L.idCol, L.cisCol, L.area, L.title, L.status, L.severity, L.expected, L.actual, L.implementation, L.gpoCol, L.confidence, L.recCol];
      var rows = list.filter(function (f) { return !f.manual; }).map(function (f) {
        return [f.id, f.cisId, api.areaShort(f.area), f.title, f.label, api.UNRATED[f.status] ? '' : api.sevLabel(f.severity), f.expected, f.actual, f.impl ? f.impl.label : '',
          f.impl && f.impl.layer ? f.impl.layer.name : '', f.impl ? f.impl.confLabel : '', f.recommendation];
      });
      var out = ADSSExport.buildTable(format, { meta: M, labels: L, exportedAt: new Date().toISOString() }, { id: M.baselineId, title: M.baseline, columns: columns, rows: rows, omitted: 0 });
      api.saveFile(api.fileBase() + '-' + L.itemsFile + '.' + out.ext, out.content, out.mime);
    },
    /* a work package as a card: kind, counts by severity, the Group Policy object, the course of the score and the first 15 settings */
    packageView: function (p) {
      var items = p.items.slice(0, 15).map(function (id) { return itemById[id]; }).filter(Boolean);
      var courseLine = p.scoreBefore != null && p.scoreAfter != null ? '<div class="course">' + esc(L.scoreAfter) + ' ' + p.scoreBefore + ' → <b>' + p.scoreAfter + '</b></div>' : '';
      var href = api.itemsHref({ pkg: p.id });
      return '<section class="pkg-card"><div class="pkg-card-head"><span class="no">' + esc(p.no) + '</span><span><h3>' + esc(p.title) + '</h3><div class="goal">' + esc(p.goal) + '</div>' +
        (p.gpo && p.gpo.link ? '<div class="link">' + esc(p.gpo.link) + '</div>' : '') + courseLine + '</span><span class="cnt">' + (p.css ? '<span class="impl ' + p.css + '">' + esc(p.kindLabel) + '</span><br>' : '') +
        esc(cnt(p.items.length, 'nItems')) + '<br>' + p.high + ' ' + esc(L.sevHigh.toLowerCase()) + ' · ' + p.medium + ' ' + esc(L.sevMedium.toLowerCase()) + ' · ' + p.low + ' ' + esc(L.sevLow.toLowerCase()) + '</span></div>' +
        '<table class="data-table"><tbody>' + items.map(function (r) {
          return '<tr class="click" tabindex="0" data-finding="' + esc(r.id) + '"><td>' + sq(r.status, true) + '</td><td class="id">' + esc(r.id) + '</td><td>' + esc(r.title) + '</td><td class="id" style="white-space:normal">' +
            esc(L.expected) + ': ' + esc(r.expected) + ' · ' + esc(L.actual) + ': ' + esc(r.actual) + '</td></tr>';
        }).join('') + '</tbody></table><p style="margin-top:8px"><a class="link-btn" href="' + esc(href) + '">' + esc(L.openInList) + (p.items.length > 15 ? ' (' + p.items.length + ')' : '') + ' →</a></p></section>';
    },
    drawerFacts: function (f) { return f.impl ? badge(f.impl.kind) : ''; },
    drawerBody: function (f) {
      var impl = f.impl;
      var html = '<div class="k">' + esc(L.expected) + ' / ' + esc(L.actual) + '</div><dl class="vals"><dt>' + esc(L.expected) + '</dt><dd>' + esc(f.expected) + '</dd><dt>' + esc(L.actual) + '</dt><dd>' + esc(f.actual || '–') + '</dd></dl>';
      if (f.recommendation) { html += '<div class="k">' + esc(L.recommendation) + '</div><div class="rec md"><p>' + esc(f.recommendation) + '</p></div>'; }
      if (impl) {
        html += '<div class="k">' + esc(L.implDetails) + '</div>' + implLine(impl) + (impl.basisText ? '<p style="margin-top:8px">' + esc(impl.basisText) + '</p>' : '');
        if (impl.layer) {
          html += '<dl class="vals"><dt>' + esc(L.gpo) + '</dt><dd>' + esc(impl.layer.name) + '</dd>' + (impl.layer.link ? '<dt>' + esc(L.linkedTo) + '</dt><dd>' + esc(impl.layer.link) + '</dd>' : '') +
            (impl.layer.precedence != null ? '<dt>' + esc(L.precedence) + '</dt><dd>' + impl.layer.precedence + '</dd>' : '') + '</dl>';
        }
        impl.overridden.forEach(function (o) { html += '<p class="sub-line">' + esc(L.overridden) + ': <b>' + esc(o.layer.name) + '</b> → ' + esc(o.value) + '</p>'; });
        if (impl.note) { html += '<p class="sub-line">' + esc(impl.note) + '</p>'; }
      }
      if (f.source) {
        html += '<div class="k">' + esc(L.source) + '</div><div class="src-line">' + esc([f.source.collector, f.source.path, f.source.name, f.source.type].filter(Boolean).join(' · ')) + '</div>' +
          (f.source.note && f.source.note !== f.settingNote ? '<p class="sub-line">' + esc(f.source.note) + '</p>' : '');
      }
      if (f.settingNote) { html += '<div class="k">' + esc(L.note) + '</div><p>' + esc(f.settingNote) + '</p>'; }
      if (f.explanation) {
        [['description', L.description], ['why', L.why], ['impact', L.impact]].forEach(function (x) { if (f.explanation[x[0]]) { html += '<div class="k">' + esc(x[1]) + '</div><p>' + esc(f.explanation[x[0]]) + '</p>'; } });
      }
      if (f.controls.length) { html += '<div class="k">' + esc(L.controls) + '</div><div class="refs">' + esc(f.controls.join(', ')) + '</div>'; }
      return html;
    },
    methodExtra: function () {
      if (!B.collectors.length) { return ''; }
      return '<div class="box"><div class="t">' + esc(L.collectors) + '</div><table class="data-table"><thead><tr><th>' + esc(L.collector) + '</th><th class="num">' + esc(L.read) + '</th><th class="num">' + esc(L.notFound) + '</th><th class="num">' + esc(L.failed) + '</th></tr></thead><tbody>' +
        B.collectors.map(function (c) { return '<tr><td>' + esc(c.collector) + '</td><td class="num">' + c.read + '</td><td class="num">' + c.notFound + '</td><td class="num">' + c.failed + '</td></tr>'; }).join('') + '</tbody></table></div>';
    }
  };
  // a hook without a value is not set: the common script keeps its own way
  Object.keys(hooks).forEach(function (k) { if (hooks[k] == null) { delete hooks[k]; } });
  return hooks;
});
