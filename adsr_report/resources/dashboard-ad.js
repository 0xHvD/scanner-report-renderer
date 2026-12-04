/* r-tec Security Scanner dashboard, module of the AD-Security Scanner: the attack paths, the affected objects (table, copy, export) and the details
   of a finding (risk, collection note, recommendation, remediation, references, tracking). Registered for dashboard.js, which is loaded after it. */
var ADSSDashboardModules = typeof ADSSDashboardModules !== 'undefined' ? ADSSDashboardModules : [];
ADSSDashboardModules.push(function (api) {
  'use strict';

  var D = api.D, L = api.L, M = api.M, esc = api.esc, cnt = api.cnt, num = api.num;
  var AD = D.ad || { pathCheck: false, pathCheckId: 'PC-PATH-001', attackPaths: [] };
  var PATHS = AD.attackPaths;
  var PATH_ID = AD.pathCheckId;

  /* the affected objects of a finding as shown: the table of the file (layout 3.1) or the details as one column "Object";
     more: rows that are in the findings JSON only (the dashboard embeds at most 250 per finding) */
  function objectTable(f) {
    if (f.table && f.table.rows.length) { return { columns: f.table.columns, rows: f.table.rows, more: f.table.more || 0 }; }
    return { columns: [L.objectColumn], rows: (f.details || []).map(function (d) { return [d]; }), more: f.moreDetails || 0 };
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
    api.saveFile(String(f.id).replace(/[^A-Za-z0-9._-]+/g, '_') + '-' + L.objectsFile + '.' + out.ext, out.content, out.mime);
  }
  function selectText() {
    var el = document.getElementById('dr-objs');
    if (!el) { return; }
    var range = document.createRange(); range.selectNodeContents(el);
    var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(range);
  }

  // ------------------------------------------------------------ attack paths

  function kindLabel(kind) { return L['kind' + api.cap(kind)] || L.kindPrincipal; }

  function pathRow(p) {
    var exposure = p.kind !== 'broad' && p.exposed > 0 ? ' · ' + cnt(p.exposed, 'viaMembership') : '';
    return '<div class="path"><div class="entry"><b>' + esc(p.entry) + '</b><span>' + esc(kindLabel(p.kind) + exposure) + ' · ' + esc(cnt(p.length, 'steps')) + '</span></div>' +
      '<div class="chain"><span class="node' + (p.kind === 'broad' ? ' broad' : '') + '">' + esc(p.entry) + '</span>' + p.steps.map(function (s) {
        return '<span class="rel">' + esc(s.relation) + '</span><span class="node' + (s.tier0 ? ' t0' : '') + '">' + esc(s.to) + '</span>';
      }).join('') + '</div></div>';
  }

  function viewPaths(params) {
    var main = api.main();
    var html = api.head(M.profileTitle, L.navPaths, api.metaRight()) + (L.pathsLead ? '<p class="lead">' + esc(L.pathsLead) + '</p>' : '');
    if (!AD.pathCheck) { main.innerHTML = html + (L.pathsAdvancedOnly ? '<p class="empty">' + esc(L.pathsAdvancedOnly) + '</p>' : ''); api.setList([]); return; }
    if (!PATHS.length) { main.innerHTML = html + (L.noPaths ? '<p class="empty">' + esc(L.noPaths) + '</p>' : ''); api.setList([PATH_ID]); return; }
    var kinds = [];
    PATHS.forEach(function (p) { if (kinds.indexOf(p.kind) < 0) { kinds.push(p.kind); } });
    var broad = PATHS.filter(function (p) { return p.kind === 'broad'; }).length;
    var shortest = Math.min.apply(null, PATHS.map(function (p) { return p.length; }));
    var kind = params.get('kind') || '';
    html += '<section class="panel" style="margin-bottom:18px"><div class="kpis" style="margin-top:0;border-top:0">' +
      '<div class="kpi"><div class="k">' + esc(L.paths) + '</div><div class="v crit">' + PATHS.length + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.broadPaths) + '</div><div class="v' + (broad ? ' crit' : '') + '">' + broad + '</div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.shortest) + '</div><div class="v">' + shortest + ' <span class="mono" style="font-size:13px;font-weight:400">' + esc(api.pl(shortest, 'steps')) + '</span></div></div>' +
      '<div class="kpi"><div class="k">' + esc(L.entry) + '</div><div class="v">' + kinds.length + '</div></div></div></section>' +
      '<div class="chips" style="margin-bottom:12px"><a class="chip" href="#/paths" aria-pressed="' + (!kind) + '">' + esc(L.allKinds) + ' <span class="c">' + PATHS.length + '</span></a>' +
      kinds.map(function (k) {
        var p = new URLSearchParams(); p.set('kind', k);
        return '<a class="chip" href="' + esc(api.hrefWith('paths', p)) + '" aria-pressed="' + (k === kind) + '">' + esc(kindLabel(k)) + ' <span class="c">' + PATHS.filter(function (x) { return x.kind === k; }).length + '</span></a>';
      }).join('') + '</div>' +
      '<section class="panel">' + PATHS.filter(function (p) { return !kind || p.kind === kind; }).map(pathRow).join('') + '</section>' +
      '<p style="margin-top:14px"><button type="button" class="link-btn" data-finding="' + esc(PATH_ID) + '">' + esc(PATH_ID) + ' · ' + esc((api.getFinding(PATH_ID) || {}).title || '') + ' →</button></p>';
    main.innerHTML = html;
    api.setList([PATH_ID]);
  }

  // ------------------------------------------------------------ hooks

  return {
    icons: { paths: '<circle cx="4" cy="15" r="2"/><circle cx="16" cy="5" r="2"/><path d="M5.5 13.5L9 10h2l3.5-3.5"/>' },
    nav: function () { return AD.pathCheck ? api.navItem('paths', 'paths', L.navPaths, PATHS.length, PATHS.length > 0) : ''; },
    views: { paths: viewPaths },
    titles: { paths: L.navPaths },
    planKpi: function () {
      return AD.pathCheck ? '<a class="kpi" href="#/paths"><div class="k">' + esc(L.navPaths) + '</div><div class="v' + (PATHS.length ? ' crit' : '') + '">' + PATHS.length + '</div></a>' : '';
    },
    /* the first affected objects under the summary of a finding */
    rowDetail: function (f) {
      var details = (f.details || []).slice(0, 3).map(esc).join('<br>');
      var more = (f.details || []).length + (f.moreDetails || 0) - 3;
      return '<p class="desc">' + esc(f.summary) + '</p>' + (details ? '<p class="desc mono" style="font-size:12px">' + details + (more > 0 ? '<br>… +' + more : '') + '</p>' : '');
    },
    rowFacts: function (f) { return f.affected ? '<span>' + esc(cnt(f.affected, 'nObjects')) + '</span>' : ''; },
    column: { key: 'objects', label: L.objects, cls: 'num hide-sm', cell: function (f) { return f.affected ? num(f.affected) : '–'; }, sort: function (f) { return -(f.affected || 0); } },
    hay: function (f) { return (f.category || '') + ' ' + (f.details || []).join(' '); },
    drawerScore: function (f) { return f.cvss > 0 ? '<span class="pill">CVSS ' + Number(f.cvss).toFixed(1) + '</span>' : ''; },
    drawerFacts: function (f) { return f.affected ? '<span class="pill">' + esc(cnt(f.affected, 'nObjects')) + '</span>' : ''; },
    drawerBody: function (f) {
      var passed = f.status === 'pass';
      var html = '<div class="k">' + esc(L.description) + '</div><p>' + esc(f.summary || '—') + '</p>';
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
      if (f.id === PATH_ID && PATHS.length) {
        html += '<div class="k">' + esc(L.navPaths) + ' (' + PATHS.length + ')</div>' + PATHS.slice(0, 5).map(pathRow).join('') +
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
      if (f.tracking) {
        var t = f.tracking;
        html += '<div class="k">' + esc(L.tracking) + '</div><p class="mono">' + ['status', 'owner', 'due', 'ticket'].filter(function (k) { return t[k]; }).map(function (k) { return esc(t[k]); }).join(' · ') +
          (t.note ? '<br>' + esc(t.note) : '') + '</p>';
      }
      return html;
    },
    drawerClick: function (t, f, e) {
      if (t.hasAttribute('data-obj-export')) {
        if (f) { exportObjects(t.getAttribute('data-obj-export'), f); }
        var menu = t.closest('details');
        if (menu) { menu.open = false; }
        return;
      }
      if (t.id === 'dr-copy') {
        var o = f ? objectTable(f) : null;
        // a table is copied with tabs between the cells, so that it can be pasted into a spreadsheet
        var text = o && f.table && f.table.rows.length
          ? [o.columns].concat(o.rows).map(function (r) { return r.join('\t'); }).join('\n')
          : document.getElementById('dr-objs').textContent;
        var done = function () { t.textContent = L.copied; setTimeout(function () { t.textContent = L.copy; }, 1400); };
        if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done, function () { selectText(); }); } else { selectText(); }
        return;
      }
      if (t.tagName === 'A' && t.getAttribute('href') === '#/paths') { e.preventDefault(); api.go('paths'); }
    }
  };
});
