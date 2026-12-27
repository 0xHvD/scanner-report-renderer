/* AD-Security Scanner dashboard: export of the findings and of one table of affected objects as CSV, JSON, XLSX, Markdown and XML.
   Pure functions, no DOM access. */
var ADSSExport = (function () {
  'use strict';

  var FORMATS = {
    csv: { ext: 'csv', mime: 'text/csv;charset=utf-8' },
    json: { ext: 'json', mime: 'application/json;charset=utf-8' },
    xlsx: { ext: 'xlsx', mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet' },
    md: { ext: 'md', mime: 'text/markdown;charset=utf-8' },
    xml: { ext: 'xml', mime: 'application/xml;charset=utf-8' }
  };

  // ------------------------------------------------------------ rows

  /*
   * ctx: { meta, posture, labels, areas, packageOf(id) -> "1.3 Title" | "", exportedAt (ISO) }
   * finding: the dashboard finding (automated) or the finding built from a manual review item (manual: true).
   */
  function columns(L) {
    return [
      { key: 'id', label: 'ID', width: 14 },
      { key: 'source', label: L.source, width: 14 },
      { key: 'area', label: L.area, width: 8 },
      { key: 'areaTitle', label: L.area + ' – ' + L.title, width: 30 },
      { key: 'status', label: L.status, width: 18 },
      { key: 'severity', label: L.severity, width: 11 },
      { key: 'cvss', label: 'CVSS', width: 7, number: true },
      { key: 'title', label: L.title, width: 48 },
      { key: 'summary', label: L.description, width: 60 },
      { key: 'affected', label: L.affectedObjects, width: 10, number: true },
      { key: 'remediation', label: L.recommendation, width: 60 },
      { key: 'comment', label: L.comment, width: 50 },
      { key: 'package', label: L.package, width: 36 },
      { key: 'references', label: L.references, width: 40 },
      { key: 'mitre', label: 'MITRE ATT&CK', width: 18 },
      { key: 'objects', label: L.objectsList, width: 60 }
    ];
  }

  function statusLabel(L, f) { return f.manual && f.status === 'na' ? L.reviewNa : L[f.status] || f.status; }
  function sevLabel(L, s) { return L['sev' + s.charAt(0).toUpperCase() + s.slice(1)] || s; }
  function areaTitle(ctx, id) { for (var i = 0; i < ctx.areas.length; i++) { if (ctx.areas[i].id === id) { return ctx.areas[i].title; } } return ''; }
  function isRated(f) { return f.status === 'fail' || f.status === 'warn' || f.status === 'acc'; }
  /* partly assessed, not assessable and not applicable: severity and CVSS are not rated and not exported */
  function cvssOf(f) { return f.cvss > 0 && f.status !== 'partial' && f.status !== 'na' && f.status !== 'nr' ? Number(f.cvss) : null; }

  function row(ctx, f) {
    var L = ctx.labels;
    return {
      id: f.id,
      source: f.manual ? L.manualSource : L.automatedSource,
      area: f.area,
      areaTitle: areaTitle(ctx, f.area),
      status: statusLabel(L, f),
      severity: isRated(f) ? sevLabel(L, f.severity) : '',
      cvss: cvssOf(f) == null ? '' : cvssOf(f),
      title: f.title,
      summary: f.manual ? '' : f.summary,
      affected: f.affected || '',
      remediation: f.manual ? '' : (isRated(f) ? f.remediation : ''),
      comment: f.comment || '',
      package: f.manual ? '' : ctx.packageOf(f.id),
      references: (f.references || []).join(' | '),
      mitre: (f.mitre || []).join(', '),
      objects: (f.details || []).join('\n') + (f.moreDetails > 0 ? '\n… +' + f.moreDetails : '')
    };
  }

  // ------------------------------------------------------------ CSV

  /* cells that start with = + - @ (or a control) are prefixed with ' so that a spreadsheet never runs them as a formula */
  function csvCell(value) {
    var s = value == null ? '' : String(value);
    if (/^[=+\-@\t\r]/.test(s)) { s = "'" + s; }
    return '"' + s.replace(/"/g, '""') + '"';
  }

  function csv(ctx, findings) {
    var cols = columns(ctx.labels);
    var sep = ctx.meta.language === 'de' ? ';' : ',';
    var lines = [cols.map(function (c) { return csvCell(c.label); }).join(sep)];
    findings.forEach(function (f) {
      var r = row(ctx, f);
      lines.push(cols.map(function (c) {
        var v = r[c.key];
        if (c.number && typeof v === 'number' && ctx.meta.language === 'de') { v = String(v).replace('.', ','); }
        return csvCell(v);
      }).join(sep));
    });
    return '﻿' + lines.join('\r\n') + '\r\n';
  }

  // ------------------------------------------------------------ JSON

  function json(ctx, findings, reviews) {
    var m = ctx.meta;
    return JSON.stringify({
      schema: 'ad-security-scanner/dashboard-export/1',
      product: m.product,
      tool: m.tool,
      version: m.toolVersion,
      profile: m.profile.toLowerCase(),
      customer: m.customer,
      domain: m.domain,
      assessed: m.date,
      exportedAt: ctx.exportedAt,
      posture: { index: ctx.posture.index, grade: ctx.posture.grade },
      findings: findings.map(function (f) {
        return {
          id: f.id,
          source: f.manual ? 'manual' : 'automated',
          area: f.area,
          areas: f.areas,
          status: f.status,
          severity: isRated(f) ? f.severity : null,
          cvss: cvssOf(f),
          title: f.title,
          summary: f.manual ? null : f.summary,
          affected: f.affected || 0,
          objects: f.details || [],
          moreObjects: f.moreDetails || 0,
          remediation: f.manual ? null : f.remediation,
          comment: f.comment || null,
          package: f.manual ? null : (ctx.packageOf(f.id) || null),
          references: f.references || [],
          mitre: f.mitre || [],
          updated: f.updated || null
        };
      }),
      manualReview: reviews
    }, null, 2);
  }

  // ------------------------------------------------------------ Markdown

  function mdCell(value) { return String(value == null ? '' : value).replace(/\\/g, '\\\\').replace(/\|/g, '\\|').replace(/\r?\n/g, '<br>'); }
  function mdText(value) { return String(value == null ? '' : value).replace(/([\\`*_[\]<>])/g, '\\$1'); }

  function md(ctx, findings) {
    var L = ctx.labels, m = ctx.meta;
    var out = [];
    out.push('# ' + mdText(m.profileTitle) + ' – ' + mdText(L.findings));
    out.push('');
    out.push('| | |');
    out.push('| --- | --- |');
    out.push('| ' + mdCell(L.customer) + ' | ' + mdCell(m.customer) + ' |');
    out.push('| ' + mdCell(L.domain) + ' | ' + mdCell(m.domain) + ' |');
    out.push('| ' + mdCell(L.date) + ' | ' + mdCell(m.date) + ' |');
    out.push('| ' + mdCell(L.overallIndex) + ' | ' + mdCell((ctx.posture.index == null ? '–' : ctx.posture.index) + ' / 100 (' + ctx.posture.grade + ')') + ' |');
    out.push('| ' + mdCell(L.findings) + ' | ' + findings.length + ' |');
    out.push('');
    out.push('## ' + mdText(L.overview));
    out.push('');
    out.push('| ID | ' + [L.status, L.severity, L.area, L.title, L.objects].map(mdCell).join(' | ') + ' |');
    out.push('| --- | --- | --- | --- | --- | ---: |');
    findings.forEach(function (f) {
      var r = row(ctx, f);
      out.push('| ' + [r.id, r.status, r.severity, r.area, r.title + (f.manual ? ' (' + L.manualSource + ')' : ''), r.affected].map(mdTableCell).join(' | ') + ' |');
    });
    out.push('');
    out.push('## ' + mdText(L.details));
    findings.forEach(function (f) {
      var r = row(ctx, f);
      out.push('');
      out.push('### ' + mdText(r.id + ' – ' + r.title));
      out.push('');
      out.push('- **' + mdText(L.status) + ':** ' + mdText(r.status) + (r.severity ? ' · **' + mdText(L.severity) + ':** ' + mdText(r.severity) : '') + (r.cvss !== '' ? ' · **CVSS:** ' + r.cvss : ''));
      out.push('- **' + mdText(L.area) + ':** ' + mdText(r.area + ' ' + r.areaTitle) + ' · **' + mdText(L.source) + ':** ' + mdText(r.source));
      if (r.package) { out.push('- **' + mdText(L.package) + ':** ' + mdText(r.package)); }
      if (r.summary) { out.push(''); out.push(mdText(r.summary)); }
      if (f.details && f.details.length) {
        out.push('');
        out.push('**' + mdText(L.affectedObjects) + ' (' + (f.details.length + (f.moreDetails || 0)) + '):**');
        out.push('');
        f.details.forEach(function (d) { out.push('- `' + String(d).replace(/`/g, "'") + '`'); });
        if (f.moreDetails > 0) { out.push('- … +' + f.moreDetails); }
      }
      if (r.remediation) { out.push(''); out.push('**' + mdText(L.recommendation) + ':** ' + mdText(r.remediation)); }
      if (r.comment) { out.push(''); out.push('> **' + mdText(L.comment) + ':** ' + mdText(r.comment).replace(/\r?\n/g, '\n> ')); }
      if (r.references) { out.push(''); out.push('**' + mdText(L.references) + ':** ' + mdText(r.references)); }
      if (r.mitre) { out.push(''); out.push('**MITRE ATT&CK:** ' + mdText(r.mitre)); }
    });
    out.push('');
    out.push('---');
    out.push('*' + mdText([m.product, m.version].filter(Boolean).join(' · ') + ' · ' + L.exportedAt + ' ' + ctx.exportedAt + ' · ' + L.confidential) + '*');
    return out.join('\n') + '\n';
  }

  // ------------------------------------------------------------ XML

  function xmlEsc(value) {
    return String(value == null ? '' : value)
      .replace(/[^\u0009\u000A\u000D -퟿-�\uD800-􏰀-\uDFFF]/g, '')
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&apos;');
  }

  function el(name, value, indent) { return value == null || value === '' ? '' : indent + '<' + name + '>' + xmlEsc(value) + '</' + name + '>\n'; }

  function xml(ctx, findings) {
    var m = ctx.meta;
    var s = '<?xml version="1.0" encoding="UTF-8"?>\n';
    s += '<adSecurityAssessment xmlns="urn:r-tec:ad-security-scanner:export:1" product="' + xmlEsc(m.product) + '" tool="' + xmlEsc(m.tool) + '" version="' + xmlEsc(m.toolVersion) + '" profile="' + xmlEsc(m.profile.toLowerCase()) +
      '" customer="' + xmlEsc(m.customer) + '" domain="' + xmlEsc(m.domain) + '" assessed="' + xmlEsc(m.date) + '" exportedAt="' + xmlEsc(ctx.exportedAt) + '"' +
      (ctx.posture.index == null ? '' : ' index="' + ctx.posture.index + '"') + ' grade="' + xmlEsc(ctx.posture.grade) + '">\n';
    s += '  <findings count="' + findings.length + '">\n';
    findings.forEach(function (f) {
      s += '    <finding id="' + xmlEsc(f.id) + '" source="' + (f.manual ? 'manual' : 'automated') + '" area="' + xmlEsc(f.area) + '" status="' + xmlEsc(f.status) + '"' +
        (isRated(f) ? ' severity="' + xmlEsc(f.severity) + '"' : '') + (cvssOf(f) != null ? ' cvss="' + cvssOf(f) + '"' : '') + '>\n';
      s += el('title', f.title, '      ');
      if (!f.manual) { s += el('summary', f.summary, '      '); }
      if (!f.manual && isRated(f)) { s += el('remediation', f.remediation, '      '); }
      s += el('comment', f.comment, '      ');
      if (!f.manual) { s += el('package', ctx.packageOf(f.id), '      '); }
      if (f.details && f.details.length) {
        s += '      <affected count="' + (f.affected || f.details.length) + '"' + (f.moreDetails > 0 ? ' omitted="' + f.moreDetails + '"' : '') + '>\n';
        f.details.forEach(function (d) { s += el('object', d, '        '); });
        s += '      </affected>\n';
      }
      if (f.references && f.references.length) { s += '      <references>\n' + f.references.map(function (r) { return el('reference', r, '        '); }).join('') + '      </references>\n'; }
      if (f.mitre && f.mitre.length) { s += '      <mitre>\n' + f.mitre.map(function (t) { return el('technique', t, '        '); }).join('') + '      </mitre>\n'; }
      if (f.updated) { s += el('updated', f.updated, '      '); }
      s += '    </finding>\n';
    });
    s += '  </findings>\n</adSecurityAssessment>\n';
    return s;
  }

  // ------------------------------------------------------------ XLSX (SpreadsheetML in a stored ZIP)

  var CRC = (function () {
    var t = new Uint32Array(256);
    for (var n = 0; n < 256; n++) { var c = n; for (var k = 0; k < 8; k++) { c = c & 1 ? 0xEDB88320 ^ (c >>> 1) : c >>> 1; } t[n] = c >>> 0; }
    return t;
  })();

  function crc32(bytes) {
    var c = 0xFFFFFFFF;
    for (var i = 0; i < bytes.length; i++) { c = CRC[(c ^ bytes[i]) & 0xFF] ^ (c >>> 8); }
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  function zip(files, date) {
    var enc = new TextEncoder();
    var d = date || new Date();
    var time = (d.getHours() << 11) | (d.getMinutes() << 5) | Math.floor(d.getSeconds() / 2);
    var day = ((d.getFullYear() - 1980) << 9) | ((d.getMonth() + 1) << 5) | d.getDate();
    var parts = [], central = [], offset = 0;
    files.forEach(function (file) {
      var name = enc.encode(file.name), data = enc.encode(file.data), crc = crc32(data);
      var local = new DataView(new ArrayBuffer(30));
      local.setUint32(0, 0x04034b50, true); local.setUint16(4, 20, true); local.setUint16(6, 0x0800, true); local.setUint16(8, 0, true);
      local.setUint16(10, time, true); local.setUint16(12, day, true); local.setUint32(14, crc, true);
      local.setUint32(18, data.length, true); local.setUint32(22, data.length, true); local.setUint16(26, name.length, true); local.setUint16(28, 0, true);
      parts.push(new Uint8Array(local.buffer), name, data);
      var cd = new DataView(new ArrayBuffer(46));
      cd.setUint32(0, 0x02014b50, true); cd.setUint16(4, 20, true); cd.setUint16(6, 20, true); cd.setUint16(8, 0x0800, true); cd.setUint16(10, 0, true);
      cd.setUint16(12, time, true); cd.setUint16(14, day, true); cd.setUint32(16, crc, true); cd.setUint32(20, data.length, true); cd.setUint32(24, data.length, true);
      cd.setUint16(28, name.length, true); cd.setUint16(30, 0, true); cd.setUint16(32, 0, true); cd.setUint16(34, 0, true); cd.setUint16(36, 0, true);
      cd.setUint32(38, 0, true); cd.setUint32(42, offset, true);
      central.push(new Uint8Array(cd.buffer), name);
      offset += 30 + name.length + data.length;
    });
    var cdSize = central.reduce(function (n, p) { return n + p.length; }, 0);
    var end = new DataView(new ArrayBuffer(22));
    end.setUint32(0, 0x06054b50, true); end.setUint16(8, files.length, true); end.setUint16(10, files.length, true);
    end.setUint32(12, cdSize, true); end.setUint32(16, offset, true);
    var all = parts.concat(central, [new Uint8Array(end.buffer)]);
    var out = new Uint8Array(all.reduce(function (n, p) { return n + p.length; }, 0));
    var at = 0;
    all.forEach(function (p) { out.set(p, at); at += p.length; });
    return out;
  }

  function colName(i) { var s = ''; i++; while (i > 0) { var m = (i - 1) % 26; s = String.fromCharCode(65 + m) + s; i = Math.floor((i - 1) / 26); } return s; }

  /* one worksheet: header row in bold, frozen, with auto filter; cells as inline strings or numbers; an optional note below the
     data, after an empty row and outside the auto filter */
  function sheet(cols, rows, note) {
    var s = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
      '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>' +
      '<cols>' + cols.map(function (c, i) { return '<col min="' + (i + 1) + '" max="' + (i + 1) + '" width="' + (c.width || 14) + '" customWidth="1"/>'; }).join('') + '</cols><sheetData>';
    function cell(ref, value, style, number) {
      if (number && typeof value === 'number') { return '<c r="' + ref + '"' + (style ? ' s="' + style + '"' : '') + '><v>' + value + '</v></c>'; }
      var text = String(value == null ? '' : value);
      if (text.length > 32000) { text = text.slice(0, 32000) + ' …'; }
      return '<c r="' + ref + '" t="inlineStr"' + (style ? ' s="' + style + '"' : '') + '><is><t xml:space="preserve">' + xmlEsc(text) + '</t></is></c>';
    }
    s += '<row r="1">' + cols.map(function (c, i) { return cell(colName(i) + '1', c.label, 1, false); }).join('') + '</row>';
    rows.forEach(function (r, n) {
      s += '<row r="' + (n + 2) + '">' + cols.map(function (c, i) { return cell(colName(i) + (n + 2), r[c.key], 2, c.number); }).join('') + '</row>';
    });
    if (note) { s += '<row r="' + (rows.length + 3) + '">' + cell('A' + (rows.length + 3), note, 0, false) + '</row>'; }
    s += '</sheetData><autoFilter ref="A1:' + colName(cols.length - 1) + (rows.length + 1) + '"/></worksheet>';
    return s;
  }

  function sheetName(name) { return String(name).replace(/[\\\/\?\*\[\]:]/g, ' ').slice(0, 31); }

  function xlsx(ctx, findings, extra) {
    var L = ctx.labels;
    var sheets = [{ name: sheetName(L.findings), xml: sheet(columns(L), findings.map(function (f) { return row(ctx, f); })) }];
    (extra || []).forEach(function (x) { sheets.push({ name: sheetName(x.name), xml: sheet(x.columns, x.rows) }); });
    return workbook(sheets, { title: ctx.meta.profileTitle + ' · ' + ctx.meta.customer, creator: ctx.meta.product || ctx.meta.tool, created: ctx.exportedAt });
  }

  /* the SpreadsheetML package of the sheets [{ name, xml }]; props: { title, creator, created } of docProps/core.xml */
  function workbook(sheets, props) {
    var files = [
      { name: '[Content_Types].xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>' +
        '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>' +
        '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>' +
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>' +
        sheets.map(function (x, i) { return '<Override PartName="/xl/worksheets/sheet' + (i + 1) + '.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'; }).join('') + '</Types>' },
      { name: '_rels/.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>' +
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/></Relationships>' },
      { name: 'docProps/core.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">' +
        '<dc:title>' + xmlEsc(props.title) + '</dc:title><dc:creator>' + xmlEsc(props.creator) + '</dc:creator>' +
        '<dcterms:created xsi:type="dcterms:W3CDTF">' + xmlEsc(props.created) + '</dcterms:created></cp:coreProperties>' },
      { name: 'xl/workbook.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>' +
        sheets.map(function (x, i) { return '<sheet name="' + xmlEsc(x.name) + '" sheetId="' + (i + 1) + '" r:id="rId' + (i + 1) + '"/>'; }).join('') + '</sheets></workbook>' },
      { name: 'xl/_rels/workbook.xml.rels', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
        sheets.map(function (x, i) { return '<Relationship Id="rId' + (i + 1) + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet' + (i + 1) + '.xml"/>'; }).join('') +
        '<Relationship Id="rId' + (sheets.length + 1) + '" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>' },
      { name: 'xl/styles.xml', data: '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">' +
        '<fonts count="2"><font><sz val="10"/><name val="Arial"/></font><font><b/><sz val="10"/><color rgb="FFFFFFFF"/><name val="Arial"/></font></fonts>' +
        '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF1A1A1A"/><bgColor indexed="64"/></patternFill></fill></fills>' +
        '<borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders>' +
        '<cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs>' +
        '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/>' +
        '<xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"><alignment vertical="center"/></xf>' +
        '<xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0" applyAlignment="1"><alignment vertical="top" wrapText="1"/></xf></cellXfs>' +
        '<cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>' }
    ];
    sheets.forEach(function (x, i) {
      files.push({ name: 'xl/worksheets/sheet' + (i + 1) + '.xml', data: x.xml });
    });
    return zip(files);
  }

  // ------------------------------------------------------------ one table of affected objects

  /*
   * ctx: { meta (language), labels, exportedAt }
   * table: { id, title, columns: [label], rows: [[cell]], omitted: rows that are in the findings JSON only }
   * The export holds exactly the columns and rows shown in the dashboard, the id and title of the finding and, when rows are
   * missing, a note; nothing about the customer, the domain or the run.
   */
  function omittedNote(ctx, t) {
    if (!(t.omitted > 0)) { return ''; }
    var L = ctx.labels;
    return (t.omitted === 1 && L.rowsOmittedOne ? L.rowsOmittedOne : L.rowsOmitted).replace('{0}', String(t.omitted));
  }

  function tableCsv(ctx, t) {
    var sep = ctx.meta.language === 'de' ? ';' : ',';
    var lines = [t.columns.map(csvCell).join(sep)];
    t.rows.forEach(function (r) { lines.push(r.map(csvCell).join(sep)); });
    var note = omittedNote(ctx, t);
    if (note) { lines.push(''); lines.push(csvCell(note)); }
    return '﻿' + lines.join('\r\n') + '\r\n';
  }

  function tableJson(ctx, t) {
    return JSON.stringify({
      schema: 'ad-security-scanner/affected-objects/1',
      finding: t.id,
      title: t.title,
      columns: t.columns,
      rows: t.rows,
      omittedRows: t.omitted || 0,
      note: omittedNote(ctx, t) || null
    }, null, 2);
  }

  function mdTableCell(value) { return String(value == null ? '' : value).replace(/([\\`*_[\]<>|])/g, '\\$1').replace(/\r?\n/g, '<br>'); }

  function tableMd(ctx, t) {
    var out = ['# ' + mdText(t.id + ' – ' + t.title + ' – ' + ctx.labels.affectedObjects), ''];
    out.push('| ' + t.columns.map(mdTableCell).join(' | ') + ' |');
    out.push('|' + t.columns.map(function () { return ' --- |'; }).join(''));
    t.rows.forEach(function (r) { out.push('| ' + r.map(mdTableCell).join(' | ') + ' |'); });
    var note = omittedNote(ctx, t);
    if (note) { out.push(''); out.push('> ' + mdText(note)); }
    return out.join('\n') + '\n';
  }

  function tableXml(ctx, t) {
    var s = '<?xml version="1.0" encoding="UTF-8"?>\n<affectedObjects xmlns="urn:r-tec:ad-security-scanner:affected-objects:1" finding="' + xmlEsc(t.id) +
      '" rows="' + t.rows.length + '"' + (t.omitted > 0 ? ' omitted="' + t.omitted + '"' : '') + '>\n';
    s += el('title', t.title, '  ');
    s += '  <columns>\n' + t.columns.map(function (c) { return '    <column>' + xmlEsc(c) + '</column>\n'; }).join('') + '  </columns>\n';
    t.rows.forEach(function (r) {
      s += '  <row>\n' + r.map(function (v, i) { return '    <cell column="' + xmlEsc(t.columns[i]) + '">' + xmlEsc(v) + '</cell>\n'; }).join('') + '  </row>\n';
    });
    s += el('note', omittedNote(ctx, t), '  ');
    return s + '</affectedObjects>\n';
  }

  function tableXlsx(ctx, t) {
    var cols = t.columns.map(function (c, i) {
      var longest = t.rows.reduce(function (n, r) { return Math.max(n, String(r[i]).length); }, String(c).length);
      return { key: 'c' + i, label: c, width: Math.min(60, Math.max(10, longest + 2)) };
    });
    var rows = t.rows.map(function (r) { var o = {}; cols.forEach(function (c, i) { o[c.key] = r[i]; }); return o; });
    return workbook([{ name: sheetName(ctx.labels.affectedObjects), xml: sheet(cols, rows, omittedNote(ctx, t)) }],
      { title: t.id + ' · ' + t.title, creator: ctx.meta.product || ctx.meta.tool, created: ctx.exportedAt });
  }

  /* returns { content: string | Uint8Array, mime, ext } */
  function buildTable(format, ctx, table) {
    var f = FORMATS[format];
    if (!f) { throw new Error('unknown format ' + format); }
    var columns = (table.columns || []).map(function (c) { return String(c == null ? '' : c); });
    var t = {
      id: String(table.id || ''),
      title: String(table.title || ''),
      columns: columns,
      // every row has exactly the cells of the columns shown
      rows: (table.rows || []).map(function (r) { return columns.map(function (c, i) { return r[i] == null ? '' : String(r[i]); }); }),
      omitted: Math.max(0, Number(table.omitted) || 0)
    };
    var content;
    switch (format) {
      case 'csv': content = tableCsv(ctx, t); break;
      case 'json': content = tableJson(ctx, t); break;
      case 'xlsx': content = tableXlsx(ctx, t); break;
      case 'md': content = tableMd(ctx, t); break;
      default: content = tableXml(ctx, t);
    }
    return { content: content, mime: f.mime, ext: f.ext };
  }

  // ------------------------------------------------------------ entry point

  /* returns { content: string | Uint8Array, mime, ext } */
  function build(format, ctx, findings, options) {
    var f = FORMATS[format];
    if (!f) { throw new Error('unknown format ' + format); }
    var content;
    switch (format) {
      case 'csv': content = csv(ctx, findings); break;
      case 'json': content = json(ctx, findings, (options && options.reviews) || []); break;
      case 'xlsx': content = xlsx(ctx, findings, options && options.sheets); break;
      case 'md': content = md(ctx, findings); break;
      default: content = xml(ctx, findings);
    }
    return { content: content, mime: f.mime, ext: f.ext };
  }

  return { build: build, buildTable: buildTable, formats: Object.keys(FORMATS), columns: columns, csvCell: csvCell, crc32: crc32 };
})();
if (typeof module !== 'undefined') { module.exports = ADSSExport; }
