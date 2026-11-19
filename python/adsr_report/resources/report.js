// Distributes every chapter over fixed A4 landscape pages, repeats the chapter name on continuation pages and numbers the pages.
// Without this script the chapters are shown as long pages; nothing is lost.
(function () {
  "use strict";
  var doc = document.getElementById("doc");
  if (!doc) { return; }
  var meta = JSON.parse(document.getElementById("report-meta").textContent);

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) { e.className = cls; }
    if (text !== undefined) { e.textContent = text; }
    return e;
  }

  function newPage(kicker) {
    var page = el("section", "page");
    var head = el("div", "page-head");
    head.appendChild(el("span", "", kicker));
    head.appendChild(el("span", "", meta.customer));
    var body = el("div", "page-body");
    var foot = el("div", "page-foot");
    foot.appendChild(el("span", "", meta.confidential));
    foot.appendChild(el("span", "page-no", ""));
    page.appendChild(head); page.appendChild(body); page.appendChild(foot);
    return { page: page, body: body };
  }

  function overflows(body) { return body.scrollHeight > body.clientHeight + 1; }

  function paginate() {
    var chapters = Array.prototype.slice.call(doc.querySelectorAll("section.chapter"));
    chapters.forEach(function (chapter) {
      var kicker = chapter.getAttribute("data-kicker") || "";
      var title = chapter.getAttribute("data-title") || "";
      var opener = chapter.querySelector(".opener");
      var items = Array.prototype.slice.call(chapter.querySelector(".flow").children);
      var pages = [];
      var current = newPage(kicker);
      chapter.parentNode.insertBefore(current.page, chapter);
      pages.push(current);
      if (opener) { current.body.appendChild(opener); }
      var continuation = 1;
      items.forEach(function (item) {
        current.body.appendChild(item);
        // the opener (first page) or the continuation head is always on the page: only move an item that does not stand alone
        var standsAlone = current.body.children.length <= (opener || pages.length > 1 ? 2 : 1);
        if (overflows(current.body) && !standsAlone) {
          current.body.removeChild(item);
          continuation += 1;
          var next = newPage(kicker + " (" + meta.continued + ")");
          current.page.parentNode.insertBefore(next.page, current.page.nextSibling);
          var head = el("div", "cont-head");
          head.appendChild(el("span", "t", title));
          head.appendChild(el("span", "c", meta.continuation + " " + continuation));
          next.body.appendChild(head);
          next.body.appendChild(item);
          current = next;
          pages.push(next);
        }
      });
      chapter.parentNode.removeChild(chapter);
    });

    var all = doc.querySelectorAll("section.page");
    for (var i = 0; i < all.length; i++) {
      var no = all[i].querySelector(".page-no");
      if (no) { no.textContent = (i + 1) + " / " + all.length; }
    }
    document.documentElement.setAttribute("data-paginated", "true");
  }

  var go = function () { try { paginate(); } catch (e) { /* the unpaginated chapters stay readable */ } };
  if (document.fonts && document.fonts.ready) { document.fonts.ready.then(go); } else { window.addEventListener("load", go); }

  var print = document.getElementById("print");
  if (print) { print.addEventListener("click", function () { window.print(); }); }
})();
