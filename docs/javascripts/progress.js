/* Checklist progress: makes task-list checkboxes clickable and remembers them.
 *
 * State lives only in this browser (localStorage), keyed by page path and
 * checkbox position. Nothing is sent anywhere. Works with Material's instant
 * navigation by re-running on every page load via document$.
 */
(function () {
  "use strict";
  var PREFIX = "ae-progress:";

  function storageKey() {
    return PREFIX + location.pathname.replace(/index\.html$/, "");
  }

  function load() {
    try { return JSON.parse(localStorage.getItem(storageKey())) || {}; }
    catch (e) { return {}; }
  }

  function save(state) {
    try { localStorage.setItem(storageKey(), JSON.stringify(state)); } catch (e) { /* private mode */ }
  }

  function render(boxes, counter) {
    var done = boxes.filter(function (b) { return b.checked; }).length;
    counter.querySelector(".ae-progress__count").textContent = done + " / " + boxes.length + " done";
    counter.querySelector(".ae-progress__bar > span").style.width =
      (boxes.length ? Math.round(100 * done / boxes.length) : 0) + "%";
    counter.classList.toggle("ae-progress--complete", done === boxes.length && done > 0);
  }

  function init() {
    var content = document.querySelector(".md-content__inner");
    if (!content) return;
    var boxes = Array.prototype.slice.call(
      content.querySelectorAll(".task-list-item input[type=checkbox]"));
    if (!boxes.length) return;

    var old = content.querySelector(".ae-progress");
    if (old) old.remove();

    var state = load();
    var counter = document.createElement("div");
    counter.className = "ae-progress";
    counter.setAttribute("role", "status");
    counter.innerHTML =
      '<span class="ae-progress__label">Your progress</span>' +
      '<span class="ae-progress__bar" aria-hidden="true"><span></span></span>' +
      '<span class="ae-progress__count"></span>' +
      '<button type="button" class="ae-progress__reset">Reset</button>';

    boxes.forEach(function (box, i) {
      box.disabled = false;
      box.checked = !!state[i];
      box.addEventListener("change", function () {
        state[i] = box.checked;
        save(state);
        render(boxes, counter);
      });
    });

    counter.querySelector(".ae-progress__reset").addEventListener("click", function () {
      state = {};
      save(state);
      boxes.forEach(function (b) { b.checked = false; });
      render(boxes, counter);
    });

    var firstList = boxes[0].closest("ul");
    firstList.parentNode.insertBefore(counter, firstList);
    render(boxes, counter);
  }

  if (typeof document$ !== "undefined") {
    document$.subscribe(init);   // Material instant navigation
  } else {
    document.addEventListener("DOMContentLoaded", init);
  }
})();
