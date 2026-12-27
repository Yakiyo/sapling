// Progressive enhancement helpers for Sapling.
(function () {
  "use strict";

  document.addEventListener("click", function (event) {
    var copyBtn = event.target.closest("[data-copy-target]");
    if (copyBtn) {
      var selector = copyBtn.getAttribute("data-copy-target");
      var target = document.querySelector(selector);
      if (target && navigator.clipboard) {
        var text = target.textContent || "";
        navigator.clipboard.writeText(text).then(function () {
          var original = copyBtn.textContent;
          copyBtn.textContent = "Copied";
          window.setTimeout(function () {
            copyBtn.textContent = original;
          }, 1400);
        });
      }
      return;
    }

    var presetBtn = event.target.closest("[data-sql-preset]");
    if (presetBtn) {
      var query = presetBtn.getAttribute("data-sql-preset");
      var input = document.getElementById("sql-query");
      if (input && query) {
        input.value = query;
        input.focus();
      }
      return;
    }

    var confirmEl = event.target.closest("[data-confirm]");
    if (confirmEl) {
      var message = confirmEl.getAttribute("data-confirm");
      if (message && !window.confirm(message)) {
        event.preventDefault();
      }
    }
  });
})();
