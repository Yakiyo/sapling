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

    var codeBtn = event.target.closest("[data-copy-code]");
    if (codeBtn) {
      var code = codeBtn.parentNode.querySelector("code");
      var say = function (label) {
        codeBtn.textContent = label;
        window.setTimeout(function () {
          codeBtn.textContent = "Copy";
        }, 2000);
      };
      // Some browsers refuse clipboard access, so select the text instead.
      var selectCode = function () {
        window.getSelection().selectAllChildren(code);
        say("Press Ctrl+C");
      };
      if (navigator.clipboard) {
        navigator.clipboard.writeText(code.textContent).then(function () {
          say("Copied");
        }, selectCode);
      } else {
        selectCode();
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

    var logicBtn = event.target.closest("[data-logic-scenario]");
    if (logicBtn) {
      var scenarioEl = document.getElementById("logic-scenario");
      var inputEl = document.getElementById("logic-input");
      var pwEl = document.getElementById("logic-pw");
      if (scenarioEl && inputEl && pwEl) {
        scenarioEl.value = logicBtn.getAttribute("data-logic-scenario") || "login";
        inputEl.value = logicBtn.getAttribute("data-logic-input") || "";
        pwEl.value = logicBtn.getAttribute("data-logic-pw") || "";
        if (inputEl.form) {
          inputEl.form.submit();
        }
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
