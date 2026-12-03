(function () {
  if (typeof window === "undefined") return;
  var doc = window.document;
  if (!doc || typeof doc.getElementById !== "function") return;

  function onSubmit(id, statusId, message) {
    var form = doc.getElementById(id);
    if (!form || typeof form.addEventListener !== "function") return;
    form.addEventListener("submit", function () {
      var status = doc.getElementById(statusId);
      if (status) status.textContent = message;
    });
  }

  function onDirectory(id, messageFor) {
    var root = doc.getElementById(id);
    if (!root || typeof root.addEventListener !== "function") return;
    root.addEventListener("submit", function (event) {
      var form = event.target;
      if (!form || typeof form.querySelector !== "function" || typeof messageFor !== "function") return;
      var status = form.querySelector(".row-status");
      if (status) status.textContent = messageFor(form);
    });
  }

  onSubmit("unlimited-grant", "grant-status", "Saving the unlimited access change.");
  onSubmit("secret-rotate", "secret-status", "Generating a new API secret.");
  onDirectory("account-directory", function (form) {
    var action = form.getAttribute ? form.getAttribute("action") || "" : "";
    if (action.indexOf("/dashboard/admin") !== -1) return "Saving the admin change.";
    if (action.indexOf("/dashboard/balance") !== -1) return "Saving the balance.";
    return "Saving the unlimited access change.";
  });
  onDirectory("user-directory", function () {
    return "Saving the remaining bytes.";
  });
})();
