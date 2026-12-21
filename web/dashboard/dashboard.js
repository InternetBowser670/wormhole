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
  onSubmit("trial-start", "trial-action-status", "Activating operator trial.");
  onDirectory("account-directory", function (form) {
    var action = form.getAttribute ? form.getAttribute("action") || "" : "";
    if (action.indexOf("/dashboard/admin") !== -1) return "Saving the admin change.";
    if (action.indexOf("/dashboard/balance") !== -1) return "Saving the balance.";
    return "Saving the unlimited access change.";
  });
  onDirectory("user-directory", function () {
    return "Saving the remaining bytes.";
  });

  function wireTopup() {
    var section = doc.getElementById("topup");
    if (!section) return;
    var statusEl = doc.getElementById("topup-status");
    if (!window.WormholeTopup) {
      if (statusEl) statusEl.textContent = "Top-up helper failed to load. Reload the page to try again.";
      return;
    }
    var planEl = doc.getElementById("topup-plan");
    var gbEl = doc.getElementById("topup-gb");
    var walletBtn = doc.getElementById("topup-wallet-btn");
    var devBtn = doc.getElementById("topup-dev-btn");
    var balanceEl = doc.getElementById("embedder-balance");
    var csrfMeta = doc.querySelector ? doc.querySelector('meta[name="csrf"]') : null;
    var csrf = csrfMeta && csrfMeta.getAttribute ? csrfMeta.getAttribute("content") || "" : "";

    function setTopupBusy(busy) {
      if (walletBtn) walletBtn.disabled = busy;
      if (devBtn) devBtn.disabled = busy;
    }

    function runTopup(useWallet) {
      if (statusEl) statusEl.textContent = "Requesting x402 quote and signing payment…";
      setTopupBusy(true);
      var signer;
      try {
        signer = useWallet
          ? window.WormholeTopup.createBrowserWalletSigner()
          : window.WormholeTopup.createDevSigner();
      } catch (err) {
        if (statusEl) statusEl.textContent = String(err && err.message ? err.message : err);
        setTopupBusy(false);
        return;
      }
      var plan = planEl && planEl.value === "overage" ? "overage" : "operator";
      var gb = gbEl ? Math.max(1, parseInt(gbEl.value, 10) || 1) : 1;
      window.WormholeTopup.performTopup({
        origin: window.location ? window.location.origin : "",
        plan: plan,
        gigabytes: gb,
        csrf: csrf,
        signer: signer,
      }).then(function (res) {
        if (!res.ok) {
          if (statusEl) statusEl.textContent = "Top-up failed: " + (res.error || res.code || res.status);
          return;
        }
        var credited = res.body && typeof res.body.creditedBytes === "number" ? res.body.creditedBytes : 0;
        var nextBal = res.body && typeof res.body.balance === "number" ? res.body.balance : null;
        var tx = res.paymentResponse && res.paymentResponse.transaction ? res.paymentResponse.transaction : "";
        if (balanceEl && nextBal !== null) balanceEl.textContent = "Balance: " + nextBal + " B";
        if (statusEl) {
          statusEl.textContent = tx
            ? "Credited " + credited + " B (tx " + tx + ")."
            : "Credited " + credited + " B.";
        }
      }).catch(function (err) {
        if (statusEl) {
          statusEl.textContent = "Top-up failed: " + String(err && err.message ? err.message : err);
        }
      }).then(function () {
        setTopupBusy(false);
      });
    }

    if (walletBtn && typeof walletBtn.addEventListener === "function") {
      walletBtn.addEventListener("click", function () { runTopup(true); });
    }
    if (devBtn && typeof devBtn.addEventListener === "function") {
      devBtn.addEventListener("click", function () { runTopup(false); });
    }
  }

  wireTopup();
})();
