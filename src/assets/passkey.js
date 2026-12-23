// The two passkey pages: /passkey/add (a link from the OrcaCloud tab) and
// /passkey/sign-in (opened by OrcaSlicer).
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  var adding = location.pathname === "/passkey/add";
  var button = $(adding ? "add-go" : "sign-in-go");
  // The server and the browser give up after some minutes. What was started
  // longer ago than this is not used for another try.
  var REUSE_MS = 4 * 60 * 1000;

  var MESSAGES = {
    too_many_attempts: "Too many attempts. Wait a minute and try again.",
    limit_reached: "This account has the most passkeys it can have. Remove one in the OrcaCloud tab first.",
    already_added: "This passkey was already added.",
    unknown_passkey: "This server does not know that passkey; it may have been removed. Use another one, or your password in OrcaSlicer.",
    rejected: "The passkey was not accepted. Try again, and unlock it with its PIN, fingerprint or face.",
    unreachable: "Could not reach the server.",
    unsupported: "This browser cannot use passkeys on this page. Use an up-to-date browser and open the page over HTTPS.",
    NotAllowedError: "Cancelled, or it took too long. Try again. If your browser never asked you anything, it may not trust this server's certificate.",
    SecurityError: "This browser does not accept passkeys at this address. See the passkeys page in the documentation about the server's name."
  };
  if (adding) {
    MESSAGES.expired = "This link has expired or was already used. Make a new one in the OrcaCloud tab.";
    MESSAGES.no_ticket = "Open the link from the OrcaCloud tab again. Reloading this page does not work.";
    MESSAGES.InvalidStateError = "This device already has a passkey for this account.";
  } else {
    MESSAGES.expired = "This took too long. Try again, or start again from OrcaSlicer.";
    MESSAGES.bad_request = "OrcaSlicer sent an invalid sign-in request. Return to OrcaSlicer and try again.";
  }

  function decode(text) {
    var bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) { bytes[i] = bin.charCodeAt(i); }
    return bytes.buffer;
  }

  function encode(buffer) {
    var bytes = new Uint8Array(buffer);
    var bin = "";
    for (var i = 0; i < bytes.length; i++) { bin += String.fromCharCode(bytes[i]); }
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function decodeOptions(o) {
    o.challenge = decode(o.challenge);
    if (o.user) { o.user.id = decode(o.user.id); }
    (o.excludeCredentials || []).concat(o.allowCredentials || []).forEach(function (c) { c.id = decode(c.id); });
    return o;
  }

  // By hand: what password managers return often has no toJSON().
  function encodeCredential(c) {
    var r = c.response;
    var out = {
      id: c.id,
      rawId: encode(c.rawId),
      type: c.type,
      response: { clientDataJSON: encode(r.clientDataJSON) },
      extensions: {}
    };
    if (!adding) {
      out.response.authenticatorData = encode(r.authenticatorData);
      out.response.signature = encode(r.signature);
      out.response.userHandle = r.userHandle ? encode(r.userHandle) : null;
      return out;
    }
    out.response.attestationObject = encode(r.attestationObject);
    if (typeof r.getTransports === "function") { out.response.transports = Array.from(r.getTransports() || []); }
    var results = typeof c.getClientExtensionResults === "function" ? c.getClientExtensionResults() : null;
    if (results && results.credProps && typeof results.credProps.rk === "boolean") {
      out.extensions.credProps = { rk: results.credProps.rk };
    }
    return out;
  }

  // Failures are thrown as {name, origin?}, like the browser's own errors.
  function post(path, body) {
    return fetch("/passkey/api/" + (adding ? "add/" : "sign-in/") + path, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body)
    }).then(function (r) {
      if (r.status === 204) { return {}; }
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) { throw { name: j.error, origin: j.origin }; }
        return j;
      });
    }, function () { throw { name: "unreachable" }; });
  }

  function say(status, error) {
    $("status").textContent = status;
    $("error").textContent = error;
  }

  function explain(e) {
    var name = e && e.name;
    if (name === "wrong_origin") { return "Open this page at " + e.origin + "."; }
    return MESSAGES[name] || "Something went wrong. Try again.";
  }

  // What the page was opened with.
  var given = {};
  if (adding) {
    given.ticket = new URLSearchParams(location.hash.slice(1)).get("t") || "";
    // Out of the address bar and the history.
    history.replaceState(null, "", location.pathname);
    // Another link opened in this tab changes only the part after the #.
    window.addEventListener("hashchange", function () { location.reload(); });
  } else {
    var query = new URLSearchParams(location.search);
    ["code_challenge", "state", "redirect_uri"].forEach(function (k) { given[k] = query.get(k) || ""; });
  }

  // What the server started. Cancelling the prompt does not use it up, so the
  // next press of the button can open the prompt at once: Safari allows that
  // only directly after the press.
  var started = null;
  function begin() {
    if (started && Date.now() - started.at < REUSE_MS) { return Promise.resolve(started); }
    started = null;
    return post("begin", given).then(function (r) {
      if (!window.isSecureContext || !window.PublicKeyCredential || !navigator.credentials) {
        throw { name: "unsupported" };
      }
      started = { at: Date.now(), ceremony: r.ceremony, username: r.username, options: decodeOptions(r.options) };
      return started;
    });
  }

  // Sends the browser's answer. The server takes one answer per start.
  function finish(credential) {
    if (!credential) { throw { name: "NotAllowedError" }; }
    var body = { ceremony: started.ceremony, credential: encodeCredential(credential) };
    started = null;
    if (adding) {
      body.ticket = given.ticket;
      body.name = $("name").value;
    }
    return post("finish", body);
  }

  function failed(e) {
    say("", explain(e));
    button.disabled = false;
    button.focus();
  }

  function add() {
    button.disabled = true;
    say("Follow the steps your browser shows.", "");
    begin().then(function (s) {
      return navigator.credentials.create({ publicKey: s.options });
    }).then(finish).then(function () {
      $("add").hidden = true;
      say("Passkey added. You can close this page.", "");
    }).catch(failed);
  }

  // Set while the prompt that opened by itself waits for an answer.
  var byItself = null;

  function signIn(auto) {
    if (byItself) { byItself.abort(); byItself = null; }
    button.disabled = true;
    say(auto ? "" : "Follow the steps your browser shows.", "");
    begin().then(function (s) {
      var request = { publicKey: s.options };
      if (!auto) { return navigator.credentials.get(request); }
      // Some browsers refuse this without a press of the button, or leave it
      // waiting unseen. The button stays usable and takes over.
      var mine = byItself = new AbortController();
      request.signal = mine.signal;
      button.disabled = false;
      button.focus();
      return navigator.credentials.get(request).then(function (c) {
        if (byItself !== mine) { throw { name: "replaced" }; }
        byItself = null;
        button.disabled = true;
        return c;
      }, function () {
        if (byItself === mine) { byItself = null; }
        throw { name: "replaced" };
      });
    }).then(finish).then(function (r) {
      say("Signed in. Returning to OrcaSlicer.", "");
      location.replace(r.redirect);
    }).catch(function (e) {
      if (!e || e.name !== "replaced") { failed(e); }
    });
  }

  if (adding) {
    $("add").hidden = false;
    $("add").addEventListener("submit", function (ev) { ev.preventDefault(); add(); });
    // A reload has lost the ticket (it is out of the address bar), so there
    // is nothing to ask the server.
    (given.ticket ? begin() : Promise.reject({ name: "no_ticket" })).then(function (s) {
      $("account").textContent = s.username;
      $("account-row").hidden = false;
      button.disabled = false;
      $("name").focus();
    }).catch(failed);
  } else {
    $("sign-in").hidden = false;
    button.addEventListener("click", function () { signIn(false); });
    signIn(true);
  }
})();
