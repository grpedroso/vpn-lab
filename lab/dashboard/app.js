// Dashboard for both phases: talks to lab/dashboard.py, which drives lab/checks.py
// (phase 1) or lab/checks_phase2.py (phase 2). The page says which: <body data-api>,
// its check cards and its log tabs. Everything that comes back from the containers
// is inserted as text, never as HTML.

const STATUS_EVERY_MS = 5000;

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const API = document.body.dataset.api || "/api";
const CHECKS = $$("[data-check]").map((card) => card.dataset.check);
const LOG_SERVICES = $$('[role="tab"]').map((tab) => tab.dataset.service);

let labRunning = false;
let actionRunning = false;

// ---- small DOM helpers -------------------------------------------------------------

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else node.setAttribute(key, value);
  }
  for (const child of children) if (child != null) node.append(child);
  return node;
}

function skeleton() {
  return el("div", { class: "skeleton", "aria-hidden": "true" }, el("span"), el("span"), el("span"));
}

// ---- API ---------------------------------------------------------------------------

async function api(path, method = "GET") {
  const response = await fetch(path, { method, headers: method === "POST" ? { "X-Lab": "1" } : {} });
  const body = await response.json().catch(() => ({ error: `unexpected answer (${response.status})` }));
  if (!response.ok) throw new Error(body.error || `request failed (${response.status})`);
  return body;
}

function showAlert(message) {
  const alert = $("#alert");
  alert.textContent = message;
  alert.hidden = !message;
}

// ---- environment -------------------------------------------------------------------

const SERVICE_STATE = { running: "up", exited: "down", dead: "down", "not created": "idle" };

function renderStatus(status) {
  const list = $("#env-list");
  if (!status.docker) {
    labRunning = false;
    list.replaceChildren(el("li", { class: "chip", "data-state": "down", text: "Docker is not answering" }));
    showAlert(`${status.error}. Start Docker Desktop or Rancher Desktop, then this page catches up by itself.`);
  } else {
    labRunning = status.running;
    list.replaceChildren(...Object.entries(status.services).map(([name, state]) =>
      el("li", { class: "chip", "data-state": SERVICE_STATE[state] || "busy", title: `${name}: ${state}`, text: status.labels?.[name] || name })));
    if ($("#alert").textContent.includes("Docker")) showAlert("");
  }
  updateControls();
}

function updateControls() {
  const idle = !actionRunning;
  $("#btn-up").disabled = !idle || labRunning;
  $("#btn-down").disabled = !idle || !labRunning;
  $("#btn-all").disabled = !idle || !labRunning;
  for (const button of $$("[data-run]")) button.disabled = !idle || !labRunning;
  $("#checks-hint").textContent = labRunning || actionRunning
    ? "Each check runs inside the containers and shows what it measured."
    : "The lab is stopped. Start it to run the checks; the first start builds the image.";
}

async function refreshStatus() {
  try {
    renderStatus(await api(`${API}/status`));
  } catch (error) {
    labRunning = false;
    updateControls();
    showAlert("The dashboard server stopped answering. Is python lab/dashboard.py still running?");
  }
}

async function environment(action, button) {
  actionRunning = true;
  button.setAttribute("aria-busy", "true");
  updateControls();
  showAlert("");
  try {
    renderStatus(await api(`${API}/${action}`, "POST"));
    if (action === "up") connectLog();
  } catch (error) {
    showAlert(`Could not ${action === "up" ? "start" : "stop"} the lab: ${error.message}`);
  } finally {
    actionRunning = false;
    button.removeAttribute("aria-busy");
    await refreshStatus();
  }
}

// ---- checks ------------------------------------------------------------------------

function setChip(card, state, text) {
  const chip = $(".chip", card);
  chip.dataset.state = state;
  chip.textContent = text;
}

const RENDER = {
  tunnel(evidence) {
    const times = evidence.replies.map((r) => r.ms);
    const average = times.length ? times.reduce((a, b) => a + b, 0) / times.length : null;
    return el("div", { class: "readings" },
      el("div", {},
        el("p", { class: "reading" }, average == null ? "none" : average.toFixed(2), average == null ? null : el("small", { text: "ms" })),
        el("p", { class: "reading__label", text: `average round trip to ${evidence.target}` })),
      el("ul", { class: "replies", "aria-label": "Each reply" },
        ...evidence.replies.map((r) => el("li", { text: `seq ${r.seq}  ${r.ms.toFixed(3)} ms` }))));
  },

  ip(evidence) {
    const [around, through] = evidence.labels || ["Around the VPN, out of eth0", "Through the VPN, into tun0"];
    const [client, server] = evidence.names || ["the client", "the server"];
    const row = (kind, sign, label, value, whose) => el("div", { class: `diff__row diff__row--${kind}` },
      el("span", { class: "diff__sign", "aria-hidden": "true", text: sign }),
      el("dt", { text: label }),
      el("dd", {}, value || "no answer", value ? el("small", { text: whose }) : null));
    return el("dl", { class: "diff" },
      row("minus", "-", around, evidence.direct, evidence.direct === evidence.client_ip ? client : ""),
      row("plus", "+", through, evidence.via_vpn, evidence.via_vpn === evidence.server_ip ? server : ""));
  },

  encryption(evidence) {
    const request = el("pre", { class: "code" });
    evidence.tun_request.forEach((line, i) => {
      if (i) request.append("\n");
      const at = line.indexOf(evidence.secret);
      if (at < 0) { request.append(line); return; }
      request.append(line.slice(0, at), el("mark", { text: evidence.secret }), line.slice(at + evidence.secret.length));
    });
    const wire = el("pre", { class: "code code--wire", text: evidence.wire_hex.map((line) => line.replace(/^0x[0-9a-f]+:\s+/, "")).join("\n") || "nothing captured" });
    const header = evidence.wire_length
      ? `one UDP datagram of ${evidence.wire_length} bytes to port ${evidence.port}`
      : "no datagram captured";
    return el("div", { class: "captures" },
      el("figure", { class: "capture" },
        el("figcaption", {}, evidence.inside || "tun0, after the server decrypted it", el("span", { text: `${evidence.tun_packets} packets recorded` })),
        request),
      el("figure", { class: "capture" },
        el("figcaption", {}, evidence.outside || "eth0, as anyone on the path sees it", el("span", { text: header })),
        wire));
  },

  tamper(evidence) {
    const drops = evidence.drops.map((line) => {
      const time = line.match(/^(\d\d:\d\d:\d\d)/);
      return { time: time ? time[1] : "", text: line.replace(/^\d\d:\d\d:\d\d\s+WARNING\s+/, "") };
    });
    return el("ol", { class: "trail" }, ...evidence.sent.map((sent, i) => {
      const drop = drops[i];
      return el("li", {},
        el("span", { class: "trail__sent", text: sent.replace(/^sent /, "Sent ") }),
        drop
          ? el("span", { class: "trail__drop" }, el("time", { text: drop.time }), drop.text)
          : el("span", { class: "trail__missing", text: "No drop logged for this one." }));
    }));
  },
};

async function runCheck(name) {
  const card = $(`[data-check="${name}"]`);
  const evidence = $("[data-evidence]", card);
  const button = $("[data-run]", card);
  setChip(card, "busy", "Running");
  button.setAttribute("aria-busy", "true");
  evidence.replaceChildren(skeleton());
  try {
    const result = await api(`${API}/check/${name}`, "POST");
    setChip(card, result.passed ? "passed" : "failed", result.passed ? "Passed" : "Failed");
    const drawn = Object.keys(result.evidence).length ? RENDER[name](result.evidence) : null;
    evidence.replaceChildren(...[drawn, el("p", { class: result.passed ? "verdict" : "failure", text: capitalize(result.summary) + "." })].filter(Boolean));
    return result.passed;
  } catch (error) {
    setChip(card, "failed", "Error");
    evidence.replaceChildren(el("p", { class: "failure", text: `The check could not run: ${error.message}.` }));
    return false;
  } finally {
    button.removeAttribute("aria-busy");
  }
}

async function runChecks(names, trigger) {
  actionRunning = true;
  trigger.setAttribute("aria-busy", "true");
  updateControls();
  showAlert("");
  try {
    for (const name of names) await runCheck(name);
  } finally {
    actionRunning = false;
    trigger.removeAttribute("aria-busy");
    updateControls();
  }
}

const capitalize = (text) => text.charAt(0).toUpperCase() + text.slice(1);

// ---- live log ----------------------------------------------------------------------

let source = null;
const MAX_LINES = 400;

function currentService() {
  const wanted = new URLSearchParams(location.search).get("log");
  return LOG_SERVICES.includes(wanted) ? wanted : LOG_SERVICES[0];
}

function connectLog() {
  const service = currentService();
  const body = $("#log-lines");
  if (source) source.close();
  body.replaceChildren(skeleton());
  let received = false;
  source = new EventSource(`${API}/logs?service=${service}`);
  source.onmessage = (event) => {
    if (!received) { body.replaceChildren(); received = true; }
    const pinned = body.scrollHeight - body.scrollTop - body.clientHeight < 24;
    const kind = /WARNING/.test(event.data) ? " log__line--warn" : /INFO/.test(event.data) ? " log__line--info" : "";
    body.append(el("div", { class: `log__line${kind}`, text: event.data }));
    while (body.childElementCount > MAX_LINES) body.firstElementChild.remove();
    if (pinned) body.scrollTop = body.scrollHeight;
  };
  source.onerror = () => {
    // The stream ends when the container is not running; EventSource retries by itself.
    if (!received) {
      body.replaceChildren(el("p", { class: "empty", text: labRunning
        ? `Waiting for ${service} to write its first line.`
        : `${service} is not running. Start the lab to see every packet it moves.` }));
    }
  };
}

function selectTab(tab) {
  for (const other of $$('[role="tab"]')) {
    const selected = other === tab;
    other.setAttribute("aria-selected", String(selected));
    other.tabIndex = selected ? 0 : -1;
  }
  $("#log-lines").setAttribute("aria-labelledby", tab.id);
  const url = new URL(location.href);
  if (tab.dataset.service === LOG_SERVICES[0]) url.searchParams.delete("log");
  else url.searchParams.set("log", tab.dataset.service);
  history.replaceState(null, "", url);
  connectLog();
}

// ---- wiring ------------------------------------------------------------------------

function init() {
  $("#btn-up").addEventListener("click", (e) => environment("up", e.currentTarget));
  $("#btn-down").addEventListener("click", (e) => environment("down", e.currentTarget));
  $("#btn-all").addEventListener("click", (e) => runChecks(CHECKS, e.currentTarget));
  for (const button of $$("[data-run]")) {
    button.addEventListener("click", () => runChecks([button.dataset.run], button));
  }

  const tabs = $$('[role="tab"]');
  for (const tab of tabs) {
    tab.addEventListener("click", () => selectTab(tab));
    tab.addEventListener("keydown", (event) => {
      if (event.key !== "ArrowRight" && event.key !== "ArrowLeft") return;
      const next = tabs[(tabs.indexOf(tab) + (event.key === "ArrowRight" ? 1 : tabs.length - 1)) % tabs.length];
      next.focus();
      selectTab(next);
    });
  }
  const initial = tabs.find((tab) => tab.dataset.service === currentService());
  for (const tab of tabs) {
    tab.setAttribute("aria-selected", String(tab === initial));
    tab.tabIndex = tab === initial ? 0 : -1;
  }

  updateControls();
  refreshStatus().then(connectLog);
  setInterval(() => { if (!actionRunning) refreshStatus(); }, STATUS_EVERY_MS);
}

init();
