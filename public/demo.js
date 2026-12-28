const actorInput = document.querySelector("#actor");
const noteInput = document.querySelector("#note");
const hint = document.querySelector("#hint");
const mapstat = document.querySelector("#mapstat");
const banner = document.querySelector("#banner");
const agents = document.querySelector("#agents");
const queue = document.querySelector("#queue");
const clearPaths = document.querySelector("#clear");
const auditLog = document.querySelector("#audit-log");
const resetButton = document.querySelector("#reset");

const STORAGE_KEY = "ztagent-demo-events";

let events = readStoredEvents();
let busy = false;

document.body.addEventListener("click", (event) => {
  const button = event.target.closest("button[data-action]");
  if (!button || busy) return;
  const action = button.dataset.action;
  if (action === "authorize") {
    post({ action: "authorize", target: button.dataset.id, full: false, by: actor(), reason: note() });
  } else if (action === "authorize-full") {
    post({ action: "authorize", target: button.dataset.agent, full: true, by: actor(), reason: note() });
  } else if (action === "deny") {
    const card = button.closest(".card");
    const reason = card.querySelector(".deny-reason").value.trim();
    if (!reason) {
      showError("A denial needs a reason. That reason is written into the audit log.");
      card.querySelector(".deny-reason").focus();
      return;
    }
    post({ action: "deny", request_id: button.dataset.id, by: actor(), reason });
  }
});

resetButton.addEventListener("click", () => post({ action: "reset" }));

load();

function readStoredEvents() {
  try {
    const stored = JSON.parse(localStorage.getItem(STORAGE_KEY) || "[]");
    return Array.isArray(stored) ? stored : [];
  } catch (error) {
    return [];
  }
}

function remember(data) {
  if (!Array.isArray(data.events)) return;
  events = data.events;
  localStorage.setItem(STORAGE_KEY, JSON.stringify(events));
}

async function load() {
  await post({ action: "snapshot" });
}

async function post(body) {
  if (body.action !== "snapshot" && body.action !== "reset" && !actor()) {
    showError("Enter the name of the person authorizing the task.");
    actorInput.focus();
    return;
  }
  busy = true;
  setDisabled(true);
  hideError();
  try {
    const response = await fetch("/api/demo", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ ...body, events }),
    });
    const data = await response.json();
    remember(data);
    render(data);
    if (!response.ok || data.ok === false) {
      showError(data.error || "The simulation could not record that decision.");
    }
  } catch (error) {
    showError("The demo server did not respond.");
  } finally {
    busy = false;
    setDisabled(false);
  }
}

function render(data) {
  hint.textContent = data.hint || "";
  if (data.map && data.map.principals != null) {
    mapstat.hidden = false;
    mapstat.textContent = `Mapped ${data.map.estate}: ${data.map.principals} principals, ${data.map.resources} resources, ${data.map.paths} paths.`;
  } else {
    mapstat.hidden = true;
  }
  renderAgents(data.agents || []);
  renderQueue(data.requests || []);
  renderClear(data.clear_paths || []);
  renderAudit(data.events || []);
}

function renderAgents(list) {
  agents.replaceChildren();
  for (const agent of list) {
    const item = add(agents, "li", `agent ${agentState(agent)}`);
    add(item, "p", "status", statusLabel(agent));
    add(item, "h3", "", titleCase(agent.id));
    add(item, "p", "", agent.task);
    const counts = `${agent.pending} waiting · ${agent.authorized} authorized · ${agent.denied} denied`;
    add(item, "p", "", counts);
    if (agent.full) {
      add(item, "p", "", `Full task authorized by ${agent.full.by}.`);
    } else {
      const button = add(item, "button", "", "Authorize full task");
      button.type = "button";
      button.dataset.action = "authorize-full";
      button.dataset.agent = agent.id;
    }
  }
}

function renderQueue(requests) {
  queue.replaceChildren();
  const pending = requests.filter((item) => item.status === "pending" || item.status === "deferred");
  const decided = requests.filter((item) => item.status !== "pending" && item.status !== "deferred");
  if (!pending.length) {
    add(queue, "p", "empty", "No task is waiting.");
  }
  for (const agent of ["cartographer", "assessor", "registrar", "enforcer", "evidence"]) {
    const rows = pending.filter((item) => item.agent === agent);
    if (!rows.length) continue;
    const group = add(queue, "section", "group");
    add(group, "h3", "", titleCase(agent));
    for (const item of rows) group.append(card(item));
  }
  if (decided.length) {
    const details = add(queue, "details");
    add(details, "summary", "", `Decided (${decided.length})`);
    for (const item of decided) details.append(card(item, true));
  }
}

function card(item, compact) {
  const node = add(document.createDocumentFragment(), "article", "card");
  const head = add(node, "header");
  add(head, "span", "pill " + (item.recommendation || ""), recommendationLabel(item.recommendation));
  const score = item.score == null ? item.status : `${item.status} · score ${item.score}`;
  add(head, "span", "meta", score);
  add(node, "h4", "", item.summary);
  add(node, "p", "quiet", item.id);
  if (!compact) {
    add(node, "p", "", `Action: ${item.action}`);
    add(node, "p", "quiet", `Rollback: ${item.rollback}`);
    if (item.sources && item.sources.length) {
      add(node, "p", "quiet", `Sources: ${item.sources.join(", ")}`);
    }
    if (item.related && item.related.length) {
      add(node, "p", "quiet", `Earlier decisions: ${item.related.join(", ")}`);
    }
    if (item.side_effects && item.side_effects.summary) {
      add(node, "p", "quiet", `If applied: ${item.side_effects.summary}`);
    }
    if (item.assumption_note) {
      add(node, "p", "quiet", item.assumption_note);
    }
    const actions = add(node, "div", "actions");
    const authorize = add(actions, "button", "primary", "Authorize this task");
    authorize.type = "button";
    authorize.dataset.action = "authorize";
    authorize.dataset.id = item.id;
    const reason = add(actions, "input", "deny-reason");
    reason.placeholder = "Reason if you deny it";
    reason.setAttribute("aria-label", `Reason for denying ${item.id}`);
    const deny = add(actions, "button", "danger", "Deny");
    deny.type = "button";
    deny.dataset.action = "deny";
    deny.dataset.id = item.id;
  } else {
    const who = item.decided_by ? ` by ${item.decided_by}` : "";
    const via = item.via === "full_task" ? " via full task" : "";
    add(node, "p", "quiet", `${item.status}${who}${via}`);
    if (item.side_effects && item.side_effects.summary) {
      add(node, "p", "quiet", `If applied: ${item.side_effects.summary}`);
    }
    if (item.assumption_note) {
      add(node, "p", "quiet", item.assumption_note);
    }
  }
  return node;
}

function renderClear(paths) {
  clearPaths.replaceChildren();
  if (!paths.length) return;
  const block = add(clearPaths, "div", "clear");
  add(block, "h3", "", "Clear paths");
  add(block, "p", "quiet", "These grants produced no task. Just-in-time privilege stays off the queue when activation requires approval or MFA.");
  const list = add(block, "ul");
  for (const path of paths) {
    let posture = path.standing ? "standing" : "just-in-time";
    if (path.activation) posture += `, ${path.activation}`;
    add(list, "li", "", `${path.principal_name} → ${path.resource_name} · ${path.permission} · ${posture}`);
  }
}

function renderAudit(events) {
  auditLog.replaceChildren();
  if (!events.length) {
    add(auditLog, "p", "empty", "No events yet.");
    return;
  }
  for (const event of events) {
    const article = add(auditLog, "article", "event");
    add(article, "p", "kicker", `${event.id}  ${event.agent}  ${event.kind}`);
    add(article, "p", "", event.message);
    if (event.sources && event.sources.length) {
      add(article, "p", "kicker", `Sources ${event.sources.join(", ")}`);
    }
  }
  auditLog.scrollTop = auditLog.scrollHeight;
}

function agentState(agent) {
  if (agent.pending > 0) return "waiting";
  if (agent.authorized + agent.denied > 0) return "decided";
  return "idle";
}

function statusLabel(agent) {
  if (agent.pending > 0) return "Waiting on a person";
  if (agent.authorized + agent.denied > 0) return "Decided";
  return "Idle";
}

function recommendationLabel(value) {
  if (value === "auto") return "Recommends authorizing";
  if (value === "approve") return "Asks you to decide";
  if (value === "watch") return "Watch";
  if (value === "required") return "Required step";
  return value || "Task";
}

function titleCase(value) {
  return value.charAt(0).toUpperCase() + value.slice(1);
}

function actor() {
  return actorInput.value.trim();
}

function note() {
  return noteInput.value.trim();
}

function showError(message) {
  banner.hidden = false;
  banner.textContent = message;
}

function hideError() {
  banner.hidden = true;
  banner.textContent = "";
}

function setDisabled(value) {
  for (const button of document.querySelectorAll("button")) button.disabled = value;
}

function add(parent, tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text != null && text !== "") node.textContent = text;
  if (parent) parent.appendChild(node);
  return node;
}
