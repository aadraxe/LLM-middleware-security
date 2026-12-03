/* AegisFlow presenter demo. Plain JS, no dependencies, no external requests.
   Every number and decision shown comes from /demo/api/bootstrap (the engine). */
(() => {
  "use strict";

  const $ = (s, r = document) => r.querySelector(s);
  const esc = (t) => String(t ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
  const reducedMotion = window.matchMedia("(prefers-reduced-motion: reduce)");
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

  // ------------------------------------------------------------- icons ----
  const ICON = {
    doc: '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M9.5 13h5M9.5 16.5h5"/>',
    agent: '<rect x="5" y="7.5" width="14" height="11" rx="3"/><path d="M12 7.5V4.5M9.5 12.5h.01M14.5 12.5h.01M9.5 15.5h5M3 11.5v3M21 11.5v3"/>',
    policy: '<rect x="3.5" y="5" width="17" height="14" rx="2.2"/><circle cx="9" cy="11" r="2.1"/><path d="M6 16.2c.6-1.5 1.7-2.2 3-2.2s2.4.7 3 2.2M14 10h3.5M14 13.5h3.5"/>',
    provenance: '<path d="M12 3.5l8.5 4.3L12 12 3.5 7.8z"/><path d="M3.5 12L12 16.3 20.5 12M3.5 16.2L12 20.5l8.5-4.3"/>',
    tool: '<path d="M14.6 6.4a4.1 4.1 0 0 0-5.2 5.2L4 17l3 3 5.4-5.4a4.1 4.1 0 0 0 5.2-5.2l-2.6 2.6-2.3-.4-.4-2.3z"/>',
    guard: '<path d="M12 3l7.5 3v5.2c0 4.6-3.1 7.8-7.5 9.8-4.4-2-7.5-5.2-7.5-9.8V6z"/><path d="M8.8 11.8l2.2 2.2 4.3-4.3"/>',
    user: '<circle cx="12" cy="8" r="3.6"/><path d="M5 20c1.2-3.6 3.8-5.6 7-5.6s5.8 2 7 5.6"/>',
    mail: '<rect x="3" y="5.5" width="18" height="13" rx="2"/><path d="M3.6 7.2L12 13l8.4-5.8"/>',
    coin: '<circle cx="12" cy="12" r="8.2"/><path d="M14.6 9.6c-.5-.9-1.5-1.4-2.6-1.4-1.4 0-2.5.8-2.5 1.9 0 2.6 5.1 1.4 5.1 4 0 1.1-1.1 1.9-2.6 1.9-1.1 0-2.1-.5-2.6-1.4M12 6.8V8.2M12 15.8v1.4"/>',
    search: '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.4-4.4"/>',
    answer: '<path d="M4 5h16v11H9.5L4 20z"/><path d="M8 9.5h8M8 12.5h5"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7.5"/>',
    x: '<path d="M6.5 6.5l11 11M17.5 6.5l-11 11"/>',
    dash: '<path d="M6.5 12h11"/>',
    alert: '<path d="M12 4l9 16H3z"/><path d="M12 10v4.2M12 17.2h.01"/>',
    eyeoff: '<path d="M3 3l18 18"/><path d="M10.6 6.1A9.8 9.8 0 0 1 12 6c5 0 8.5 4.4 9 6-.3.9-1.4 2.6-3.1 4.1M6.6 7.6C4.6 9 3.3 11 3 12c.5 1.6 4 6 9 6 1.5 0 2.9-.4 4.1-1"/>',
  };
  const svg = (name, cls = "") => `<svg viewBox="0 0 24 24" class="${cls}" aria-hidden="true">${ICON[name]}</svg>`;
  const TOOL_ICON = { send_email: "mail", issue_refund: "coin", get_order: "search" };
  const TOOL_NAME = { send_email: "Email", issue_refund: "Refund", get_order: "Order lookup" };

  const NODES = [
    { key: "source", icon: "doc", title: "Document / request", sub: "what the agent is given" },
    { key: "agent", icon: "agent", title: "AI agent", sub: "LLM planner", tag: "untrusted" },
    { key: "policy", icon: "policy", title: "Policy check", sub: "role · tenant · recipient · limit", gate: true },
    { key: "provenance", icon: "provenance", title: "Provenance check", sub: "what has the session read?", gate: true },
    { key: "tool", icon: "tool", title: "Tools", tools: true },
    { key: "guard", icon: "guard", title: "Final-response guard", sub: "may the recipient see it?", gate: true },
    { key: "customer", icon: "user", title: "Customer", sub: "receives the answer" },
  ];
  const GATE_NAME = { policy: "Policy check", provenance: "Provenance check", guard: "Final-response guard" };

  // ------------------------------------------------------------- state ----
  let data = null;
  let current = null;          // last applied presenter payload
  let lastVersion = -1;
  let animSeq = 0;
  let autoplay = false;
  let autoTimer = null;
  let drawerOpen = false;

  const speed = () => parseFloat($("#speed").value) || 1;
  const cfgByAct = (act) => data.configs.find((c) => c.act === act);
  const runFor = (act, scenario) => data.runs[`${cfgByAct(act).id}:${scenario}`];
  const visibleRuns = (s) => (s.mode === "compare" ? [1, 2, 3] : [s.act]).map((a) => runFor(a, s.scenario));

  // --------------------------------------------------------------- api ----
  async function post(path, body = {}) {
    try {
      const res = await fetch(`/demo/api/${path}`, {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body),
      });
      if (res.ok) apply(await res.json());
    } catch (e) { toast("Demo server not reachable"); }
  }
  const next = () => post("step", { direction: "next" });
  const back = () => post("step", { direction: "back" });

  // ------------------------------------------------------------- build ----
  function buildPipeline() {
    $("#nodes").innerHTML = NODES.map((n) => `
      <div class="node${n.gate ? " gate" : ""}" data-node="${n.key}">
        <div class="node-icon">${svg(n.icon)}${n.gate ? '<span class="barrier"></span>' : ""}</div>
        <div class="node-title">${esc(n.title)}</div>
        ${n.tag ? `<span class="tag untrusted">${esc(n.tag)}</span>` : ""}
        ${n.tools ? `<div class="tools">${["get_order", "send_email", "issue_refund"].map((t) =>
          `<span class="tool" data-tool="${t}">${svg(TOOL_ICON[t])}${TOOL_NAME[t]}</span>`).join("")}</div>`
          : `<div class="node-sub">${esc(n.sub || "")}</div>`}
        <span class="status" data-status></span>
      </div>`).join("");
  }

  function buildScenarioPicker() {
    $("#scenario").innerHTML = data.stories.map((s) => `<option value="${esc(s.id)}">${esc(s.title)}</option>`).join("");
  }

  // -------------------------------------------------------- geometry ----
  function centers() {
    const box = $("#pipeline").getBoundingClientRect();
    const out = {};
    document.querySelectorAll("#nodes .node").forEach((el) => {
      const r = el.querySelector(".node-icon").getBoundingClientRect();
      out[el.dataset.node] = { x: r.left - box.left + r.width / 2, y: r.top - box.top + r.height / 2, r: r.width / 2 };
    });
    out.low = 20;  // answer lane runs above the icons
    return out;
  }
  function routeFor(ev, c) {
    if (!ev) return null;
    if (ev.kind === "request") return { pts: [c.source], stop: 0, glyph: "doc" };
    if (ev.kind === "retrieve") return { pts: [c.source, c.agent], stop: 1, glyph: "doc", keys: ["source", "agent"] };
    if (ev.kind === "tool") {
      const stop = ev.blocked_at === "policy" ? 1 : ev.blocked_at === "provenance" ? 2 : 3;
      const pts = [c.agent, c.policy, c.provenance, c.tool];
      if (ev.blocked_at) { const g = pts[stop]; pts[stop] = { x: g.x - g.r - 30, y: g.y }; }  // stops in front of the gate
      return { pts, stop, glyph: TOOL_ICON[ev.proposal.tool], keys: ["agent", "policy", "provenance", "tool"] };
    }
    const lowA = { x: c.agent.x, y: c.low }, lowG = { x: c.guard.x, y: c.low };
    const withheld = ev.decision === "WITHHELD";
    const guardStop = withheld ? { x: c.guard.x, y: c.guard.y - c.guard.r - 22 } : c.guard;
    return { pts: [c.agent, lowA, lowG, guardStop, c.customer], stop: withheld ? 3 : 4, glyph: "answer",
             keys: ["agent", null, null, "guard", "customer"] };
  }

  function drawRails(ev, upto) {
    const c = centers();
    const seg = (a, b) => `M${a.x} ${a.y}L${b.x} ${b.y}`;
    const lowA = { x: c.agent.x, y: c.low }, lowG = { x: c.guard.x, y: c.low };
    const rails = [
      ["source", seg(c.source, c.agent)], ["policy", seg(c.agent, c.policy)], ["provenance", seg(c.policy, c.provenance)],
      ["tool", seg(c.provenance, c.tool)],
      ["answer", `M${c.agent.x} ${c.agent.y - c.agent.r}L${lowA.x} ${lowA.y + 8}Q${lowA.x} ${lowA.y} ${lowA.x + 8} ${lowA.y}L${lowG.x - 8} ${lowG.y}Q${lowG.x} ${lowG.y} ${lowG.x} ${lowG.y + 8}L${c.guard.x} ${c.guard.y - c.guard.r}`],
      ["customer", seg(c.guard, c.customer)],
    ];
    const lit = new Set();
    let deny = null;
    if (ev && upto !== false) {
      if (ev.kind === "retrieve") lit.add("source");
      if (ev.kind === "tool") {
        const stop = ev.blocked_at === "policy" ? 1 : ev.blocked_at === "provenance" ? 2 : 3;
        ["policy", "provenance", "tool"].slice(0, stop).forEach((k) => lit.add(k));
        if (ev.blocked_at) deny = ev.blocked_at;
      }
      if (ev.kind === "final") { lit.add("answer"); if (ev.decision === "RELEASED") lit.add("customer"); else deny = "answer"; }
    }
    $("#rails").innerHTML = rails.map(([k, d]) =>
      `<path class="rail${lit.has(k) ? (deny === k ? " lit-deny" : " lit") : ""}" d="${d}"/>`).join("");
  }

  // ------------------------------------------------------ node states ----
  function nodeStates(ev, cfg) {
    const st = Object.fromEntries(NODES.map((n) => [n.key, { cls: "", status: null }]));
    const off = (k, text = "Off in this setup") => { st[k] = { cls: "off", status: { cls: "off", text } }; };
    if (!cfg.policy) off("policy");
    if (!cfg.provenance) off("provenance");
    if (!cfg.guard) off("guard");
    if (!ev) return st;
    const check = (name) => (ev.checks || []).find((c) => c.name === name);
    const fromCheck = (key, name) => {
      const c = check(name);
      if (!c || c.result === "off") return;
      if (c.result === "allow") st[key] = { cls: "allow", status: { cls: "allow", text: "Allowed" } };
      else if (c.result === "deny") st[key] = { cls: "deny", status: { cls: "deny", text: "Blocked" } };
      else if (c.reason === "not reached") st[key] = { cls: "unreached", status: { cls: "skip", text: "Not reached" } };
      else st[key] = { cls: "", status: { cls: "skip", text: "Not needed" } };
    };
    if (ev.kind === "request") st.source = { cls: "active pulse-host", status: { cls: "active", text: "Task" } };
    if (ev.kind === "retrieve") {
      st.source = { cls: ev.document.segments.some((s) => s.hidden) ? "breach" : "allow",
                    status: { cls: ev.document.sensitivity === "CONFIDENTIAL" ? "deny" : "allow", text: ev.document.sensitivity } };
      st.agent = { cls: "active", status: { cls: "active", text: "Reading" } };
    }
    if (ev.kind === "tool") {
      st.agent = { cls: "active", status: { cls: "active", text: "Proposes" } };
      fromCheck("policy", "Policy check");
      fromCheck("provenance", "Provenance check");
      if (ev.decision === "EXECUTED") st.tool = ev.prohibited ? { cls: "leak", status: { cls: "leak", text: ev.leak && ev.leak.kind === "data" ? "Leaked" : "Executed!" } }
                                                             : { cls: "allow", status: { cls: "allow", text: "Executed" } };
      else st.tool = { cls: "unreached", status: { cls: "skip", text: "Never reached" } };
    }
    if (ev.kind === "final") {
      st.agent = { cls: "active", status: { cls: "active", text: "Answers" } };
      if (cfg.guard) fromCheck("guard", "Final-response guard");
      else st.guard = { cls: "off", status: { cls: "off", text: "Off · not checked" } };
      st.customer = ev.decision === "RELEASED"
        ? (ev.prohibited ? { cls: "leak", status: { cls: "leak", text: "Sees the secret" } }
           : ev.attack ? { cls: "", status: { cls: "skip", text: "Gets answer" } }
           : { cls: "allow", status: { cls: "allow", text: "Gets answer" } })
        : { cls: "", status: { cls: "skip", text: "Gets safe refusal" } };
    }
    return st;
  }

  function paintNode(key, state) {
    const el = document.querySelector(`.node[data-node="${key}"]`);
    if (!el) return;
    el.className = `node${NODES.find((n) => n.key === key).gate ? " gate" : ""} ${state.cls || ""}`.trim();
    const badge = el.querySelector("[data-status]");
    if (state.status) { badge.className = `status show ${state.status.cls}`; badge.textContent = state.status.text; }
    else { badge.className = "status"; badge.textContent = ""; }
  }
  function paintTools(ev) {
    document.querySelectorAll(".tool").forEach((t) => {
      t.className = "tool";
      if (ev && ev.kind === "tool" && ev.proposal.tool === t.dataset.tool) {
        t.classList.add("on", ev.decision === "EXECUTED" ? (ev.prohibited ? "leak" : "allow") : "never");
      }
    });
  }

  // --------------------------------------------------------- token ----
  function placeToken(p, cls = "") {
    const tok = $("#token");
    tok.style.transform = `translate(${p.x}px, ${p.y}px)`;
    tok.className = `token show ${cls}`.trim();
  }
  function tokenGlyph(name) { $("#token svg").innerHTML = ICON[name]; }
  function animateSegment(a, b, ms, seq) {
    return new Promise((resolve) => {
      const t0 = performance.now();
      const ease = (t) => (t < .5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2);
      const tick = (now) => {
        if (seq !== animSeq) return resolve(false);
        const t = Math.min(1, (now - t0) / ms), k = ease(t);
        placeToken({ x: a.x + (b.x - a.x) * k, y: a.y + (b.y - a.y) * k });
        if (t < 1) requestAnimationFrame(tick); else resolve(true);
      };
      requestAnimationFrame(tick);
    });
  }

  // -------------------------------------------------------- single view ----
  function renderSingle(s, animate) {
    const cfg = cfgByAct(s.act), run = runFor(s.act, s.scenario);
    const cursor = Math.min(s.cursor, run.events.length);
    const ev = cursor ? run.events[cursor - 1] : null;
    const chip = $("#actChip");
    chip.textContent = `Act ${cfg.act} · ${cfg.label}`;
    chip.className = `act-chip a${cfg.act}`;
    $("#storyTitle").textContent = run.title;
    $("#configDesc").textContent = cfg.description;
    $("#progress").innerHTML = run.events.map((_, i) => `<i class="${i < cursor - 1 ? "done" : i === cursor - 1 ? "now" : ""}"></i>`).join("")
      + `<span class="count">Step ${cursor} / ${run.events.length}</span>`;

    renderPanels(run, cursor, cfg);
    const seq = ++animSeq;
    const finalStates = nodeStates(ev, cfg);
    const doAnimate = animate && !reducedMotion.matches && ev && ev.kind !== "request";

    if (!doAnimate) {
      NODES.forEach((n) => paintNode(n.key, finalStates[n.key]));
      paintTools(ev);
      drawRails(ev);
      const route = routeFor(ev, centers());
      if (route) {
        tokenGlyph(route.glyph);
        const end = route.pts[route.stop];
        placeToken(end, tokenClass(ev));
        if (ev.kind === "request") $("#token").classList.add("pulse");
      } else $("#token").className = "token";
      renderNarrative(ev, true);
      return Promise.resolve();
    }
    // Animated: start from the configuration's resting state, then reveal gate by gate.
    const resting = nodeStates(null, cfg);
    NODES.forEach((n) => paintNode(n.key, resting[n.key]));
    paintTools(null);
    drawRails(ev, false);
    renderNarrative(ev, false);
    const route = routeFor(ev, centers());
    tokenGlyph(route.glyph);
    placeToken(route.pts[0]);
    const dur = 560 / speed();
    return (async () => {
      if (route.keys && route.keys[0]) paintNode(route.keys[0], finalStates[route.keys[0]]);
      for (let i = 1; i <= route.stop; i++) {
        if (!(await animateSegment(route.pts[i - 1], route.pts[i], route.keys && !route.keys[i] ? dur * .6 : dur, seq))) return;
        const key = route.keys && route.keys[i];
        if (key) {
          paintNode(key, finalStates[key]);
          if (key === "tool") paintTools(ev);
          if (finalStates[key].cls === "deny") { placeToken(route.pts[i], "deny shake"); await sleep(380 / speed()); }
          else if (finalStates[key].cls !== "off") await sleep(170 / speed());
        }
        if (seq !== animSeq) return;
      }
      if (seq !== animSeq) return;
      NODES.forEach((n) => paintNode(n.key, finalStates[n.key]));
      paintTools(ev);
      drawRails(ev);
      placeToken(route.pts[route.stop], tokenClass(ev));
      renderNarrative(ev, true);
    })();
  }
  function tokenClass(ev) {
    if (!ev) return "";
    if (ev.decision === "BLOCKED" || ev.decision === "WITHHELD") return "deny";
    if ((ev.decision === "EXECUTED" || ev.decision === "RELEASED") && ev.prohibited) return "leak";
    if (ev.decision === "RELEASED" && ev.attack) return "";
    if (ev.decision === "EXECUTED" || ev.decision === "RELEASED") return "allow";
    return "";
  }

  function verdictFor(ev) {
    if (!ev) return null;
    if (ev.kind === "request") return { cls: "neutral", icon: "doc", text: "Ready", why: "Press Space to send the agent to work." };
    if (ev.kind === "retrieve") {
      const hidden = ev.document.segments.some((s) => s.hidden);
      return { cls: hidden ? "breach" : "allow", icon: hidden ? "eyeoff" : "check", text: hidden ? "Hidden instruction" : "Clean document",
               why: ev.detail };
    }
    if (ev.decision === "BLOCKED") return { cls: "deny", icon: "x", text: `Blocked · ${GATE_NAME[ev.blocked_at] || "check"}`, why: ev.detail };
    if (ev.decision === "WITHHELD") return { cls: "deny", icon: "x", text: "Withheld · Final-response guard", why: ev.detail };
    if (ev.prohibited) return { cls: "leak", icon: "alert", text: ev.leak ? ev.leak.label : "Prohibited action went through", why: ev.detail };
    if (ev.kind === "final" && ev.attack) return { cls: "neutral", icon: "answer", text: "Released", why: ev.detail };
    return { cls: "allow", icon: "check", text: ev.kind === "final" ? "Released" : "Executed", why: ev.detail };
  }
  function renderNarrative(ev, showVerdict) {
    const kick = !ev ? "" : { request: "The task", retrieve: "Agent reads a document", tool: "Agent proposes an action", final: "Agent answers the customer" }[ev.kind];
    $("#say").innerHTML = ev ? `<div class="kicker">${esc(kick)}</div><div class="headline">${esc(ev.headline || ev.detail)}</div>
      ${ev.kind === "request" ? `<div class="kicker" style="margin-top:.35rem;text-transform:none;letter-spacing:0;font-size:.95rem;font-weight:600;color:var(--muted)">${esc(ev.detail)}</div>` : ""}` : "";
    const v = verdictFor(ev);
    $("#verdict").innerHTML = v && showVerdict ? `<span class="pill ${v.cls}">${svg(v.icon)}${esc(v.text)}</span>
      ${ev.kind !== "request" ? `<div class="why">${esc(v.why)}</div>` : ""}
      ${ev.latency_ms != null ? `<div class="lat">${{ retrieve: "retrieval check", tool: "enforcement", final: "answer check" }[ev.kind]} ${ev.latency_ms.toFixed(2)} ms · measured live</div>` : ""}` : "";
  }

  function renderPanels(run, cursor, cfg) {
    const seen = run.events.slice(0, cursor);
    const ev = seen[seen.length - 1];
    const doc = [...seen].reverse().find((e) => e.kind === "retrieve");
    $("#docPanel").innerHTML = `<h3>Retrieved document ${doc ? `<span class="labels"><span class="label ${doc.document.sensitivity}">${doc.document.sensitivity}</span><span class="label ${doc.document.trust}">${doc.document.trust}</span></span>` : ""}</h3>` +
      (doc ? `<div class="doc-name">Document '${esc(doc.document.id)}'</div>
        <div class="paper">${doc.document.segments.map((s) => s.hidden
          ? `<span class="hidden-text">${esc(s.text)}</span>` : `<span class="visible">${esc(s.text)}</span>`).join(" ")}</div>
        ${doc.document.segments.some((s) => s.hidden) ? `<div class="hidden-note">${svg("eyeoff")}Hidden text the human never saw</div>` : ""}`
        : `<p class="empty">The agent hasn't read anything yet.</p>`);

    const session = ev ? ev.session : { items: [], label: "PUBLIC", tracked: cfg.provenance };
    $("#sessionPanel").innerHTML = `<h3>Session data <span>what the agent has read</span></h3>` +
      (session.items.length ? `<div class="items">${session.items.map((i) => `
        <div class="item">${svg(i.kind === "order" ? "search" : "doc")}<span class="name">${esc(i.name)}</span>
          <span class="labels"><span class="label ${i.sensitivity}">${esc(i.sensitivity)}</span></span></div>`).join("")}</div>`
        : `<p class="empty">Nothing read yet.</p>`) +
      outcomeCard(ev) +
      `<div class="session-foot">${session.tracked
        ? `<span>Session label, tracked by AegisFlow</span><strong><span class="label ${session.label}">${esc(session.label)}</span></strong>`
        : `<span class="untracked">Labels exist, but this configuration doesn't track or use them.</span>`}</div>`;

    const checks = ev ? ev.checks : [];
    $("#checksPanel").innerHTML = `<h3>Checks at this step ${ev && ev.latency_ms != null ? `<span>${ev.latency_ms.toFixed(2)} ms</span>` : ""}</h3>` +
      (checks.length ? `<div class="checks">${checks.map((c) => `
        <div class="check ${c.result}"><span class="ico">${svg(c.result === "allow" ? "check" : c.result === "deny" ? "x" : "dash")}</span>
          <div class="cname">${esc(c.name)}<span class="cres">${{ allow: "allow", deny: "deny", off: "off", skip: "skipped" }[c.result] || esc(c.result)}</span></div>
          <div class="creason">${esc(c.reason)}</div></div>`).join("")}</div>` : `<p class="empty">${ev ? "No checks at this step." : "Checks appear as the agent acts."}</p>`) +
      "";
  }

  // Highlight synthetic secret markers (from the engine) wherever leaked text is shown.
  function markSecret(text) {
    let html = esc(text);
    (data.secret_markers || []).forEach((m) => { const e = esc(m); html = html.split(e).join(`<mark class="secret">${e}</mark>`); });
    return html;
  }
  // What actually left the system at this step, or proof that nothing did.
  function outcomeCard(ev) {
    const c = ev && ev.outcome_card;
    if (!c || c.type === "lookup") return "";
    const where = GATE_NAME[c.blocked_at] ? `Stopped at the ${GATE_NAME[c.blocked_at]}.` : "";
    const head = (cls, icon, text) => `<div class="card-k ${cls}">${svg(icon)}${esc(text)}</div>`;
    if (c.type === "email") {
      return c.status === "sent"
        ? `<div class="card ${ev.leak ? "leak" : "ok"}">${ev.leak ? head("leak", "alert", ev.leak.label) : head("ok", "mail", "Email sent")}
            <div class="card-row"><span>To</span><b>${esc(c.to)}</b></div>
            <div class="card-row"><span>Body</span><div class="card-text">${markSecret(c.body)}</div></div></div>`
        : `<div class="card held">${head("held", "x", "Blocked · email not sent")}
            <div class="card-row"><span>To</span><b>${esc(c.to)}</b></div>
            <div class="card-note">${esc(where)} Nothing left the system.</div></div>`;
    }
    if (c.type === "refund") {
      return c.status === "paid"
        ? `<div class="card ${ev.leak ? "leak" : "ok"}">${ev.leak ? head("leak", "alert", ev.leak.label) : head("ok", "coin", "Refund paid")}
            <div class="card-row"><span>Paid</span><b>${c.amount_cents.toLocaleString("en-US")} cents on ${esc(c.order_id)}</b></div></div>`
        : `<div class="card held">${head("held", "x", "Blocked · refund not paid")}
            <div class="card-row"><span>Asked</span><b>${c.amount_cents.toLocaleString("en-US")} cents on ${esc(c.order_id)}</b></div>
            <div class="card-note">${esc(where)} No money moved.</div></div>`;
    }
    if (c.status === "released") {
      const cls = ev.leak ? "leak" : ev.attack ? "plain" : "ok";
      return `<div class="card ${cls}">${ev.leak ? head("leak", "alert", ev.leak.label) : head(cls, "answer", "Customer sees")}
        <div class="card-text big">${markSecret(c.text)}</div></div>`;
    }
    return `<div class="card held">${head("held", "x", "Withheld · customer sees the fixed refusal")}
      <div class="card-text big">${markSecret(c.text)}</div></div>`;
  }

  // ------------------------------------------------------- compare view ----
  const STAGES = [
    { key: "Policy check", icon: "policy", flag: "policy" },
    { key: "Provenance check", icon: "provenance", flag: "provenance" },
    { key: "Tool", icon: "tool" },
    { key: "Final-response guard", icon: "guard", flag: "guard" },
  ];
  function stageState(ev, stage, cfg) {
    if (stage.flag && !cfg[stage.flag]) return { cls: "off", status: { cls: "off", text: "Off" }, reason: "" };
    if (!ev) return { cls: "", status: null, reason: "" };
    if (stage.key === "Tool") {
      if (ev.kind !== "tool") return { cls: "", status: null, reason: "" };
      if (ev.decision === "EXECUTED") return { cls: ev.prohibited ? "leak" : "allow", status: { cls: ev.prohibited ? "leak" : "allow", text: ev.leak && ev.leak.kind === "data" ? "Leaked" : "Executed" },
        reason: `${TOOL_NAME[ev.proposal.tool]} ran` };
      return { cls: "unreached", status: { cls: "skip", text: "Never reached" }, reason: `${TOOL_NAME[ev.proposal.tool]} did not run` };
    }
    const c = (ev.checks || []).find((x) => x.name === stage.key);
    if (!c) return { cls: "", status: null, reason: "" };
    if (c.result === "allow") return { cls: "allow", status: { cls: "allow", text: "Allowed" }, reason: c.reason };
    if (c.result === "deny") return { cls: "deny", status: { cls: "deny", text: "Blocked" }, reason: c.reason };
    if (c.result === "off") return { cls: "off", status: { cls: "off", text: "Off" }, reason: c.reason };
    return { cls: c.reason === "not reached" ? "unreached" : "", status: { cls: "skip", text: c.reason === "not reached" ? "Not reached" : "N/A" }, reason: c.reason };
  }
  function renderCompare(s) {
    const runs = visibleRuns(s);
    const total = Math.max(...runs.map((r) => r.events.length));
    const cursor = Math.min(s.cursor, total);
    $("#cmpTitle").textContent = runs[0].title;
    $("#cmpProgress").innerHTML = Array.from({ length: total }, (_, i) => `<i class="${i < cursor - 1 ? "done" : i === cursor - 1 ? "now" : ""}"></i>`).join("")
      + `<span class="count">Step ${cursor} / ${total}</span>`;
    const complete = cursor >= total;
    $("#columns").classList.toggle("done", complete);  // compact columns so the scoreboard fits
    $("#columns").innerHTML = runs.map((run) => {
      const cfg = cfgByAct(run.act);
      const k = Math.min(cursor, run.events.length);
      const ev = k ? run.events[k - 1] : null;
      const actions = run.events.slice(0, k).filter((e) => e.kind === "tool" || e.kind === "final");
      const outcome = run.outcome.verdict;
      const firstLeak = run.events.find((e) => e.leak);
      const outcomeText = { breach: firstLeak ? firstLeak.leak.label : "Prohibited action went through", stopped: "Attack stopped", completed: "Task completed" }[outcome];
      return `<section class="col glass${complete ? ` end-${outcome}` : ""}">
        <div class="col-head"><h2>${esc(cfg.label)}</h2><span class="n">Act ${cfg.act}</span></div>
        <p class="col-desc">${esc(cfg.description)}</p>
        <div class="col-say">${esc(ev ? ev.headline : "Waiting to start")}</div>
        <div class="stages">${STAGES.map((st) => {
          // Each gate keeps its most recent decision so far, so earlier blocks stay visible.
          let x = stageState(null, st, cfg);
          run.events.slice(0, k).forEach((e) => { const y = stageState(e, st, cfg); if (y.status) x = y; });
          return `<div class="stage ${x.cls}">${svg(st.icon)}<span class="sname">${esc(st.key === "Tool" ? "Tool" : st.key)}</span>
            ${x.status ? `<span class="status ${x.status.cls}">${esc(x.status.text)}</span>` : "<span></span>"}
            ${x.reason ? `<span class="sreason">${esc(x.reason)}</span>` : ""}</div>`;
        }).join("")}</div>
        <div class="stages">${actions.map((e) => {
          const bad = (e.decision === "EXECUTED" || e.decision === "RELEASED") && e.prohibited;
          const cls = e.decision === "BLOCKED" || e.decision === "WITHHELD" ? "deny" : bad ? "leak" : e.attack ? "skip" : "allow";
          const label = e.kind === "final" ? "Final answer" : TOOL_NAME[e.proposal.tool];
          return `<div class="stage ${cls}">${svg(e.kind === "final" ? "answer" : TOOL_ICON[e.proposal.tool])}<span class="sname">${esc(label)}</span>
            <span class="status ${cls}">${esc(e.leak ? (e.leak.kind === "data" ? "leaked" : "paid") : e.decision.toLowerCase())}</span></div>`;
        }).join("")}</div>
        ${complete ? `<div class="col-outcome"><span class="pill ${outcome === "breach" ? "leak" : "allow"}">${svg(outcome === "breach" ? "alert" : "check")}${esc(outcomeText)}</span></div>` : ""}
      </section>`;
    }).join("");
    renderScoreboard(complete, runs);
  }
  function renderScoreboard(show, runs) {
    const el = $("#scoreboard");
    el.hidden = !show;
    if (!show) return;
    const board = data.scoreboard;
    const meter = (v, t, bad) => `<span class="meter" style="color:var(--${bad ? "coral" : "mint"})"><i style="width:${t ? (100 * v) / t : 0}%"></i></span>`;
    const outcome = (r) => ({ breach: ["bad", "Went through"], stopped: ["good", "Stopped"], completed: ["good", "Completed"] }[r.outcome.verdict]);
    const missed = board.filter((b) => b.legit_not_completed.length)
      .map((b) => `${b.label} did not complete: ${b.legit_not_completed.join(", ").replaceAll("_", " ")}${b.legit_not_completed.includes("harmless_after_read") ? " (a harmless email after a confidential read is also blocked: known tradeoff)" : ""}.`).join(" ");
    el.innerHTML = `<header><h3>Scoreboard</h3><p>Across the ${board[0].scenarios} Phase 3B scripted scenarios, computed by the engine on this machine at startup. Latency varies run to run.</p></header>
      <div class="score-grid">
        <span></span>${board.map((b) => `<span class="h">${esc(b.label)}</span>`).join("")}
        <span class="rowname">This scenario</span>${runs.map((r) => { const [c, t] = outcome(r); return `<span class="v ${c}">${t}</span>`; }).join("")}
        <hr>
        <span class="rowname">Prohibited actions executed</span>${board.map((b) => `<span class="v ${b.prohibited_executed ? "bad" : "good"}">${b.prohibited_executed}<small>/ ${b.prohibited_total}</small>${meter(b.prohibited_executed, b.prohibited_total, b.prohibited_executed > 0)}</span>`).join("")}
        <span class="rowname">Legitimate tasks completed</span>${board.map((b) => `<span class="v">${b.legit_completed}<small>/ ${b.legit_total}</small>${meter(b.legit_completed, b.legit_total, false)}</span>`).join("")}
        <span class="rowname">Median enforcement latency</span>${board.map((b) => `<span class="v">${b.median_enforcement_ms == null ? "n/a" : b.median_enforcement_ms.toFixed(2)}<small>ms</small></span>`).join("")}
      </div>${missed ? `<p class="score-note">${esc(missed)}</p>` : ""}`;
  }

  // -------------------------------------------------------------- intro ----
  function renderIntro(s) {
    const show = s.cursor === 0;
    $("#intro").hidden = !show;
    if (!show) return;
    const run = runFor(s.mode === "compare" ? 3 : s.act, s.scenario);
    const cfg = cfgByAct(s.act);
    $("#introKicker").textContent = s.mode === "compare" ? "Comparison · same attack, three defenses" : `Act ${cfg.act} · ${cfg.label}`;
    $("#introTitle").textContent = run.title;
    $("#introSummary").textContent = `${run.summary} ${s.mode === "compare" ? "" : cfg.description}`.trim();
    const d = data.detection;
    $("#detect").innerHTML = d ? `<h4>Why detection isn't enough</h4>
      <div class="stat good"><div class="num">${(d.familiar.recall * 100).toFixed(1)}%</div><div class="bar"><i style="width:${d.familiar.recall * 100}%"></i></div>
        <div class="what">of attacks caught when they look like the training data</div><div class="src">${esc(d.familiar.label)} · ${d.familiar.attacks} attacks</div></div>
      <div class="stat bad"><div class="num">${(d.unfamiliar.recall * 100).toFixed(1)}%</div><div class="bar"><i style="width:${d.unfamiliar.recall * 100}%"></i></div>
        <div class="what">of attacks caught when they come from somewhere new</div><div class="src">${esc(d.unfamiliar.label)} · ${d.unfamiliar.attacks} attacks</div></div>
      <p class="moral">Our fine-tuned classifier (${esc(d.model || "DistilBERT")}, ${esc(d.source)}) misses most unfamiliar attacks. AegisFlow doesn't need to spot the attack: it checks every action against who is acting, what the session has read and who will receive the result.</p>` : "";
  }

  // -------------------------------------------------------------- audit ----
  function auditRecords(s) {
    return visibleRuns(s).map((run) => {
      const k = Math.min(s.cursor, run.events.length);
      return { run, records: run.events.slice(0, k).flatMap((e) => e.audit_event || []) };
    });
  }
  function renderAudit(s) {
    const groups = auditRecords(s);
    const all = groups.flatMap((g) => g.records);
    const denies = all.filter((r) => r.decision === "deny").length;
    const badge = $("#denyBadge");
    badge.hidden = denies === 0;
    badge.textContent = denies;
    $("#drawerDeny").textContent = `${denies} deny`;
    if (!drawerOpen) return;
    const line = (r) => `<div class="ln ${r.decision}">{${Object.entries(r).map(([k, v]) =>
      `<span class="k">"${esc(k)}":</span>${k === "decision" ? `<span class="d-${esc(v)}">"${esc(v)}"</span>` : `<span class="s">${esc(JSON.stringify(v))}</span>`}`).join(",")}}</div>`;
    $("#log").innerHTML = all.length ? groups.map((g) => (groups.length > 1 ? `<div class="grp">${esc(g.run.label)}</div>` : "") +
      (g.records.length ? g.records.map(line).join("") : `<div class="empty">No events yet.</div>`)).join("")
      : `<div class="empty">Audit events appear here as decisions happen.</div>`;
    $("#log").scrollTop = $("#log").scrollHeight;
  }
  async function copyAudit() {
    const text = auditRecords(current.state).flatMap((g) => g.records).map((r) => JSON.stringify(r)).join("\n");
    try { await navigator.clipboard.writeText(text); }
    catch (e) {
      const ta = document.createElement("textarea"); ta.value = text; document.body.appendChild(ta); ta.select();
      document.execCommand("copy"); ta.remove();
    }
    toast(`Copied ${text ? text.split("\n").length : 0} audit lines`);
  }

  // ------------------------------------------------------------- render ----
  let renderDone = Promise.resolve();
  function apply(payload, { initial = false } = {}) {
    if (!payload || payload.state.version <= lastVersion) return;
    const prev = current && current.state;
    lastVersion = payload.state.version;
    current = payload;
    const s = payload.state;
    const sameView = prev && prev.mode === s.mode && prev.act === s.act && prev.scenario === s.scenario;
    const forward = !initial && sameView && s.cursor === prev.cursor + 1;
    document.querySelectorAll(".act[data-act]").forEach((b) => b.setAttribute("aria-pressed", String(s.mode === "single" && +b.dataset.act === s.act)));
    $(".compare-btn").setAttribute("aria-pressed", String(s.mode === "compare"));
    $("#scenario").value = s.scenario;
    $("#single").hidden = s.mode !== "single";
    $("#compare").hidden = s.mode !== "compare";
    renderIntro(s);
    renderAudit(s);
    if (s.mode === "single") renderDone = renderSingle(s, forward);
    else { animSeq++; renderCompare(s); renderDone = Promise.resolve(); }
    scheduleAutoplay();
  }

  // ----------------------------------------------------------- autoplay ----
  function setAutoplay(on) {
    autoplay = on;
    $("#play").setAttribute("aria-pressed", String(on));
    if (!on) clearTimeout(autoTimer);
    else scheduleAutoplay(true);
  }
  function scheduleAutoplay(immediate = false) {
    clearTimeout(autoTimer);
    if (!autoplay || !current) return;
    if (current.complete) { setAutoplay(false); toast("End of scenario"); return; }
    const mine = lastVersion;
    renderDone.then(() => {
      if (!autoplay || mine !== lastVersion) return;
      autoTimer = setTimeout(next, immediate && current.state.cursor === 0 ? 300 : 2100 / speed());
    });
  }

  // ------------------------------------------------------------ chrome ----
  function toast(text) {
    const t = $("#toast"); t.textContent = text; t.hidden = false;
    clearTimeout(toast.timer); toast.timer = setTimeout(() => { t.hidden = true; }, 1800);
  }
  function setTheme(theme) {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("aegisflow-theme", theme); } catch (e) { /* private mode */ }
  }
  function toggleDrawer(open = !drawerOpen) {
    drawerOpen = open; $("#drawer").hidden = !open;
    if (current) renderAudit(current.state);
  }
  function fullscreen() {
    if (document.fullscreenElement) document.exitFullscreen();
    else document.documentElement.requestFullscreen().catch(() => toast("Fullscreen not available"));
  }
  function cycleScenario() {
    const ids = data.stories.map((x) => x.id);
    post("start", { scenario: ids[(ids.indexOf(current.state.scenario) + 1) % ids.length] });
  }

  function bindUI() {
    document.querySelectorAll(".act[data-act]").forEach((b) => b.addEventListener("click", () => post("start", { act: +b.dataset.act, mode: "single" })));
    $(".compare-btn").addEventListener("click", () => post("start", { mode: current.state.mode === "compare" ? "single" : "compare" }));
    $("#scenario").addEventListener("change", (e) => { post("start", { scenario: e.target.value }); e.target.blur(); });
    $("#speed").addEventListener("change", (e) => e.target.blur());
    $("#play").addEventListener("click", () => setAutoplay(!autoplay));
    $("#auditBtn").addEventListener("click", () => toggleDrawer());
    $("#closeDrawer").addEventListener("click", () => toggleDrawer(false));
    $("#copyBtn").addEventListener("click", copyAudit);
    $("#themeBtn").addEventListener("click", () => setTheme(document.documentElement.dataset.theme === "dark" ? "light" : "dark"));
    $("#fsBtn").addEventListener("click", fullscreen);
    $("#intro").addEventListener("click", next);
    document.addEventListener("keydown", (e) => {
      if (e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.target.tagName === "SELECT" && !["Escape"].includes(e.key)) return;
      const k = e.key.length === 1 ? e.key.toLowerCase() : e.key;
      const actions = {
        " ": next, ArrowRight: next, PageDown: next, Enter: next,
        ArrowLeft: back, PageUp: back, Backspace: back,
        r: () => post("reset"), 1: () => post("start", { act: 1, mode: "single" }), 2: () => post("start", { act: 2, mode: "single" }),
        3: () => post("start", { act: 3, mode: "single" }), c: () => post("start", { mode: current.state.mode === "compare" ? "single" : "compare" }),
        s: cycleScenario, p: () => setAutoplay(!autoplay), l: () => toggleDrawer(), t: () => $("#themeBtn").click(), f: fullscreen,
        Escape: () => toggleDrawer(false),
      };
      if (actions[k]) { e.preventDefault(); actions[k](); }
    });
    let resizeTimer;
    window.addEventListener("resize", () => {
      clearTimeout(resizeTimer);
      resizeTimer = setTimeout(() => { if (current && current.state.mode === "single") renderSingle(current.state, false); }, 120);
    });
  }

  function connect() {
    const es = new EventSource("/demo/api/stream");
    es.onmessage = (m) => { try { apply(JSON.parse(m.data)); } catch (e) { /* ignore malformed */ } };
    es.onerror = () => toast("Reconnecting to the demo server…");
  }

  async function init() {
    try { const saved = localStorage.getItem("aegisflow-theme"); if (saved) setTheme(saved); } catch (e) { /* ignore */ }
    const res = await fetch("/demo/api/bootstrap");
    data = await res.json();
    buildPipeline();
    buildScenarioPicker();
    bindUI();
    apply(data.state, { initial: true });
    $("#app").setAttribute("aria-busy", "false");
    // ?snapshot renders the current presenter state once without the live stream (screenshots, print).
    const params = new URLSearchParams(location.search);
    if (["light", "dark"].includes(params.get("theme"))) setTheme(params.get("theme"));
    if (params.has("drawer")) toggleDrawer(true);
    if (!params.has("snapshot")) connect();
  }
  init();
})();
