/* Agent Threat Modeler: describe your agent, get a ranked OWASP ASI risk profile.
 *
 * Runs entirely in the browser. Answers are kept in localStorage and in the
 * URL hash (so a result can be shared as a link). Nothing is sent anywhere.
 * Only activates on pages that contain <div id="ae-threat-modeler">.
 */
(function () {
  "use strict";

  var STORE = "ae-threat-model";

  var QUESTIONS = [
    { id: "untrusted", label: "Reads content from outside your trust boundary",
      help: "Emails, web pages, uploaded files, tickets, shared documents, search results.",
      w: { ASI01: 3, ASI06: 1 } },
    { id: "memory", label: "Has long-term memory or a retrieval index that others can write to",
      help: "Conversation memory, user profiles, RAG indexes fed by crawlers or users.",
      w: { ASI06: 3, ASI01: 1 } },
    { id: "actions", label: "Takes actions with side effects",
      help: "Sends messages, updates records, creates tickets, calls write APIs.",
      w: { ASI02: 3, ASI09: 1 } },
    { id: "irreversible", label: "Can move money, delete data or change permissions",
      help: "Refunds, payments, deletions, role or access changes.",
      w: { ASI02: 2, ASI09: 2, ASI03: 1, ASI10: 1 } },
    { id: "code", label: "Generates or runs code, shell commands or queries",
      help: "Code interpreters, SQL generation, scripts, infrastructure changes.",
      w: { ASI05: 3, ASI02: 1 } },
    { id: "thirdparty", label: "Loads third-party tools, MCP servers, plugins or models at runtime",
      help: "Anything it discovers or updates without a code change of yours.",
      w: { ASI04: 3, ASI01: 1 } },
    { id: "multi", label: "Delegates to, or takes tasks from, other agents",
      help: "Orchestrators, sub-agents, A2A, shared queues between agents.",
      w: { ASI07: 3, ASI08: 2, ASI01: 1 } },
    { id: "identity", label: "Acts with a user's delegated identity, or holds broad standing permissions",
      help: "On-behalf-of tokens, shared service accounts, contributor-level roles.",
      w: { ASI03: 3, ASI10: 1 } },
    { id: "humans", label: "People approve its actions or act on its recommendations",
      help: "Approval prompts, suggested replies, recommendations people follow.",
      w: { ASI09: 3 } },
    { id: "unattended", label: "Runs unattended",
      help: "Schedules, triggers, background jobs, long-running autonomous tasks.",
      w: { ASI10: 2, ASI08: 2 } },
    { id: "scale", label: "Runs many instances at once or serves many tenants",
      help: "Fleets of workers, multi-tenant SaaS, shared infrastructure.",
      w: { ASI08: 2, ASI06: 1, ASI03: 1 } },
    { id: "external", label: "Is used by people outside your organisation",
      help: "Customers, partners, the public.",
      w: { ASI01: 2, ASI09: 1, ASI06: 1 } }
  ];

  var BASELINE = {
    B1: "Every agent has its own identity", B2: "No secrets in code, prompts or config",
    B3: "Tool allowlist per agent", B4: "Human approval for irreversible tools",
    B5: "Untrusted content is scanned and spotlighted", B6: "Generated code runs only in a sandbox",
    B7: "All model and tool traffic goes through a gateway", B8: "Token and request budgets per agent",
    B9: "Prompts, tool calls and approvals are logged", B10: "A tested kill switch"
  };

  var RISKS = {
    ASI01: { name: "Agent Goal Hijack", guide: "asi01-agent-goal-hijack", camp: ["Camp 1", "camp-1-goal-hijack"],
             route: ["Route 1", "route-1-relay-couloir"], controls: ["B5", "B7", "B9"] },
    ASI02: { name: "Tool Misuse & Exploitation", guide: "asi02-tool-misuse", camp: ["Camp 2", "camp-2-tool-misuse"],
             route: ["Route 2", "route-2-argument-arete"], controls: ["B3", "B4", "B7"] },
    ASI03: { name: "Identity & Privilege Abuse", guide: "asi03-identity-privilege-abuse", camp: ["Camp 3", "camp-3-identity"],
             route: ["Route 4", "route-4-switchback"], controls: ["B1", "B2"] },
    ASI04: { name: "Agentic Supply Chain", guide: "asi04-supply-chain", camp: ["Camp 4", "camp-4-supply-chain"],
             route: ["Route 3", "route-3-silent-cornice"], controls: ["B3", "B7"] },
    ASI05: { name: "Unexpected Code Execution", guide: "asi05-unexpected-code-execution", camp: ["Camp 2", "camp-2-tool-misuse"],
             route: null, controls: ["B6"] },
    ASI06: { name: "Memory & Context Poisoning", guide: "asi06-memory-context-poisoning", camp: ["Camp 5", "camp-5-memory"],
             route: ["Route 3", "route-3-silent-cornice"], controls: ["B5", "B9"] },
    ASI07: { name: "Insecure Inter-Agent Communication", guide: "asi07-inter-agent-communication", camp: ["Camp 6", "camp-6-multi-agent"],
             route: ["Route 1", "route-1-relay-couloir"], controls: ["B1", "B7"] },
    ASI08: { name: "Cascading Failures", guide: "asi08-cascading-failures", camp: ["Camp 6", "camp-6-multi-agent"],
             route: ["Route 5", "route-5-avalanche-gully"], controls: ["B7", "B8"] },
    ASI09: { name: "Human-Agent Trust Exploitation", guide: "asi09-human-agent-trust", camp: ["Camp 7", "camp-7-trust-rogue"],
             route: ["Route 4", "route-4-switchback"], controls: ["B4", "B9"] },
    ASI10: { name: "Rogue Agents", guide: "asi10-rogue-agents", camp: ["Camp 7", "camp-7-trust-rogue"],
             route: ["Route 5", "route-5-avalanche-gully"], controls: ["B1", "B9", "B10"] }
  };

  function el(tag, attrs, children) {
    var node = document.createElement(tag);
    Object.keys(attrs || {}).forEach(function (k) {
      if (k === "text") node.textContent = attrs[k];
      else if (k === "className") node.className = attrs[k];
      else node.setAttribute(k, attrs[k]);
    });
    (children || []).forEach(function (c) { if (c) node.appendChild(c); });
    return node;
  }

  function tier(score) {
    return score >= 5 ? "High" : score >= 3 ? "Medium" : "Low";
  }

  function readState() {
    var fromHash = /(?:^|&)q=([\w,]*)/.exec(location.hash.slice(1));
    if (fromHash) return { answers: fromHash[1] ? fromHash[1].split(",") : [], name: "" };
    try { return JSON.parse(localStorage.getItem(STORE)) || { answers: [], name: "" }; }
    catch (e) { return { answers: [], name: "" }; }
  }

  function writeState(state) {
    try { localStorage.setItem(STORE, JSON.stringify(state)); } catch (e) { /* private mode */ }
    var url = location.pathname + location.search + (state.answers.length ? "#q=" + state.answers.join(",") : "");
    history.replaceState(history.state, "", url);
  }

  function assess(answers) {
    var scores = {}, reasons = {};
    QUESTIONS.forEach(function (q) {
      if (answers.indexOf(q.id) < 0) return;
      Object.keys(q.w).forEach(function (risk) {
        scores[risk] = (scores[risk] || 0) + q.w[risk];
        (reasons[risk] = reasons[risk] || []).push(q.label);
      });
    });
    return Object.keys(scores)
      .map(function (id) { return { id: id, score: scores[id], tier: tier(scores[id]), reasons: reasons[id] }; })
      .sort(function (a, b) { return b.score - a.score || (a.id < b.id ? -1 : 1); });
  }

  function priorityControls(results) {
    var counts = {};
    results.filter(function (r) { return r.tier !== "Low"; }).forEach(function (r) {
      RISKS[r.id].controls.forEach(function (c) { counts[c] = (counts[c] || 0) + (r.tier === "High" ? 2 : 1); });
    });
    return Object.keys(counts).sort(function (a, b) {
      return counts[b] - counts[a] || parseInt(a.slice(1), 10) - parseInt(b.slice(1), 10);
    });
  }

  function markdown(state, results, controls) {
    var lines = ["# Agent threat model: " + (state.name || "unnamed agent"), "",
                 "Generated with The Agentic Expedition threat modeler (OWASP Top 10 for Agentic Applications 2026).", "",
                 "## Profile", ""];
    QUESTIONS.forEach(function (q) {
      lines.push("- [" + (state.answers.indexOf(q.id) >= 0 ? "x" : " ") + "] " + q.label);
    });
    lines.push("", "## Risks", "", "| Risk | Priority | Because it... |", "| --- | --- | --- |");
    results.forEach(function (r) {
      lines.push("| " + r.id + " " + RISKS[r.id].name + " | " + r.tier + " | " + r.reasons.join("; ") + " |");
    });
    lines.push("", "## Start with these baseline controls", "");
    controls.forEach(function (c) { lines.push("- [ ] **" + c + "** " + BASELINE[c]); });
    return lines.join("\n") + "\n";
  }

  function init() {
    var root = document.getElementById("ae-threat-modeler");
    if (!root || root.dataset.ready) return;
    root.dataset.ready = "1";
    var base = root.getAttribute("data-base") || "../../";
    var state = readState();

    var name = el("input", { type: "text", id: "ae-tm-name", placeholder: "e.g. Refunds assistant",
                             "aria-label": "Agent name", maxlength: "80" });
    name.value = state.name || "";

    var list = el("div", { className: "ae-tm__questions" });
    QUESTIONS.forEach(function (q) {
      var box = el("input", { type: "checkbox", id: "ae-tm-" + q.id, value: q.id });
      box.checked = state.answers.indexOf(q.id) >= 0;
      list.appendChild(el("label", { className: "ae-tm__q", "for": "ae-tm-" + q.id }, [
        box, el("span", {}, [el("strong", { text: q.label }), el("small", { text: q.help })])
      ]));
    });

    var output = el("div", { className: "ae-tm__output", "aria-live": "polite" });
    var copyBtn = el("button", { type: "button", className: "md-button md-button--primary", text: "Copy as Markdown" });
    var resetBtn = el("button", { type: "button", className: "md-button", text: "Reset" });

    root.appendChild(el("div", { className: "ae-tm" }, [
      el("div", { className: "ae-tm__form" }, [
        el("label", { className: "ae-tm__name", "for": "ae-tm-name" }, [el("strong", { text: "Agent name (optional)" })]),
        name,
        el("p", { className: "ae-tm__hint", text: "Tick everything that is true of your agent:" }),
        list,
        el("div", { className: "ae-tm__actions" }, [copyBtn, resetBtn])
      ]),
      output
    ]));

    function current() {
      return {
        name: name.value.trim(),
        answers: QUESTIONS.map(function (q) { return q.id; })
          .filter(function (id) { return document.getElementById("ae-tm-" + id).checked; })
      };
    }

    function render() {
      state = current();
      writeState(state);
      var results = assess(state.answers);
      var controls = priorityControls(results);
      output.textContent = "";
      if (!results.length) {
        output.appendChild(el("p", { className: "ae-tm__empty",
          text: "Tick the statements that describe your agent to see its risk profile." }));
        return;
      }
      var high = results.filter(function (r) { return r.tier === "High"; }).length;
      var med = results.filter(function (r) { return r.tier === "Medium"; }).length;
      output.appendChild(el("p", { className: "ae-tm__summary",
        text: (state.name || "This agent") + ": " + high + " high, " + med + " medium and " +
              (results.length - high - med) + " low priority risks." }));

      results.forEach(function (r) {
        var risk = RISKS[r.id];
        var links = [
          el("a", { href: base + "guide/risks/" + risk.guide + "/", text: "Azure guide" }),
          document.createTextNode(" · "),
          el("a", { href: base + "camps/" + risk.camp[1] + "/", text: risk.camp[0] })
        ];
        if (risk.route) {
          links.push(document.createTextNode(" · "));
          links.push(el("a", { href: base + "advanced/" + risk.route[1] + "/", text: risk.route[0] }));
        }
        output.appendChild(el("div", { className: "ae-tm__risk ae-tm__risk--" + r.tier.toLowerCase() }, [
          el("div", { className: "ae-tm__risk-head" }, [
            el("span", { className: "ae-badge ae-badge--id", text: r.id }),
            el("strong", { text: risk.name }),
            el("span", { className: "ae-tm__tier", text: r.tier })
          ]),
          el("small", { text: "Because it " + r.reasons.map(function (s) {
            return s.charAt(0).toLowerCase() + s.slice(1);
          }).join("; ") + "." }),
          el("div", { className: "ae-tm__links" }, links)
        ]));
      });

      if (controls.length) {
        var ol = el("ol", {});
        controls.forEach(function (c) {
          ol.appendChild(el("li", {}, [el("strong", { text: c + " " }), document.createTextNode(BASELINE[c])]));
        });
        output.appendChild(el("div", { className: "ae-tm__controls" }, [
          el("strong", { text: "Start with these baseline controls" }),
          ol,
          el("a", { href: base + "guide/start/baseline/", text: "See how to implement them on Azure" })
        ]));
      }
      copyBtn.onclick = function () {
        var text = markdown(state, results, controls);
        var done = function () { copyBtn.textContent = "Copied!"; setTimeout(function () { copyBtn.textContent = "Copy as Markdown"; }, 1500); };
        if (navigator.clipboard) navigator.clipboard.writeText(text).then(done, function () { window.prompt("Copy:", text); });
        else window.prompt("Copy:", text);
      };
    }

    list.addEventListener("change", render);
    name.addEventListener("input", render);
    resetBtn.addEventListener("click", function () {
      QUESTIONS.forEach(function (q) { document.getElementById("ae-tm-" + q.id).checked = false; });
      name.value = "";
      render();
    });
    render();
  }

  // Exposed for testing.
  window.AEThreatModeler = { assess: assess, priorityControls: priorityControls, QUESTIONS: QUESTIONS, RISKS: RISKS };

  if (typeof document$ !== "undefined") document$.subscribe(init);
  else document.addEventListener("DOMContentLoaded", init);
})();
