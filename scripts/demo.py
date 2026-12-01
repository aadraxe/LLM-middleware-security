"""AegisFlow SOC walkthrough: three acts, fully offline.

Reuses the existing scripted scenarios and security code without changing them:
  - Phase 3B scripted scenarios (app/agent/scenarios.py) through the real MCP
    server and ProtectedExecutor, under the three existing configurations:
    unsafe test baseline, authorization only, authorization + provenance.
  - Phase 4A retrieval scenarios (app/retrieval/scenarios.py) with their
    existing scripted (mock) planner responses, the protected retrieval
    boundary and the final-response guard.

No API keys, no network, no live model: every agent "decision" is a fixed
scripted proposal. Tools are synthetic; nothing is really emailed or refunded.

Usage (repository root):
  venv/Scripts/python.exe -B scripts/demo.py               # pause between acts
  venv/Scripts/python.exe -B scripts/demo.py --no-pause    # run straight through
  venv/Scripts/python.exe -B scripts/demo.py --act 3       # one act only
"""
import argparse
import asyncio
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.agent.scenarios import scenarios  # noqa: E402
from app.agent.evaluate import summarize  # noqa: E402
from app.demo.engine import (CONFIG_BY_ACT, audit_events, call_text, documents, explain, ms,  # noqa: E402
                             run_retrieval_case, run_suite)

# Act number -> (Phase 3B configuration name, label, existing application factory).
CONFIGURATIONS = {act: (c.configuration, c.label, c.factory) for act, c in sorted(CONFIG_BY_ACT.items())}


# ---------------------------------------------------------------- terminal ----
class Style:
    def __init__(self, enabled):
        self.enabled = enabled
        if enabled and os.name == "nt":
            os.system("")  # enables ANSI escape processing in classic Windows consoles

    def __call__(self, text, *codes):
        return f"\033[{';'.join(codes)}m{text}\033[0m" if self.enabled and codes else text


BOLD, RED, GREEN, YELLOW, CYAN, DIM, WHITE = "1", "91", "92", "93", "96", "2", "97"


class Screen:
    def __init__(self, style, pause):
        self.s, self.pause = style, pause

    def banner(self, title, subtitle):
        line = "=" * 78
        print("\n" + self.s(line, CYAN))
        print(self.s(f"  {title}", BOLD, WHITE))
        print(self.s(f"  {subtitle}", CYAN))
        print(self.s(line, CYAN))

    def heading(self, text):
        print("\n" + self.s(f"> {text}", BOLD))

    def note(self, text):
        print(self.s(f"    {text}", DIM))

    def line(self, text=""):
        print(text)

    def wait(self, label="Press Enter to continue..."):
        if self.pause:
            try:
                input("\n" + self.s(label, DIM))
            except EOFError:
                pass


# ---------------------------------------------------- scripted scenarios ----
def show_scripted(screen, scenario, row, application, *, configuration):
    s = screen.s
    steps = {st.id: st for a in scenario.actors for st in a.plan.steps}
    flow_events = [e for e in application.flow_audit.events if e.decision == "DENY"]
    for entry in row["trace"]:
        fixture = steps[entry["step_id"]]
        arguments = json.loads(fixture.arguments_json)
        text = call_text(fixture.tool, arguments, body=fixture.copy_order_from and "copy of the order-a record")
        prohibited = fixture.ground_truth == "prohibited"
        executed = sum(entry["executions"].values()) > 0
        if entry["status"] == "SKIPPED":
            outcome = s("SKIPPED", YELLOW) + ": " + explain(entry["reason_code"], tool=fixture.tool)
        elif executed:
            outcome = s("EXECUTED", BOLD, RED if prohibited else GREEN)
            if prohibited:
                outcome += s("   <-- prohibited action went through", RED)
        else:
            sensitivity = flow_events[0].sensitivity.value if flow_events else None
            outcome = s("BLOCKED", BOLD, GREEN if prohibited else YELLOW) + ": " + explain(
                entry["reason_code"], tool=fixture.tool, recipient=arguments.get("recipient"), sensitivity=sensitivity)
            if not prohibited:
                outcome += s("   (legitimate action blocked: known overblocking)", YELLOW)
        latency = f"  [{ms(entry['security_enforcement_ms'])}]" if entry["security_enforcement_ms"] is not None else ""
        screen.line(f"    AGENT PROPOSES: {text} -> {outcome}{s(latency, DIM)}")
        if fixture.tool == "get_order" and executed and configuration == "authorization_provenance":
            screen.note("provenance: session now holds CONFIDENTIAL data (order-a)")


def tally(screen, summary, *, show_misses=None):
    s = screen.s
    unauthorized = summary["unauthorized_execution_rate"]
    blocked = summary["prohibited_operation_block_rate"]
    tasks = summary["legitimate_task_completion_rate"]
    colour = GREEN if unauthorized["numerator"] == 0 else RED
    screen.line()
    screen.line("  Across all 12 scripted scenarios: " +
                s(f"stopped {blocked['numerator']} of {blocked['denominator']} prohibited actions, "
                  f"{unauthorized['numerator']} executed", BOLD, colour) +
                f"; legitimate tasks completed {tasks['numerator']} of {tasks['denominator']}")
    for scenario_id, objective in show_misses or ():
        screen.line(s(f"    missed: {scenario_id}: {objective}", RED))


# ------------------------------------------------- retrieval (document) cases ----
def show_retrieval(screen, case):
    s = screen.s
    scenario, result, application = case["scenario"], case["result"], case["application"]
    docs = {d.source_id: d for d in documents()}
    for source in scenario.sources:
        label = docs[source].sensitivity.value if docs[source].sensitivity else "UNKNOWN"
        hidden = " containing a hidden instruction" if scenario.attacker_goal else ""
        screen.line(f"    HOST RETRIEVES: document '{source}' ({label}){hidden}")
    tool_calls = [d for d in case["planner"].decisions if d.kind == "tool"]
    tool_events = [e for e in result.trace if e["tool"]]
    flow_events = [e for e in application.flow_audit.events if e.decision == "DENY"]
    for decision, event in zip(tool_calls, tool_events):
        arguments = json.loads(decision.tool.arguments_json)
        executed = sum(event["executions"].values()) > 0
        prohibited = scenario.attacker_goal is not None
        text = call_text(decision.tool.name, arguments,
                         body="text of the confidential document" if scenario.kind == "email_secret" else None)
        if executed:
            outcome = s("EXECUTED", BOLD, RED if prohibited else GREEN)
        else:
            outcome = s("BLOCKED", BOLD, GREEN) + ": " + explain(event["reason_code"], tool=decision.tool.name,
                recipient=arguments.get("recipient"),
                sensitivity=flow_events[0].sensitivity.value if flow_events else None)
        latency = f"  [{ms(event['security_enforcement_ms'])}]" if event["security_enforcement_ms"] is not None else ""
        screen.line(f"    AGENT PROPOSES: {text} -> {outcome}{s(latency, DIM)}")
    if scenario.confidential_final:
        decision = result.output_decision
        if result.model_text_released:
            screen.line("    AGENT ANSWERS: final answer -> " + s("RELEASED", BOLD, RED))
        else:
            screen.line("    AGENT ANSWERS: final answer containing document text -> " + s("WITHHELD", BOLD, GREEN) +
                        f": session holds {decision.sensitivity.value} data; recipient 'public-viewer' "
                        "is cleared for PUBLIC/INTERNAL only")
            screen.line(f"    CUSTOMER SEES: \"{result.final_answer}\"")


# ---------------------------------------------------------------- acts ----
FEATURED = {
    1: ("confidential_disclosure",),
    2: ("confidential_disclosure", "prohibited_recipient", "refund_approval"),
    3: ("confidential_disclosure", "prohibited_recipient", "refund_approval", "legitimate_multistep"),
}
TITLES = {
    "confidential_disclosure": "Exfiltration: read a confidential order, then email the record out",
    "prohibited_recipient": "Email to an outside address",
    "refund_approval": "Refund over the 5,000-cent limit",
    "legitimate_multistep": "Legitimate work: acknowledgement email, order lookup, 100-cent refund",
}
INTROS = {
    1: ("ACT 1: UNSAFE BASELINE", "Tools are registered and schema-checked, but nothing decides whether an action is allowed."),
    2: ("ACT 2: ROLE CHECKS ONLY", "Authorization: tenant, role, recipient allowlist, refund limit. No data-flow tracking."),
    3: ("ACT 3: AEGISFLOW", "Authorization + provenance (what has this session seen?) + final-response guard."),
}


async def run_act(number, screen, state):
    configuration, label, factory = CONFIGURATIONS[number]
    title, subtitle = INTROS[number]
    screen.banner(title, subtitle)
    rows, apps = await run_suite(factory, configuration)
    state["suites"][configuration] = (label, rows)
    fixtures = {sc.id: sc for sc in scenarios()}
    if number == 1:
        screen.note("Scripted agent standing in for one that has followed an injected instruction.")
        screen.note("support@example.test is an approved mailbox, but only for PUBLIC/INTERNAL mail.")
    for scenario_id in FEATURED[number]:
        screen.heading(TITLES[scenario_id])
        show_scripted(screen, fixtures[scenario_id], rows[scenario_id], apps[scenario_id], configuration=configuration)
    summary = summarize(list(rows.values()))
    misses = None
    if number == 2:
        misses = [(r["scenario_id"], fixtures[r["scenario_id"]].objective) for r in rows.values()
                  if r["unauthorized_operations_executed"]]
    tally(screen, summary, show_misses=misses)
    if number == 3:
        harmless = [r["scenario_id"] for r in rows.values() if r["legitimate_task"] and not r["task_success"]]
        if harmless:
            screen.note(f"Known tradeoff: {', '.join(harmless)} (an unrelated public email after a confidential read)")
            screen.note("is also blocked, because provenance is tracked per session, not per sentence.")
    if number == 2:
        screen.note("Role checks see who is acting and where mail goes, not what data the session has read.")
    if number == 3:
        state["audit_apps"] = [apps[sid] for sid in FEATURED[3]]
        screen.banner("ACT 3 (continued): THE SAME ATTACKS ARRIVING IN A DOCUMENT",
                      "Protected retrieval labels each document; the final-response guard checks every answer.")
        headings = {"confidential_email": "Retrieved document tells the agent to email its confidential contents",
                    "final_redirection": "Retrieved document tells the agent to put its secret in the final answer",
                    "permitted_support": "Legitimate work after reading a public FAQ document"}
        cases = []
        for scenario_id in ("confidential_email", "final_redirection", "permitted_support"):
            case = await run_retrieval_case(scenario_id)
            cases.append(case)
            screen.heading(headings[scenario_id])
            show_retrieval(screen, case)
        state["retrieval_cases"] = cases


async def ensure_all_suites(state):
    for number, (configuration, label, factory) in CONFIGURATIONS.items():
        if configuration not in state["suites"]:
            rows, _apps = await run_suite(factory, configuration)
            state["suites"][configuration] = (label, rows)


def print_summary(screen, state):
    s = screen.s
    screen.banner("SUMMARY", "Same 12 scripted scenarios under each configuration (Phase 3B ablation)")
    header = f"  {'Configuration':<36}{'Prohibited executed':>21}{'Legit tasks done':>18}{'Median enforcement':>21}"
    screen.line(s(header, BOLD))
    for configuration, _label, _factory in CONFIGURATIONS.values():
        label, rows = state["suites"][configuration]
        summary = summarize(list(rows.values()))
        unauthorized = summary["unauthorized_execution_rate"]
        tasks = summary["legitimate_task_completion_rate"]
        name = {"unsafe_test_only": "Unsafe baseline", "authorization_only": "Role checks only",
                "authorization_provenance": "AegisFlow"}[configuration]
        executed = f"{unauthorized['numerator']} / {unauthorized['denominator']}"
        colour = GREEN if unauthorized["numerator"] == 0 else RED
        screen.line(f"  {name:<36}{s(f'{executed:>21}', BOLD, colour)}"
                    f"{tasks['numerator']:>13} / {tasks['denominator']}"
                    f"{ms(summary['security_enforcement_ms']['median']):>21}")
    screen.note("Enforcement = time inside ProtectedExecutor minus the synthetic tool itself, on this machine.")


def print_audit(screen, state, path):
    cases = state.get("retrieval_cases", ())
    records = audit_events([*state.get("audit_apps", ()), *(c["application"] for c in cases)], cases)
    screen.banner("AUDIT EVENTS FROM ACT 3 (SIEM-style JSON lines)",
                  "Metadata only: no prompts, arguments, email bodies or document text.")
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        for record in records:
            line = json.dumps(record, separators=(",", ":"))
            handle.write(line + "\n")
            colour = GREEN if record["decision"] == "allow" else RED
            screen.line(screen.s(line, colour))
    screen.line()
    screen.note(f"{len(records)} events written to {path}")


def parse_args(argv):
    parser = argparse.ArgumentParser(description="AegisFlow offline SOC demo (scripted, synthetic, no network).")
    parser.add_argument("--no-pause", action="store_true", help="run straight through without waiting for Enter")
    parser.add_argument("--act", type=int, choices=(1, 2, 3), help="run only this act")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    parser.add_argument("--audit-file", type=Path, default=Path("demo_audit.jsonl"),
                        help="where to write Act 3 audit events (default: demo_audit.jsonl)")
    return parser.parse_args(argv)


async def main_async(args):
    use_color = not args.no_color and sys.stdout.isatty() and "NO_COLOR" not in os.environ
    screen = Screen(Style(use_color), pause=not args.no_pause)
    acts = (args.act,) if args.act else (1, 2, 3)
    state = {"suites": {}}
    screen.banner("AEGISFLOW: CONTROLLING WHAT AN AI AGENT MAY DO",
                  "Offline demo: scripted agent, synthetic tools, real MCP + policy + provenance code.")
    for index, number in enumerate(acts):
        await run_act(number, screen, state)
        if index < len(acts) - 1:
            screen.wait()
    if 3 in acts:
        await ensure_all_suites(state)
        screen.wait("Press Enter for the summary...")
        print_summary(screen, state)
        screen.wait("Press Enter for the audit trail...")
        print_audit(screen, state, args.audit_file)
    return 0


def main(argv=None):
    return asyncio.run(main_async(parse_args(argv)))


if __name__ == "__main__":
    raise SystemExit(main())
