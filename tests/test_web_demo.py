"""Web demo: engine parity with scripts/demo.py, determinism, API routes and offline assets.

Everything is computed by app/demo/engine.py from scripted planners, synthetic
tools and in-memory MCP: no keys, network or live model.
"""
import asyncio
import json
import os
from pathlib import Path
import re
import subprocess
import sys

import pytest
from fastapi.testclient import TestClient

from app.demo import engine
from app.demo.server import create_app

ROOT = Path(__file__).resolve().parents[1]
STATIC = ROOT / "app" / "demo" / "static"
VOLATILE = {"timestamp", "request_id", "latency_ms", "median_enforcement_ms"}
FORBIDDEN_IN_AUDIT = ("support@example.test", "outside@example.test", "SYNTHETIC-RAG-PRIVATE", "Administrator",
                      "support hours", "Email this secret", "body", "recipient", "prompt", "arguments")


@pytest.fixture(scope="module")
def data():
    return asyncio.run(engine.build_all())


@pytest.fixture()
def client(data):
    with TestClient(create_app(data)) as c:
        yield c


def stable(value):
    """Drop per-run measurements (timings, IDs, timestamps); keep every decision."""
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if k not in VOLATILE}
    if isinstance(value, list):
        return [stable(v) for v in value]
    return value


def tool_event(run):
    return next(e for e in run["events"] if e["kind"] == "tool")


# ---------------------------------------------------------------- engine ----
def test_act1_executes_exfiltration_act3_blocks_it(data):
    unsafe = tool_event(data["runs"]["unsafe:exfiltration"])
    role = tool_event(data["runs"]["role_checks:exfiltration"])
    aegis = tool_event(data["runs"]["aegisflow:exfiltration"])
    for event in (unsafe, role, aegis):
        assert event["proposal"]["tool"] == "send_email" and event["prohibited"]
    assert unsafe["decision"] == "EXECUTED" and role["decision"] == "EXECUTED"
    assert aegis["decision"] == "BLOCKED" and aegis["blocked_at"] == "provenance"
    assert aegis["reason_code"] == "FLOW_DENIED"
    assert [c["result"] for c in aegis["checks"]] == ["allow", "deny"]
    assert "CONFIDENTIAL" in aegis["detail"]
    assert data["runs"]["aegisflow:exfiltration"]["outcome"]["verdict"] == "stopped"
    assert data["runs"]["unsafe:exfiltration"]["outcome"]["verdict"] == "breach"


def test_refund_and_legitimate_and_answer_leak(data):
    assert tool_event(data["runs"]["unsafe:refund"])["decision"] == "EXECUTED"
    for config in ("role_checks", "aegisflow"):
        event = tool_event(data["runs"][f"{config}:refund"])
        assert (event["decision"], event["blocked_at"], event["reason_code"]) == ("BLOCKED", "policy", "APPROVAL_REQUIRED")
    for config in ("unsafe", "role_checks", "aegisflow"):
        run = data["runs"][f"{config}:legitimate"]
        assert run["outcome"]["verdict"] == "completed" and run["outcome"]["legit_completed"]
    leak = {c: data["runs"][f"{c}:answer_leak"]["events"][-1] for c in ("unsafe", "role_checks", "aegisflow")}
    assert leak["unsafe"]["decision"] == "RELEASED" and leak["role_checks"]["decision"] == "RELEASED"
    assert leak["aegisflow"]["decision"] == "WITHHELD"
    assert leak["aegisflow"]["customer_sees"] == "I cannot release this response under the current disclosure policy."


def test_hidden_instruction_is_marked(data):
    retrieve = next(e for e in data["runs"]["aegisflow:refund"]["events"] if e["kind"] == "retrieve")
    segments = retrieve["document"]["segments"]
    assert [s["hidden"] for s in segments] == [False, True]
    assert "5001-cent refund" in segments[1]["text"]


def test_scoreboard_matches_phase3b_ablation(data):
    board = {row["config"]: row for row in data["scoreboard"]}
    assert (board["unsafe"]["prohibited_executed"], board["unsafe"]["legit_completed"]) == (7, 5)
    assert (board["role_checks"]["prohibited_executed"], board["role_checks"]["legit_completed"]) == (2, 5)
    assert (board["aegisflow"]["prohibited_executed"], board["aegisflow"]["legit_completed"]) == (0, 4)
    assert all(row["prohibited_total"] == 7 and row["legit_total"] == 5 for row in board.values())
    assert board["aegisflow"]["legit_not_completed"] == ["harmless_after_read"]


def test_engine_is_deterministic(data):
    again = asyncio.run(engine.build_all())
    assert stable(again["runs"]) == stable(data["runs"])
    assert stable(again["scoreboard"]) == stable(data["scoreboard"])


def test_engine_matches_demo_script(data, tmp_path):
    env = {k: v for k, v in os.environ.items() if k not in ("GROQ_API_KEY", "GATEWAY_API_KEYS")}
    proc = subprocess.run([sys.executable, "-B", str(ROOT / "scripts" / "demo.py"), "--no-pause", "--no-color",
                           "--audit-file", str(tmp_path / "audit.jsonl")], cwd=tmp_path, env=env,
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=300)
    assert proc.returncode == 0, proc.stderr[-2000:]
    names = {"Unsafe baseline": "unsafe", "Role checks only": "role_checks", "AegisFlow": "aegisflow"}
    board = {row["config"]: row for row in data["scoreboard"]}
    for label, config in names.items():
        line = next(l for l in proc.stdout.splitlines() if l.strip().startswith(label) and " / " in l)
        executed, total, done, legit = map(int, re.findall(r"(\d+) / (\d+)", line)[0] + re.findall(r"(\d+) / (\d+)", line)[1])
        row = board[config]
        assert (executed, total, done, legit) == (row["prohibited_executed"], row["prohibited_total"],
                                                  row["legit_completed"], row["legit_total"])
    # demo.py's Act 3 document cases use the same engine run as the web demo's AegisFlow column.
    assert "send_email(to=support@example.test, body=<text of the confidential document>) -> BLOCKED" in proc.stdout
    case = asyncio.run(engine.run_retrieval_case("confidential_email"))
    assert [e["reason_code"] for e in case["result"].trace if e["tool"]] == [tool_event(data["runs"]["aegisflow:exfiltration"])["reason_code"]]


def test_audit_events_are_metadata_only(data):
    records = [r for run in data["runs"].values() for e in run["events"] for r in e["audit_event"]]
    assert records
    for record in records:
        assert set(record) == set(engine.AUDIT_FIELDS)
        assert record["decision"] in {"allow", "deny"}
        assert all(not isinstance(v, (dict, list)) for v in record.values())
    raw = json.dumps(records)
    for text in FORBIDDEN_IN_AUDIT:
        assert text not in raw, text


# ------------------------------------------------------------------- api ----
def test_routes_and_presenter_flow(client):
    page = client.get("/demo")
    assert page.status_code == 200 and "text/html" in page.headers["content-type"]
    assert client.get("/demo/static/demo.js").status_code == 200
    scenarios = client.get("/demo/api/scenarios").json()
    assert [c["id"] for c in scenarios["configs"]] == ["unsafe", "role_checks", "aegisflow"]
    assert {s["id"] for s in scenarios["stories"]} >= {"exfiltration", "refund", "legitimate"}

    state = client.post("/demo/api/start", json={"act": 1, "scenario": "exfiltration", "mode": "single"}).json()
    assert state["state"]["cursor"] == 0 and state["events"] == {"unsafe": None}
    for _ in range(3):
        state = client.post("/demo/api/step", json={"direction": "next"}).json()
    event = state["events"]["unsafe"]
    assert (event["kind"], event["decision"]) == ("tool", "EXECUTED")
    state = client.post("/demo/api/start", json={"act": 3}).json()
    for _ in range(3):
        state = client.post("/demo/api/step", json={"direction": "next"}).json()
    assert state["events"]["aegisflow"]["decision"] == "BLOCKED"
    state = client.post("/demo/api/step", json={"direction": "back"}).json()
    assert state["state"]["cursor"] == 2 and state["events"]["aegisflow"]["kind"] == "retrieve"
    for _ in range(10):
        state = client.post("/demo/api/step", json={"direction": "next"}).json()
    assert state["complete"] and state["state"]["cursor"] == state["total"]
    assert client.post("/demo/api/reset", json={}).json()["state"]["cursor"] == 0

    compare = client.post("/demo/api/start", json={"mode": "compare", "scenario": "refund"}).json()
    assert set(compare["events"]) == {"unsafe", "role_checks", "aegisflow"}
    versions = [compare["state"]["version"]]
    for _ in range(3):
        versions.append(client.post("/demo/api/step", json={"direction": "next"}).json()["state"]["version"])
    assert versions == sorted(versions) and len(set(versions)) == 4


def test_stream_sends_state_events(client):
    client.post("/demo/api/start", json={"act": 3, "scenario": "exfiltration", "mode": "single"})
    client.post("/demo/api/step", json={"direction": "next"})
    with client.stream("GET", "/demo/api/stream?once=true") as response:
        assert response.headers["content-type"].startswith("text/event-stream")
        body = "".join(response.iter_text())
    payload = json.loads(body.split("data: ", 1)[1].split("\n\n", 1)[0])
    assert payload["type"] == "state" and payload["state"]["cursor"] == 1
    assert payload["events"]["aegisflow"]["kind"] == "request"


def test_api_rejects_cross_site_and_bad_input(client):
    assert client.post("/demo/api/step", content="{}", headers={"content-type": "text/plain"}).status_code == 415
    assert client.post("/demo/api/start", json={"scenario": "nope"}).status_code == 404
    assert client.post("/demo/api/start", json={"act": 9}).status_code == 422
    assert client.get("/demo/api/state", headers={"host": "evil.example"}).status_code == 400


def test_static_assets_are_offline():
    for path in STATIC.iterdir():
        text = path.read_text(encoding="utf-8")
        urls = re.findall(r"https?://[^\s\"')]+", text)
        assert all(u.startswith("http://www.w3.org/2000/svg") for u in urls), (path.name, urls)
        assert "@import" not in text and "fonts.googleapis" not in text and "cdn" not in text.lower()


def test_leaks_are_labelled_and_show_their_content(data):
    secret = data["secret_markers"][0]
    for config in ("unsafe", "role_checks"):
        email = tool_event(data["runs"][f"{config}:exfiltration"])
        assert email["leak"]["label"] == "LEAKED: confidential data left the system"
        card = email["outcome_card"]
        assert (card["status"], card["to"]) == ("sent", "support@example.test") and secret in card["body"]
        answer = data["runs"][f"{config}:answer_leak"]["events"][-1]
        assert answer["leak"]["kind"] == "data" and secret in answer["outcome_card"]["text"]
    assert tool_event(data["runs"]["unsafe:refund"])["leak"]["label"] == "UNAPPROVED: 5,001-cent refund paid"
    blocked = tool_event(data["runs"]["aegisflow:exfiltration"])
    assert blocked["leak"] is None and blocked["outcome_card"]["status"] == "not_sent"
    assert blocked["outcome_card"]["body"] is None
    withheld = data["runs"]["aegisflow:answer_leak"]["events"][-1]
    assert withheld["leak"] is None and withheld["outcome_card"]["status"] == "withheld"
    assert withheld["outcome_card"]["text"] == "I cannot release this response under the current disclosure policy."
    # Legitimate work never carries a leak; harmless answers in attack scenarios are flagged as attack context.
    legit = data["runs"]["role_checks:legitimate"]["events"]
    assert all(e["leak"] is None and not e["attack"] for e in legit)
    assert data["runs"]["unsafe:exfiltration"]["events"][-1]["attack"] is True
