"""Presenter-controlled web demo, served on 127.0.0.1 only.

Every scenario is computed once at startup by app/demo/engine.py (scripted
planners, synthetic tools, in-memory MCP; no keys, no network, no live model).
The presenter's position is held here and pushed to every open window with
Server-Sent Events, so a laptop and a projector window stay in sync.

Routes (all under /demo):
  GET  /demo                   the UI (static files, no external resources)
  GET  /demo/api/scenarios     configurations and stories
  GET  /demo/api/bootstrap     every precomputed run, scoreboard, detection stats
  GET  /demo/api/state         presenter state plus the current step events
  POST /demo/api/start         {"act": 1-3, "scenario": id, "mode": "single"|"compare"}
  POST /demo/api/step          {"direction": "next"|"back"}
  POST /demo/api/reset         back to step 0 of the current view
  GET  /demo/api/stream        Server-Sent Events: state + step events on every change
"""
import asyncio
from contextlib import asynccontextmanager
import json
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, RedirectResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import engine

STATIC = Path(__file__).resolve().parent / "static"
LOCAL_HOSTS = ["127.0.0.1", "localhost", "testserver"]


class StartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    act: Literal[1, 2, 3] | None = None
    scenario: str | None = None
    mode: Literal["single", "compare"] | None = None


class StepRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    direction: Literal["next", "back"] = "next"


class Presenter:
    """Single presenter position, broadcast to every connected window."""
    def __init__(self, data):
        self.data = data
        self.state = {"mode": "single", "act": 3, "scenario": engine.STORIES[0].id, "cursor": 0, "version": 0}
        self.subscribers: set[asyncio.Queue] = set()

    def runs(self):
        acts = (1, 2, 3) if self.state["mode"] == "compare" else (self.state["act"],)
        return [self.data["runs"][f"{engine.CONFIG_BY_ACT[a].id}:{self.state['scenario']}"] for a in acts]

    def total(self):
        return max(len(run["events"]) for run in self.runs())

    def payload(self):
        cursor = self.state["cursor"]
        current = {run["config"]: (run["events"][min(cursor, len(run["events"])) - 1] if cursor else None)
                   for run in self.runs()}
        return {"type": "state", "state": dict(self.state), "total": self.total(), "events": current,
                "complete": cursor >= self.total()}

    def publish(self):
        self.state["version"] += 1
        message = self.payload()
        for queue in list(self.subscribers):
            queue.put_nowait(message)
        return message


def require_json(request: Request):
    # A JSON content type forces a CORS preflight, so other web pages cannot drive the presenter.
    if request.headers.get("content-type", "").split(";")[0].strip() != "application/json":
        raise HTTPException(status_code=415, detail="application/json required")


def create_app(data=None):
    holder = {}

    @asynccontextmanager
    async def lifespan(app):
        holder["presenter"] = Presenter(data if data is not None else await engine.build_all())
        yield

    app = FastAPI(title="AegisFlow demo", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=LOCAL_HOSTS)
    router = APIRouter(prefix="/demo")

    def presenter() -> Presenter:
        return holder["presenter"]

    @router.get("", include_in_schema=False)
    def index():
        return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-store"})

    @router.get("/api/scenarios")
    def list_scenarios():
        data = presenter().data
        return {"configs": data["configs"], "stories": data["stories"]}

    @router.get("/api/bootstrap")
    def bootstrap():
        return {**presenter().data, "state": presenter().payload()}

    @router.get("/api/state")
    def state():
        return presenter().payload()

    @router.post("/api/start", dependencies=[Depends(require_json)])
    def start(body: StartRequest):
        p = presenter()
        if body.scenario is not None and body.scenario not in engine.STORY_BY_ID:
            raise HTTPException(status_code=404, detail="unknown scenario")
        for key in ("act", "scenario", "mode"):
            value = getattr(body, key)
            if value is not None:
                p.state[key] = value
        p.state["cursor"] = 0
        return p.publish()

    @router.post("/api/step", dependencies=[Depends(require_json)])
    def step(body: StepRequest):
        p = presenter()
        delta = 1 if body.direction == "next" else -1
        p.state["cursor"] = max(0, min(p.total(), p.state["cursor"] + delta))
        return p.publish()

    @router.post("/api/reset", dependencies=[Depends(require_json)])
    def reset():
        p = presenter()
        p.state["cursor"] = 0
        return p.publish()

    @router.get("/api/stream")
    async def stream(request: Request, once: bool = False):
        p = presenter()
        queue: asyncio.Queue = asyncio.Queue()
        p.subscribers.add(queue)

        async def events():
            try:
                yield f"data: {json.dumps(p.payload())}\n\n"
                if once:
                    return
                while not await request.is_disconnected():
                    try:
                        message = await asyncio.wait_for(queue.get(), timeout=10)
                        yield f"data: {json.dumps(message)}\n\n"
                    except asyncio.TimeoutError:
                        yield ": keep-alive\n\n"
            finally:
                p.subscribers.discard(queue)

        return StreamingResponse(events(), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"})

    app.include_router(router)
    app.mount("/demo/static", StaticFiles(directory=STATIC), name="demo-static")

    @app.get("/", include_in_schema=False)
    def root():
        return RedirectResponse("/demo")

    return app
