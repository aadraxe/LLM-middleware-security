"""Start the offline web demo:  venv\\Scripts\\python.exe -B -m app.demo

Binds to 127.0.0.1 only and opens http://127.0.0.1:8765/demo in the default
browser once every scenario has been computed.
"""
import argparse
import threading
import time
import urllib.request
import webbrowser

import uvicorn

from .server import create_app

HOST = "127.0.0.1"


def main(argv=None):
    parser = argparse.ArgumentParser(description="AegisFlow offline web demo (127.0.0.1 only).")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true", help="do not open a browser window")
    args = parser.parse_args(argv)
    url = f"http://{HOST}:{args.port}/demo"

    def open_when_ready():
        for _ in range(120):
            try:
                with urllib.request.urlopen(f"http://{HOST}:{args.port}/demo/api/state", timeout=1):
                    break
            except OSError:
                time.sleep(0.25)
        print(f"\n  AegisFlow demo ready:  {url}\n  Press Ctrl+C to stop.\n", flush=True)
        if not args.no_browser:
            webbrowser.open(url)

    threading.Thread(target=open_when_ready, daemon=True).start()
    print("  Computing all scenarios (offline, about 5 seconds)...", flush=True)
    uvicorn.run(create_app(), host=HOST, port=args.port, log_level="warning", access_log=False,
                timeout_graceful_shutdown=1)


if __name__ == "__main__":
    main()
