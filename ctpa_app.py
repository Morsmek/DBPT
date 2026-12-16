"""
CTPA v3.0 - Cyber Threat & Predictive Assessment: single-entry launcher
=======================================================================

The one thing you run. It:
  1. picks a free local port,
  2. starts the bridge server (KRS resolver + CISA KEV/EPSS, live),
  3. opens your default browser to the tool,
  4. keeps running until you close the window / press Ctrl-C.

Run as a script:        python3 ctpa_app.py
Or build a standalone:  see build_exe.bat (Windows) -> produces CTPA.exe,
                        which double-clicks to do exactly the above with no
                        Python required.

Works both as a plain script and as a PyInstaller frozen exe (the bundled
ctpa_v3.html is located via sys._MEIPASS inside ctpa_server).
"""

from __future__ import annotations

import functools
import socket
import sys
import threading
import time
import webbrowser
from http.server import ThreadingHTTPServer

import ctpa_server

# Frozen exes buffer stdout, hiding the startup banner. Force line-buffered
# unbuffered prints so the user always sees the URL immediately.
try:
    sys.stdout.reconfigure(line_buffering=True)        # py3.7+
except Exception:                                      # noqa: BLE001
    pass
print = functools.partial(print, flush=True)           # noqa: A001


def _free_port(preferred: int = 8765) -> int:
    """Return the preferred port if free, else an OS-assigned free port."""
    for port in (preferred, 0):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind(("127.0.0.1", port))
            chosen = s.getsockname()[1]
            s.close()
            return chosen
        except OSError:
            s.close()
            continue
    return preferred


def main() -> None:
    host = "127.0.0.1"
    # Honor CTPA_PORT if set (used by CI smoke tests); else pick a free port.
    import os
    env_port = os.environ.get("CTPA_PORT")
    port = int(env_port) if env_port else _free_port(8765)
    url = f"http://{host}:{port}/"

    srv = ThreadingHTTPServer((host, port), ctpa_server.Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()

    print("=" * 60)
    print("  CTPA v3.0 - Cyber Threat & Predictive Assessment")
    print("=" * 60)
    print(f"  Running at: {url}")
    print("  Live data : Polish KRS registry + CISA KEV + FIRST.org EPSS")
    print("  Search a company by name, pick it, and the model auto-fills.")
    print()
    print("  Keep this window open while you use the tool.")
    print("  Close it (or press Ctrl-C) to stop.")
    print("=" * 60)

    # give the server a beat, then open the browser
    time.sleep(0.6)
    try:
        webbrowser.open(url)
    except Exception:                              # noqa: BLE001
        print(f"  (Could not auto-open a browser - go to {url} manually.)")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n  Stopping CTPA. Goodbye.")
        srv.shutdown()


if __name__ == "__main__":
    main()
