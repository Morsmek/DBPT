"""
CTPA v3.0 - Cyber Threat & Predictive Assessment: local bridge server
=====================================================================

A tiny stdlib HTTP server so the browser tool (ctpa_v3.html) can use the
Python pipeline, which the browser cannot call directly (SOAP, cross-origin,
and API keys must stay server-side).

Endpoints
---------
  GET /search?q=<name>
        -> {"results": [ {name, krs, regon, nip, domain, city, source}, ... ]}
  GET /assess?krs=<krs>&vendors=citrix,ivanti&mode=base_rate&window=180
        -> full enriched assessment: per-signal values + provenance,
           layer scores, probability, band, relative risk.
  GET /            -> serves ctpa_v3.html
  GET /health      -> {"ok": true}

Run:   python3 ctpa_server.py            (defaults to http://127.0.0.1:8765)
Then open http://127.0.0.1:8765/ in a browser.

Live data: KRS resolver + CISA KEV + EPSS are live (no key). Shodan and
credential exposure stay estimated/flagged unless their keys are configured
(SHODAN_API_KEY, and a credential feed you wire into ctpa_enrich).

This is a local developer convenience server: bound to 127.0.0.1, no auth,
single-threaded. Not for public deployment as-is.
"""

from __future__ import annotations

import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

import ctpa_search as search
import ctpa_enrich as enrich
import ctpa_portfolio as portfolio

def _asset_dir() -> str:
    """Locate bundled assets whether running as a script or a PyInstaller
    frozen exe (which unpacks data files to sys._MEIPASS)."""
    base = getattr(sys, "_MEIPASS", None)
    if base:
        return base
    return os.path.dirname(os.path.abspath(__file__))


HERE = _asset_dir()
HTML_PATH = os.path.join(HERE, "ctpa_v3.html")


def _signal_payload(ea: "enrich.EnrichedAssessment") -> dict:
    a = ea.assessment
    return {
        "company": {
            "name": ea.company.name,
            "krs": ea.company.krs,
            "pkd": ea.company.pkd_primary,
            "nis2_class": ea.company.nis2_class,
            "nis2_sector": ea.company.nis2_sector,
            "engine_sector": ea.company.engine_sector,
            "resolved": ea.company.raw_ok,
        },
        "signals": {k: {"value": s.value, "source": s.source,
                        "detail": s.detail}
                    for k, s in ea.signals.items()},
        "result": {
            "structural": round(a.structural.score, 1),
            "tactical": round(a.tactical.score, 1),
            "probability": a.probability,
            "band_low": a.probability_band_low,
            "band_high": a.probability_band_high,
            "risk_band": a.risk_band,
            "rr_vs_base": a.rr_vs_base,
            "calibration_mode": a.calibration_mode,
            "sector": a.sector,
            "window_days": a.window_days,
            "lead_time": a.lead_time,   # {lead_time_days, driver_key, driver_name} or null
        },
    }


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, payload, content_type="application/json"):
        body = (json.dumps(payload).encode("utf-8")
                if content_type == "application/json" else payload)
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):           # quieter logging
        print(f"  {self.address_string()} - {fmt % args}")

    def do_GET(self):
        parsed = urlparse(self.path)
        path, qs = parsed.path, parse_qs(parsed.query)

        if path in ("/", "/index.html"):
            try:
                with open(HTML_PATH, "rb") as f:
                    return self._send(200, f.read(), "text/html; charset=utf-8")
            except FileNotFoundError:
                return self._send(404, b"ctpa_v3.html not found", "text/plain")

        if path == "/health":
            return self._send(200, {"ok": True})

        if path == "/feeds":
            try:
                return self._send(200, {"feeds": enrich.feed_status()})
            except Exception as exc:               # noqa: BLE001
                return self._send(500, {"error": str(exc)})

        if path == "/search":
            q = (qs.get("q") or [""])[0]
            hits = search.search_company(q)
            return self._send(200, {"results": [h.to_dict() for h in hits]})

        if path == "/sectors":
            return self._send(200, {"sectors": portfolio.list_sectors()})

        if path == "/sector":
            sec = (qs.get("sector") or ["banks"])[0]
            mode = (qs.get("mode") or ["base_rate"])[0]
            window = int((qs.get("window") or ["180"])[0])
            live = (qs.get("live") or ["0"])[0].lower() in ("1", "true", "yes")
            force = (qs.get("force") or ["0"])[0].lower() in ("1", "true", "yes")
            try:
                return self._send(200, portfolio.assess_sector(
                    sec, mode=mode, window=window, use_live=live, force=force))
            except Exception as exc:               # noqa: BLE001
                return self._send(500, {"error": str(exc)})

        if path == "/watchlist":
            mode = (qs.get("mode") or ["base_rate"])[0]
            window = int((qs.get("window") or ["180"])[0])
            live = (qs.get("live") or ["0"])[0].lower() in ("1", "true", "yes")
            force = (qs.get("force") or ["0"])[0].lower() in ("1", "true", "yes")
            items = portfolio.load_watchlist()
            rows = portfolio.assess_batch(items, sector="watchlist", mode=mode,
                                          window=window, use_live=live, force=force)
            return self._send(200, {"rows": [r.to_dict() for r in rows],
                                    "items": items})

        if path == "/assess":
            krs = (qs.get("krs") or [None])[0]
            domain = (qs.get("domain") or [None])[0]
            vendors = (qs.get("vendors") or [""])[0]
            vendor_list = [v.strip().lower() for v in vendors.split(",")
                           if v.strip()] or None
            software = (qs.get("software") or [""])[0]
            software_list = [s.strip().lower() for s in software.split(",")
                             if s.strip()] or None

            def _tri(name):
                v = (qs.get(name) or [None])[0]
                if v is None:
                    return None
                return v.lower() in ("1", "true", "yes", "on")

            mode = (qs.get("mode") or ["base_rate"])[0]
            window = int((qs.get("window") or ["180"])[0])
            try:
                ea = enrich.build_and_assess(
                    krs_number=krs, domain=domain,
                    vendor_products=vendor_list,
                    software_in_use=software_list,
                    geo_flag=_tri("geo"), cluster_flag=_tri("cluster"),
                    calibration_mode=mode, window_days=window)
                return self._send(200, _signal_payload(ea))
            except Exception as exc:               # noqa: BLE001
                return self._send(500, {"error": str(exc)})

        return self._send(404, {"error": "unknown endpoint"})

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path == "/watchlist/add":
            try:
                n = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(n) or b"{}")
                items = portfolio.add_to_watchlist(
                    data.get("name", "?"), data.get("krs", ""),
                    data.get("domain", ""), data.get("vendors", ""),
                    data.get("software", ""))
                return self._send(200, {"items": items})
            except Exception as exc:               # noqa: BLE001
                return self._send(500, {"error": str(exc)})
        if parsed.path == "/watchlist/remove":
            try:
                n = int(self.headers.get("Content-Length", 0))
                data = json.loads(self.rfile.read(n) or b"{}")
                items = portfolio.remove_from_watchlist(data.get("krs", ""))
                return self._send(200, {"items": items})
            except Exception as exc:               # noqa: BLE001
                return self._send(500, {"error": str(exc)})
        return self._send(404, {"error": "unknown endpoint"})

    def do_OPTIONS(self):                          # CORS preflight for POST
        self.send_response(204)
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "Content-Type")
        self.end_headers()


def main():
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=8765)
    args = p.parse_args()
    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(f"CTPA v3.0 bridge server -> http://{args.host}:{args.port}/")
    print("  GET /search?q=orange    GET /assess?krs=0000010681&vendors=citrix")
    print("  Ctrl-C to stop.")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped.")


if __name__ == "__main__":
    main()
