"""Deterministic offline-safe tests for the Enterprise IT Connectivity Triage Stack."""

from __future__ import annotations

import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from triage.api import ConnectivityTriageApp
from triage.cli import main as cli_main
from triage.dns_triage import triage_dns
from triage.http_triage import triage_http
from triage.incident_engine import run_full_triage
from triage.sweep import run_blast_radius_sweep
from triage.tcp_triage import probe_tcp_port


class _DummyOkHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):  # noqa: A002
        return

    def do_GET(self):  # noqa: N802
        if self.path == "/fail500":
            self.send_response(503)
            self.send_header("Server", "DummyOrigin/1.0")
            self.end_headers()
            self.wfile.write(b"Service Unavailable")
            return
        self.send_response(200)
        self.send_header("Server", "DummyOrigin/1.0")
        self.send_header("X-Cache", "HIT")
        self.end_headers()
        self.wfile.write(b"OK")


def _start_local_http_server() -> tuple[HTTPServer, int]:
    srv = HTTPServer(("127.0.0.1", 0), _DummyOkHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, port


def _find_closed_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_dns_localhost_and_invalid_host() -> None:
    ok = triage_dns("localhost")
    assert ok.resolved is True
    assert ok.status in ("OK", "WARN")

    bad = triage_dns("nonexistent.invalid.corp.example")
    assert bad.resolved is False
    assert bad.status == "FAIL"


def test_tcp_open_vs_closed_rst() -> None:
    srv, open_port = _start_local_http_server()
    try:
        open_res = probe_tcp_port("127.0.0.1", open_port, timeout_s=2.0)
        assert open_res.reachable is True
        assert open_res.classification in ("OPEN", "HIGH_LATENCY")

        closed_port = _find_closed_port()
        closed_res = probe_tcp_port("127.0.0.1", closed_port, timeout_s=2.0)
        assert closed_res.reachable is False
        assert closed_res.classification == "PORT_CLOSED_RST"
    finally:
        srv.shutdown()
        srv.server_close()


def test_http_and_full_triage_root_cause_classification() -> None:
    srv, port = _start_local_http_server()
    try:
        ok_http = triage_http(f"http://127.0.0.1:{port}/")
        assert ok_http.reachable is True
        assert ok_http.status_code == 200
        assert ok_http.proxy_or_cdn_hints.get("X-Cache") == "HIT"

        healthy = run_full_triage(f"http://127.0.0.1:{port}/")
        assert healthy.probable_root_cause == "HEALTHY"
        assert healthy.severity == "P4"
        assert "Enterprise Connectivity Triage Report" in healthy.to_markdown()

        err500 = run_full_triage(f"http://127.0.0.1:{port}/fail500")
        assert err500.probable_root_cause == "HTTP_5XX_UPSTREAM"
        assert err500.severity == "P1"

        closed = run_full_triage(f"127.0.0.1:{_find_closed_port()}")
        assert closed.probable_root_cause == "SERVICE_PORT_CLOSED"
        assert closed.severity == "P1"
    finally:
        srv.shutdown()
        srv.server_close()


def test_rest_api_ledger_and_cli() -> None:
    srv, port = _start_local_http_server()
    app = ConnectivityTriageApp(":memory:")
    try:
        st, _, health = app.dispatch("GET", "/health")
        assert st == 200
        assert health["status"] == "ok"

        st, ctype, html = app.dispatch("GET", "/")
        assert st == 200
        assert "text/html" in ctype
        assert "Enterprise IT Connectivity War-Room &amp; Triage Console" in html

        st, _, full = app.dispatch("POST", "/api/triage/full", {"target": f"http://127.0.0.1:{port}/"})
        assert st == 200
        assert full["probable_root_cause"] == "HEALTHY"
        inc_id = full["incident_id"]

        st, _, ledger = app.dispatch("GET", "/api/incidents")
        assert st == 200
        assert any(i["incident_id"] == inc_id for i in ledger["incidents"])

        st, _, md = app.dispatch("GET", f"/api/incidents/{inc_id}/markdown")
        assert st == 200
        assert inc_id in md
        assert "Cisco Troubleshooting Guidance" in md
        assert "Hybrid Cloud Guidance" in md

        st, _, kb = app.dispatch("GET", "/api/cisco-kb/FIREWALL_OR_ROUTING_DROP")
        assert st == 200
        assert any("packet-tracer" in cmd for cmd in kb["guidance"]["commands"])
        assert len(kb["guidance"]["docs"]) >= 3

        st, _, hkb = app.dispatch("GET", "/api/hybrid-kb/FIREWALL_OR_ROUTING_DROP")
        assert st == 200
        assert any("directconnect" in cmd for cmd in hkb["guidance"]["commands"])
        assert len(hkb["guidance"]["docs"]) >= 4

        rc = cli_main(["full", f"http://127.0.0.1:{port}/", "--db", ":memory:"])
        assert rc == 0

        rc2 = cli_main(["cisco-kb", "--cause", "DNS_FAILURE"])
        assert rc2 == 0

        rc3 = cli_main(["hybrid-kb", "--cause", "FIREWALL_OR_ROUTING_DROP"])
        assert rc3 == 0

        st, _, pbs = app.dispatch("GET", "/api/playbooks")
        assert st == 200
        assert len(pbs["playbooks"]) == 5

        st, _, sw = app.dispatch(
            "POST",
            "/api/triage/sweep",
            {"targets": [f"http://127.0.0.1:{port}/", f"127.0.0.1:{_find_closed_port()}"]},
        )
        assert st == 200
        assert sw["blast_radius_classification"] == "SINGLE_SERVICE_INCIDENT"
        assert sw["healthy_count"] == 1
        assert sw["degraded_or_failed_count"] == 1

        dns_sw = run_blast_radius_sweep(["bad1.invalid.example", "bad2.invalid.example"])
        assert dns_sw.blast_radius_classification == "DNS_INFRASTRUCTURE_OUTAGE"

        rc4 = cli_main(["playbooks"])
        assert rc4 == 0
        rc5 = cli_main(["sweep", "--targets", f"http://127.0.0.1:{port}/"])
        assert rc5 == 0
    finally:
        app.close()
        srv.shutdown()
        srv.server_close()
