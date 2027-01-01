"""Zero-Dependency Enterprise IT Connectivity Triage REST API & Web Console."""

from __future__ import annotations

import json
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from triage import __version__
from triage.cisco_kb import CISCO_KB, get_cisco_guidance
from triage.dns_triage import triage_dns
from triage.http_triage import triage_http
from triage.hybrid_kb import HYBRID_KB, get_hybrid_guidance
from triage.incident_engine import run_full_triage
from triage.ledger import IncidentLedger
from triage.path_triage import get_local_network_posture, triage_ping
from triage.sweep import PLAYBOOK_CATALOG, run_blast_radius_sweep
from triage.tcp_triage import triage_tcp_ports
from triage.tls_triage import triage_tls

CONSOLE_HTML = Path(__file__).resolve().parent / "console.html"


class ConnectivityTriageApp:
    """In-process testable HTTP router for the Enterprise IT Connectivity Triage Stack."""

    def __init__(self, db_path: str | Path = "triage_ledger.db") -> None:
        self.ledger = IncidentLedger(db_path)

    def close(self) -> None:
        self.ledger.close()

    def dispatch(
        self, method: str, raw_path: str, body: Optional[Dict[str, Any]] = None
    ) -> Tuple[int, str, Any]:
        upper = method.upper()
        path = urlparse(raw_path).path.rstrip("/") or "/"
        payload = body or {}

        if upper == "GET":
            if path == "/":
                html = CONSOLE_HTML.read_text(encoding="utf-8") if CONSOLE_HTML.exists() else "<h1>Triage Console</h1>"
                return int(HTTPStatus.OK), "text/html; charset=utf-8", html
            if path == "/health":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {"status": "ok", "version": __version__, "posture": get_local_network_posture()},
                )
            if path == "/api/incidents":
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {"incidents": self.ledger.list_recent(limit=25)},
                )
            if path == "/api/cisco-kb":
                return int(HTTPStatus.OK), "application/json; charset=utf-8", {"cisco_kb": CISCO_KB}
            if path.startswith("/api/cisco-kb/"):
                cause = path.split("/api/cisco-kb/", 1)[1].strip("/")
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {"root_cause": cause.upper(), "guidance": get_cisco_guidance(cause)},
                )
            if path == "/api/hybrid-kb":
                return int(HTTPStatus.OK), "application/json; charset=utf-8", {"hybrid_kb": HYBRID_KB}
            if path == "/api/playbooks":
                return int(HTTPStatus.OK), "application/json; charset=utf-8", {"playbooks": PLAYBOOK_CATALOG}
            if path.startswith("/api/hybrid-kb/"):
                cause = path.split("/api/hybrid-kb/", 1)[1].strip("/")
                return (
                    int(HTTPStatus.OK),
                    "application/json; charset=utf-8",
                    {"root_cause": cause.upper(), "guidance": get_hybrid_guidance(cause)},
                )
            if path.startswith("/api/incidents/") and path.endswith("/markdown"):
                inc_id = path.split("/api/incidents/", 1)[1].rsplit("/markdown", 1)[0].strip("/")
                md = self.ledger.get_markdown(inc_id)
                if md is None:
                    return int(HTTPStatus.NOT_FOUND), "application/json; charset=utf-8", {"error": f"Incident '{inc_id}' not found."}
                return int(HTTPStatus.OK), "text/markdown; charset=utf-8", md
            return int(HTTPStatus.NOT_FOUND), "application/json; charset=utf-8", {"error": f"Route '{path}' not found."}

        if upper == "POST":
            try:
                if path == "/api/triage/full":
                    target = str(payload.get("target") or "")
                    port_raw = payload.get("port")
                    report = run_full_triage(
                        target,
                        port=None if port_raw is None else int(port_raw),
                        timeout_s=float(payload.get("timeout_s", 4.0)),
                        sla_ms=float(payload.get("sla_ms", 1000.0)),
                    )
                    self.ledger.record(report)
                    out = report.to_dict()
                    out["markdown"] = report.to_markdown()
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", out

                if path == "/api/triage/dns":
                    res = triage_dns(str(payload.get("host") or ""))
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", res.to_dict()

                if path == "/api/triage/tcp":
                    host = str(payload.get("host") or "")
                    raw_ports = payload.get("ports") or [80, 443, 22]
                    if not isinstance(raw_ports, list):
                        raise ValueError("Field 'ports' must be a list of integers.")
                    probes = triage_tcp_ports(host, [int(p) for p in raw_ports], timeout_s=float(payload.get("timeout_s", 3.0)))
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", {"host": host, "probes": [p.to_dict() for p in probes]}

                if path == "/api/triage/tls":
                    res = triage_tls(
                        str(payload.get("host") or ""),
                        port=int(payload.get("port", 443)),
                        timeout_s=float(payload.get("timeout_s", 4.0)),
                    )
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", res.to_dict()

                if path == "/api/triage/http":
                    res = triage_http(
                        str(payload.get("url") or ""),
                        timeout_s=float(payload.get("timeout_s", 5.0)),
                        sla_ms=float(payload.get("sla_ms", 1000.0)),
                    )
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", res.to_dict()

                if path == "/api/triage/ping":
                    res = triage_ping(
                        str(payload.get("host") or ""),
                        count=int(payload.get("count", 3)),
                    )
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", res.to_dict()

                if path == "/api/triage/sweep":
                    raw_targets = payload.get("targets")
                    if not isinstance(raw_targets, list):
                        raise ValueError("Field 'targets' must be a list of URLs or host:port strings.")
                    sweep_res = run_blast_radius_sweep(
                        [str(t) for t in raw_targets],
                        timeout_s=float(payload.get("timeout_s", 3.0)),
                        sla_ms=float(payload.get("sla_ms", 1000.0)),
                    )
                    return int(HTTPStatus.OK), "application/json; charset=utf-8", sweep_res.to_dict()
            except (TypeError, ValueError) as exc:
                return int(HTTPStatus.BAD_REQUEST), "application/json; charset=utf-8", {"error": str(exc)}

            return int(HTTPStatus.NOT_FOUND), "application/json; charset=utf-8", {"error": f"Route '{path}' not found."}

        return int(HTTPStatus.METHOD_NOT_ALLOWED), "application/json; charset=utf-8", {"error": f"Method '{upper}' not allowed."}


class TriageServer(ThreadingHTTPServer):
    allow_reuse_address = True

    def __init__(self, server_address: Tuple[str, int], *, db_path: str | Path = "triage_ledger.db") -> None:
        self.app = ConnectivityTriageApp(db_path=db_path)
        super().__init__(server_address, TriageHandler)

    def server_close(self) -> None:
        try:
            self.app.close()
        finally:
            super().server_close()


class TriageHandler(BaseHTTPRequestHandler):
    server: TriageServer  # type: ignore[assignment]

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def _send(self, status: int, ctype: str, payload: Any) -> None:
        raw = payload.encode("utf-8") if isinstance(payload, str) else json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:  # noqa: N802
        st, ctype, payload = self.server.app.dispatch("GET", self.path)
        self._send(st, ctype, payload)

    def do_POST(self) -> None:  # noqa: N802
        length = int(self.headers.get("Content-Length") or 0)
        body: Dict[str, Any] = {}
        if length > 0:
            try:
                body = json.loads(self.rfile.read(length).decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                self._send(int(HTTPStatus.BAD_REQUEST), "application/json; charset=utf-8", {"error": str(exc)})
                return
        st, ctype, payload = self.server.app.dispatch("POST", self.path, body)
        self._send(st, ctype, payload)
