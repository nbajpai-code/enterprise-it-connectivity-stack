"""L3 Path & Local Host Network Posture Triage (Safe Subprocess Wrappers)."""

from __future__ import annotations

import platform
import re
import shutil
import socket
import subprocess
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional

_SAFE_HOST_RE = re.compile(r"^[A-Za-z0-9.\-:]+$")


@dataclass(frozen=True)
class PingTriageResult:
    """ICMP reachability, packet loss, and RTT summary."""

    host: str
    reachable: bool
    packets_sent: int
    packet_loss_pct: Optional[float]
    avg_rtt_ms: Optional[float]
    status: str
    raw_summary: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


def get_local_network_posture() -> Dict[str, object]:
    """Return local host identity and primary outbound interface IP without external dependencies."""
    hostname = socket.gethostname()
    primary_ip: Optional[str] = None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("192.0.2.1", 80))
            primary_ip = s.getsockname()[0]
    except OSError:
        primary_ip = "127.0.0.1"

    return {
        "hostname": hostname,
        "platform": platform.system(),
        "primary_outbound_ip": primary_ip,
        "tools_available": {
            "ping": bool(shutil.which("ping")),
            "traceroute": bool(shutil.which("traceroute") or shutil.which("tracert")),
            "dig": bool(shutil.which("dig")),
            "nslookup": bool(shutil.which("nslookup")),
        },
    }


def triage_ping(host: str, count: int = 3, timeout_s: int = 4) -> PingTriageResult:
    """Run bounded ICMP ping with strict host validation (no shell interpolation)."""
    target = host.strip()
    if not target or not _SAFE_HOST_RE.match(target):
        raise ValueError("host contains invalid characters.")
    if count < 1 or count > 10:
        raise ValueError("count must be in [1, 10].")

    ping_bin = shutil.which("ping")
    if not ping_bin:
        return PingTriageResult(
            host=target,
            reachable=False,
            packets_sent=count,
            packet_loss_pct=None,
            avg_rtt_ms=None,
            status="UNAVAILABLE",
            raw_summary="ping binary not found on host.",
        )

    is_win = platform.system().lower().startswith("win")
    cmd: List[str] = [ping_bin, "-n" if is_win else "-c", str(count), target]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=max(timeout_s, count + 3),
            check=False,
        )
        out = (proc.stdout or "") + "\n" + (proc.stderr or "")
    except subprocess.TimeoutExpired:
        return PingTriageResult(
            host=target,
            reachable=False,
            packets_sent=count,
            packet_loss_pct=100.0,
            avg_rtt_ms=None,
            status="FAIL",
            raw_summary="ICMP ping timed out.",
        )

    loss_match = re.search(r"(\d+(?:\.\d+)?)%\s*(?:packet\s*)?loss", out, re.IGNORECASE)
    loss_pct = float(loss_match.group(1)) if loss_match else (0.0 if proc.returncode == 0 else 100.0)

    rtt_match = re.search(r"=\s*[\d.]+/([\d.]+)/[\d.]+", out)
    avg_rtt = round(float(rtt_match.group(1)), 2) if rtt_match else None

    reachable = proc.returncode == 0 and loss_pct < 100.0
    if not reachable:
        status = "FAIL"
    elif loss_pct > 0.0 or (avg_rtt is not None and avg_rtt > 150.0):
        status = "WARN"
    else:
        status = "OK"

    lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
    summary = " | ".join(lines[-2:]) if lines else "No output"
    return PingTriageResult(
        host=target,
        reachable=reachable,
        packets_sent=count,
        packet_loss_pct=loss_pct,
        avg_rtt_ms=avg_rtt,
        status=status,
        raw_summary=summary,
    )
