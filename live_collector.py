"""Safe, external live-flow collector for CyberDefenseAI.

Run this process on the host or sensor that is permitted to observe traffic.
It does not inspect or retain packet payloads, does not alter host networking,
and sends bounded flow summaries to the authenticated dashboard API.  The web
application deliberately never starts this process itself.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import queue
import signal
import threading
import time
from dataclasses import dataclass
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlparse
from urllib.request import Request, urlopen
from uuid import uuid4

from scapy.all import ICMP, IP, IPv6, TCP, UDP, get_if_list, sniff


LOGGER = logging.getLogger("cyberdefense.live_collector")
MAX_OBSERVATION_BYTES = 10_000_000


class SubmissionRejected(RuntimeError):
    """The server accepted the connection but rejected this collector."""


class ObservationRejected(RuntimeError):
    """One malformed flow was refused; the collector credential remains valid."""


@dataclass
class Flow:
    source_ip: str
    destination_ip: str
    source_port: int
    destination_port: int
    protocol: str
    started_at: float
    last_seen_at: float
    source_bytes: int = 0
    destination_bytes: int = 0
    source_packets: int = 0
    destination_packets: int = 0


class FlowAggregator:
    """Bounded bidirectional flow summaries; packet bodies never leave Scapy."""

    def __init__(self, flush_seconds: float, timeout_seconds: float, max_flows: int):
        self.flush_seconds = flush_seconds
        self.timeout_seconds = timeout_seconds
        self.max_flows = max_flows
        self.flows: dict[tuple[Any, ...], Flow] = {}
        self.dropped_new_flows = 0

    @staticmethod
    def _key(event: dict[str, Any]):
        source = (event["source_ip"], event["source_port"])
        destination = (event["destination_ip"], event["destination_port"])
        first, second = sorted((source, destination))
        return first, second, event["protocol"]

    @staticmethod
    def _is_source_direction(flow: Flow, event: dict[str, Any]):
        return (
            flow.source_ip == event["source_ip"]
            and flow.destination_ip == event["destination_ip"]
            and flow.source_port == event["source_port"]
            and flow.destination_port == event["destination_port"]
        )

    @staticmethod
    def _observation(flow: Flow, ended_at: float):
        return {
            "observation_id": str(uuid4()),
            "source_ip": flow.source_ip,
            "destination_ip": flow.destination_ip,
            "source_port": flow.source_port,
            "destination_port": flow.destination_port,
            "protocol": flow.protocol,
            "source_bytes": flow.source_bytes,
            "destination_bytes": flow.destination_bytes,
            "source_packets": flow.source_packets,
            "destination_packets": flow.destination_packets,
            "duration_ms": max(0, min(300_000, int((ended_at - flow.started_at) * 1000))),
        }

    def record(self, event: dict[str, Any], now: float | None = None):
        """Add a packet-header event and return summaries ready to upload."""
        now = time.monotonic() if now is None else now
        key = self._key(event)
        flow = self.flows.get(key)
        if flow is None:
            if len(self.flows) >= self.max_flows:
                self.dropped_new_flows += 1
                return []
            flow = Flow(
                source_ip=event["source_ip"], destination_ip=event["destination_ip"],
                source_port=event["source_port"], destination_port=event["destination_port"],
                protocol=event["protocol"], started_at=now, last_seen_at=now,
            )
            self.flows[key] = flow

        source_direction = self._is_source_direction(flow, event)
        direction_bytes = flow.source_bytes if source_direction else flow.destination_bytes
        ready = []
        # Keep every emitted summary within the server contract.  This is a
        # truthful segment of one observed flow, not synthetic traffic.
        if direction_bytes and direction_bytes + event["packet_bytes"] > MAX_OBSERVATION_BYTES:
            ready.append(self._observation(flow, now))
            flow = Flow(
                source_ip=event["source_ip"], destination_ip=event["destination_ip"],
                source_port=event["source_port"], destination_port=event["destination_port"],
                protocol=event["protocol"], started_at=now, last_seen_at=now,
            )
            self.flows[key] = flow
            source_direction = True

        if source_direction:
            flow.source_packets += 1
            flow.source_bytes += event["packet_bytes"]
        else:
            flow.destination_packets += 1
            flow.destination_bytes += event["packet_bytes"]
        flow.last_seen_at = now

        if event.get("closed") or now - flow.started_at >= self.flush_seconds:
            del self.flows[key]
            ready.append(self._observation(flow, now))
        return ready

    def expire(self, now: float | None = None):
        """Upload inactive flows and remove them so a quiet sensor uses no memory."""
        now = time.monotonic() if now is None else now
        expired = [key for key, flow in self.flows.items() if now - flow.last_seen_at >= self.timeout_seconds]
        observations = []
        for key in expired:
            observations.append(self._observation(self.flows.pop(key), now))
        return observations

    def flush(self):
        now = time.monotonic()
        observations = [self._observation(flow, now) for flow in self.flows.values()]
        self.flows.clear()
        return observations


def packet_event(packet):
    """Read only IP/TCP/UDP header metadata from a Scapy packet."""
    if packet.haslayer(IP):
        layer = packet[IP]
    elif packet.haslayer(IPv6):
        layer = packet[IPv6]
    else:
        return None

    protocol, source_port, destination_port, closed = "other", 0, 0, False
    if packet.haslayer(TCP):
        protocol = "tcp"
        source_port, destination_port = int(packet[TCP].sport), int(packet[TCP].dport)
        # FIN or RST ends a TCP conversation.  This reads the header flag only.
        closed = bool(int(packet[TCP].flags) & 0x05)
    elif packet.haslayer(UDP):
        protocol = "udp"
        source_port, destination_port = int(packet[UDP].sport), int(packet[UDP].dport)
    elif packet.haslayer(ICMP):
        protocol = "icmp"

    packet_bytes = len(packet)
    if packet_bytes <= 0 or packet_bytes > MAX_OBSERVATION_BYTES:
        return None
    return {
        "source_ip": str(layer.src), "destination_ip": str(layer.dst),
        "source_port": source_port, "destination_port": destination_port,
        "protocol": protocol, "packet_bytes": packet_bytes, "closed": closed,
    }


class CollectorApiClient:
    def __init__(self, api_url: str, collector_id: str, token: str, allow_insecure_http: bool):
        parsed = urlparse(api_url)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.query or parsed.fragment:
            raise ValueError("api-url must be an absolute HTTP(S) origin without a query or fragment.")
        loopback_hosts = {"localhost", "127.0.0.1", "::1"}
        is_loopback = (parsed.hostname or "").lower() in loopback_hosts
        if parsed.scheme != "https" and (not allow_insecure_http or not is_loopback):
            raise ValueError("HTTPS is required except for an explicitly allowed local loopback development dashboard.")
        if not collector_id.startswith("col_") or not token:
            raise ValueError("A collector ID and token are required.")
        self.endpoint = api_url.rstrip("/") + "/api/collector/v1/observations"
        self.control_endpoint = api_url.rstrip("/") + "/api/collector/v1/control"
        self.collector_id = collector_id
        self.token = token

    def _headers(self):
        return {
            "Authorization": "Bearer " + self.token,
            "X-Collector-ID": self.collector_id,
            "User-Agent": "CyberDefenseAI-LiveCollector/1.0",
        }

    def submit(self, observation: dict[str, Any]):
        body = json.dumps(observation, separators=(",", ":")).encode("utf-8")
        request = Request(
            self.endpoint,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", **self._headers()},
        )
        try:
            with urlopen(request, timeout=10) as response:
                # 202 confirms a server-side stop command discarded an
                # in-flight summary; it is not a delivery failure.
                if response.status not in {200, 201, 202}:
                    raise RuntimeError("Unexpected collector API response.")
        except HTTPError as error:
            if error.code in {401, 403, 404}:
                raise SubmissionRejected("The dashboard rejected this collector credential.") from None
            if error.code in {400, 413, 422}:
                raise ObservationRejected("The dashboard rejected one malformed flow summary.") from None
            raise RuntimeError("The dashboard returned a temporary server error.") from None
        except (URLError, TimeoutError, OSError) as error:
            raise RuntimeError("The dashboard could not be reached.") from error

    def control(self, runtime_state):
        """Heartbeat and receive the dashboard's authenticated start/stop command."""
        request = Request(
            self.control_endpoint + "?" + urlencode({"state": runtime_state}),
            method="GET",
            headers=self._headers(),
        )
        try:
            with urlopen(request, timeout=10) as response:
                if response.status != 200:
                    raise RuntimeError("Unexpected collector control response.")
                payload = json.loads(response.read().decode("utf-8"))
        except HTTPError as error:
            if error.code in {400, 401, 403, 404}:
                raise SubmissionRejected("The dashboard rejected this collector credential.") from None
            raise RuntimeError("The dashboard control service returned a temporary error.") from None
        except (URLError, TimeoutError, OSError, ValueError, json.JSONDecodeError) as error:
            raise RuntimeError("The dashboard control service could not be reached.") from error
        if payload.get("desired_state") not in {"running", "stopped"}:
            raise RuntimeError("The dashboard sent an invalid collector command.")
        try:
            poll_after = int(payload.get("poll_after_seconds", 5))
        except (TypeError, ValueError):
            poll_after = 5
        return payload["desired_state"], min(max(poll_after, 1), 60)


class CollectorRuntime:
    """Keep capture callbacks fast by uploading on a separate bounded queue."""

    def __init__(self, api_client: CollectorApiClient, aggregator: FlowAggregator, queue_size: int):
        self.api_client = api_client
        self.aggregator = aggregator
        self.pending: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=queue_size)
        self.stop_event = threading.Event()
        self.rejected = threading.Event()
        self.uploaded = 0
        self.dropped_observations = 0
        self.control_failures = 0
        self.control_outage_started_at: float | None = None
        self._worker = threading.Thread(target=self._upload_loop, name="collector-uploader", daemon=True)

    def _enqueue(self, observations):
        if self.rejected.is_set():
            return
        for observation in observations:
            try:
                self.pending.put_nowait(observation)
            except queue.Full:
                self.dropped_observations += 1

    def process_packet(self, packet):
        event = packet_event(packet)
        if event is not None:
            self._enqueue(self.aggregator.record(event))

    def _upload_loop(self):
        while not (self.stop_event.is_set() and self.pending.empty()):
            try:
                observation = self.pending.get(timeout=0.5)
            except queue.Empty:
                continue
            try:
                for attempt in range(3):
                    try:
                        self.api_client.submit(observation)
                        self.uploaded += 1
                        break
                    except ObservationRejected:
                        self.dropped_observations += 1
                        LOGGER.warning("The dashboard rejected one malformed flow summary; it was discarded.")
                        break
                    except SubmissionRejected:
                        self.rejected.set()
                        self.stop_event.set()
                        LOGGER.error("Dashboard rejected this collector. Capture is stopping; renew or revoke its credential in the dashboard.")
                        break
                    except RuntimeError:
                        if attempt == 2:
                            self.dropped_observations += 1
                            LOGGER.warning("A flow summary could not be delivered after retries; it was discarded.")
                        else:
                            time.sleep(2 ** attempt)
            finally:
                self.pending.task_done()

    def report_state(self, runtime_state):
        """Best-effort status update used when capture cannot start or stops."""
        try:
            self.api_client.control(runtime_state)
        except RuntimeError:
            LOGGER.warning("Dashboard status update could not be delivered.")
        except SubmissionRejected:
            self.rejected.set()

    def run(self, interface: str | None, bpf_filter: str):
        self._worker.start()
        desired_running = False
        next_control_at = 0.0
        last_control_warning_at = 0.0
        first_heartbeat = True
        LOGGER.info("Collector agent started. It waits for an authenticated dashboard start command before capturing.")
        try:
            while not self.stop_event.is_set():
                now = time.monotonic()
                if now >= next_control_at:
                    reported_state = "starting" if first_heartbeat else ("capturing" if desired_running else "paused")
                    try:
                        desired_state, poll_after = self.api_client.control(reported_state)
                        first_heartbeat = False
                        was_running = desired_running
                        desired_running = desired_state == "running"
                        next_control_at = now + poll_after
                        self.control_failures = 0
                        self.control_outage_started_at = None
                        if was_running and not desired_running:
                            # Stop flushes any real headers already observed;
                            # future summaries are server-suppressed as well.
                            self._enqueue(self.aggregator.flush())
                            LOGGER.info("Dashboard stop command received; packet capture paused.")
                        elif not was_running and desired_running:
                            LOGGER.info("Dashboard start command received; packet capture enabled.")
                            # Confirm capture state immediately on the next
                            # loop so the dashboard never calls it live based
                            # only on a requested command.
                            next_control_at = now
                    except SubmissionRejected:
                        self.rejected.set()
                        self.stop_event.set()
                        LOGGER.error("Dashboard rejected this collector. Capture is stopping; renew or revoke its credential in the dashboard.")
                        continue
                    except RuntimeError:
                        self.control_failures += 1
                        if self.control_outage_started_at is None:
                            self.control_outage_started_at = now
                        next_control_at = now + min(30, 2 ** min(self.control_failures, 5))
                        if now - last_control_warning_at >= 30:
                            LOGGER.warning("Dashboard control service is unavailable; retaining the last authorized capture state.")
                            last_control_warning_at = now
                        if desired_running and now - self.control_outage_started_at >= 60:
                            # A disconnected dashboard cannot deliver a later
                            # stop/revocation command.  Pause after a bounded
                            # grace period; a healthy heartbeat can authorize
                            # capture again without restarting this process.
                            desired_running = False
                            discarded = len(self.aggregator.flush())
                            self.dropped_observations += discarded
                            LOGGER.warning("Dashboard control outage exceeded 60 seconds; capture paused until re-authorized.")

                if desired_running:
                    # A short timeout lets us expire idle flows and honour Ctrl+C.
                    sniff(iface=interface, filter=bpf_filter, prn=self.process_packet, store=False, timeout=1)
                    self._enqueue(self.aggregator.expire())
                else:
                    time.sleep(0.25)
        finally:
            self._enqueue(self.aggregator.flush())
            self.stop_event.set()
            self._worker.join(timeout=15)
            self.report_state("stopping")
            LOGGER.info(
                "Collector stopped. uploaded=%d queue_drops=%d flow_capacity_drops=%d control_failures=%d",
                self.uploaded, self.dropped_observations, self.aggregator.dropped_new_flows,
                self.control_failures,
            )


def parse_args():
    parser = argparse.ArgumentParser(description="Collect header-only live flow summaries for CyberDefenseAI.")
    parser.add_argument("--list-interfaces", action="store_true", help="List capture interfaces and exit.")
    parser.add_argument("--config", help="Private collector setup JSON downloaded from the dashboard.")
    parser.add_argument("--api-url", help="Dashboard origin, for example https://security.example.com")
    parser.add_argument("--collector-id", default=os.environ.get("CYBERDEFENSE_COLLECTOR_ID"))
    parser.add_argument("--token", default=os.environ.get("CYBERDEFENSE_COLLECTOR_TOKEN"), help="Prefer CYBERDEFENSE_COLLECTOR_TOKEN over this option.")
    parser.add_argument("--interface", help="Capture interface name from --list-interfaces. Omit for Scapy's default.")
    parser.add_argument("--bpf-filter", default="ip or ip6", help="BPF filter; defaults to IP headers only.")
    parser.add_argument("--flush-seconds", type=float, default=10, help="Emit an active flow every N seconds (1-300).")
    parser.add_argument("--flow-timeout", type=float, default=30, help="Emit an idle flow after N seconds (1-300).")
    parser.add_argument("--max-flows", type=int, default=10_000, help="Maximum in-memory flows (100-100000).")
    parser.add_argument("--queue-size", type=int, default=1_000, help="Maximum queued uploads (100-10000).")
    parser.add_argument("--allow-insecure-http", action="store_true", help="Allow HTTP only for a local development dashboard.")
    return parser.parse_args()


def load_setup_file(path):
    """Read a dashboard-generated local setup file without logging its token."""
    try:
        with open(path, "r", encoding="utf-8") as handle:
            config = json.load(handle)
    except (OSError, ValueError, json.JSONDecodeError) as error:
        raise ValueError("The collector setup file could not be read.") from error

    expected = {"format", "api_url", "collector_id", "collector_token"}
    extended_expected = expected | {"allow_insecure_http"}
    if not isinstance(config, dict) or (set(config) != expected and set(config) != extended_expected):
        raise ValueError("The collector setup file has an unsupported format.")
    if config["format"] != "cyberdefenseai-live-collector-v1":
        raise ValueError("The collector setup file is not for this version of CyberDefenseAI.")
    values = {key: config[key] for key in ("api_url", "collector_id", "collector_token")}
    if not all(isinstance(value, str) and value.strip() for value in values.values()):
        raise ValueError("The collector setup file is incomplete.")
    parsed = urlparse(values["api_url"])
    loopback_hosts = {"localhost", "127.0.0.1", "::1"}
    inferred_local_http = parsed.scheme == "http" and (parsed.hostname or "").lower() in loopback_hosts
    allow_insecure_http = config.get("allow_insecure_http", inferred_local_http)
    if not isinstance(allow_insecure_http, bool):
        raise ValueError("The collector setup file has an invalid local-development setting.")
    values["allow_insecure_http"] = allow_insecure_http and inferred_local_http
    return values


def apply_setup_file(args):
    """Use a private setup file while allowing explicit CLI options to override it."""
    if not args.config:
        return args
    config = load_setup_file(args.config)
    args.api_url = args.api_url or config["api_url"]
    args.collector_id = args.collector_id or config["collector_id"]
    args.token = args.token or config["collector_token"]
    args.allow_insecure_http = bool(args.allow_insecure_http or config["allow_insecure_http"])
    return args


def main():
    args = parse_args()
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"), format="%(asctime)s %(levelname)s %(message)s")
    try:
        args = apply_setup_file(args)
    except ValueError as error:
        raise SystemExit(str(error)) from None
    if args.list_interfaces:
        for interface in get_if_list():
            print(interface)
        return 0
    if not args.api_url:
        raise SystemExit("--api-url is required.")
    if not 1 <= args.flush_seconds <= 300 or not 1 <= args.flow_timeout <= 300:
        raise SystemExit("--flush-seconds and --flow-timeout must be between 1 and 300.")
    if args.flow_timeout < args.flush_seconds:
        raise SystemExit("--flow-timeout must be greater than or equal to --flush-seconds.")
    if not 100 <= args.max_flows <= 100_000 or not 100 <= args.queue_size <= 10_000:
        raise SystemExit("--max-flows must be 100-100000 and --queue-size must be 100-10000.")
    try:
        client = CollectorApiClient(args.api_url, args.collector_id, args.token, args.allow_insecure_http)
    except ValueError as error:
        raise SystemExit(str(error)) from None

    runtime = CollectorRuntime(client, FlowAggregator(args.flush_seconds, args.flow_timeout, args.max_flows), args.queue_size)

    def stop(_signum, _frame):
        runtime.stop_event.set()

    signal.signal(signal.SIGINT, stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, stop)
    try:
        runtime.run(args.interface, args.bpf_filter)
    except PermissionError:
        runtime.report_state("error")
        LOGGER.error("Packet capture permission was denied. On Windows, install Npcap and run an elevated terminal.")
        return 2
    except OSError:
        runtime.report_state("error")
        LOGGER.exception("Packet capture could not start. Confirm the interface and packet-capture driver.")
        return 2
    return 0 if not runtime.rejected.is_set() else 3


if __name__ == "__main__":
    raise SystemExit(main())
