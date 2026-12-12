"""Causal packet context shared by model preparation and live capture."""

from dataclasses import dataclass, field


WINDOW_SECONDS = 5
CONTEXT = (
    "flow_packets", "flow_bytes", "flow_elapsed", "flow_gap", "flow_mean_length",
    "flow_reverse_packets", "flow_reverse_bytes", "flow_syn", "flow_ack", "flow_reset", "flow_fin",
    "source_packets", "source_bytes", "source_distinct_peers", "source_distinct_ports",
    "target_packets", "target_bytes", "target_distinct_peers", "target_distinct_ports",
    "window_packets", "window_bytes", "service_port",
)


@dataclass(slots=True)
class Flow:
    first_time: float
    last_time: float
    first_source: tuple
    packets: int = 0
    bytes: float = 0
    reverse_packets: int = 0
    reverse_bytes: float = 0
    syn: int = 0
    ack: int = 0
    reset: int = 0
    fin: int = 0

    def observe(self, stamp, source, length, flags):
        gap = stamp - self.last_time
        self.last_time = stamp
        self.packets += 1
        self.bytes += length
        if source != self.first_source:
            self.reverse_packets += 1
            self.reverse_bytes += length
        self.syn += bool(flags & 2)
        self.ack += bool(flags & 16)
        self.reset += bool(flags & 4)
        self.fin += bool(flags & 1)
        return gap


@dataclass(slots=True)
class Endpoint:
    packets: int = 0
    bytes: float = 0
    peers: set = field(default_factory=set)
    ports: set = field(default_factory=set)

    def observe(self, peer, port, length):
        self.packets += 1
        self.bytes += length
        self.peers.add(peer)
        if port:
            self.ports.add(port)


class PacketContext:
    def __init__(self):
        self.window = None

    def observe(self, stamp, src, dst, protocol, sport, dport, length, flags, partition=0, selected=True):
        window = (partition, int(stamp // WINDOW_SECONDS))
        if self.window != window:
            self.window = window
            self.flows, self.sources, self.targets = {}, {}, {}
            self.packets = self.bytes = 0
        source, target = (src, sport), (dst, dport)
        key = (protocol, source, target) if source <= target else (protocol, target, source)
        flow = self.flows.get(key)
        if flow is None:
            flow = self.flows[key] = Flow(stamp, stamp, source)
        gap = flow.observe(stamp, source, length, flags)
        source_stats = self.sources.get(src)
        if source_stats is None:
            source_stats = self.sources[src] = Endpoint()
        target_stats = self.targets.get(dst)
        if target_stats is None:
            target_stats = self.targets[dst] = Endpoint()
        source_stats.observe(dst, dport, length)
        target_stats.observe(src, dport, length)
        self.packets += 1
        self.bytes += length
        if not selected:
            return None
        port = min(sport, dport) if sport and dport else max(sport, dport)
        return (
            flow.packets, flow.bytes, stamp - flow.first_time, gap,
            flow.bytes / flow.packets, flow.reverse_packets, flow.reverse_bytes,
            flow.syn, flow.ack, flow.reset, flow.fin,
            source_stats.packets, source_stats.bytes, len(source_stats.peers), len(source_stats.ports),
            target_stats.packets, target_stats.bytes, len(target_stats.peers), len(target_stats.ports),
            self.packets, self.bytes, port if 0 < port < 1024 else None,
        )
