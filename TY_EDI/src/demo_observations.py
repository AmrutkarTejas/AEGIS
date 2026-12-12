"""Synthetic feature vectors for the local AEGIS walkthrough. No packets are sent."""

from random import Random


SCENARIOS = {"port-scan": "Port Scan", "icmp-flood": "ICMP Flood", "sql-injection": "SQL Injection"}


def observations(scenario, seed):
    rng = Random(seed)
    for index in range(5):
        hop = rng.randint(0, 12)
        packet = {
            "IP TTL": 64, "IP Flags": 64, "IP Fragment Offset": 0, "IP Version": 4,
            "IP DSCP Field": 0, "TCP Flags": 16, "UDP Length": None, "ICMP Type": None,
            "HTTP Response Code": None, "HTTP Content-Length": None,
            "Ethernet Type": 0, "IP Protocol": 0, "HTTP Request Method": None,
        }
        if scenario == "port-scan":
            length, elapsed, gap = 54, .44 + index * .13, .00026
            count, total, reverse, reverse_bytes = 2310 + 90 * index + hop, 4700000 + 180000 * index, 940 + 38 * index, 0
            reverse_bytes = reverse * 54
            source_count, source_bytes, ports = reverse, reverse_bytes, 1
            window_count, window_bytes, service_port = count + 35, total + 2500, 80
            tcp_window, tcp_length, syn, ack = 65535, 0, 0, count
        elif scenario == "icmp-flood":
            length, elapsed, gap = 960 + hop, .86 + index * .05, .000015
            count, total, reverse = 23500 + 660 * index, 21150000 + 550000 * index, 8500 + 210 * index
            reverse_bytes = reverse * 1010
            source_count, source_bytes, ports = reverse, reverse_bytes, 0
            window_count, window_bytes, service_port = count + 16, total + 19000, None
            tcp_window, tcp_length, syn, ack = None, None, 0, 0
            packet.update({"IP Flags": 0, "TCP Flags": None, "ICMP Type": 0, "IP Protocol": 2})
        elif scenario == "sql-injection":
            length, elapsed, gap = 2750 + 19 * hop, .022 + index * .0018, .0095
            count, total, reverse, reverse_bytes = 6, length + 640, 3, length + 120
            source_count, source_bytes, ports = 1450 + 30 * index, 1210000 + 22000 * index, 240 + 4 * index
            window_count, window_bytes, service_port = 3200 + 55 * index, 1460000 + 28000 * index, 80
            tcp_window, tcp_length, syn, ack = 7040, length - 66, 2, 5
        else:
            raise ValueError("Unknown demo scenario")
        yield {
            **packet, "Length": length, "IP Length": length - 14, "TCP Length": tcp_length,
            "TCP Window Size": tcp_window, "flow_packets": count, "flow_bytes": total,
            "flow_elapsed": elapsed, "flow_gap": gap, "flow_mean_length": total / count,
            "flow_reverse_packets": reverse, "flow_reverse_bytes": reverse_bytes,
            "flow_syn": syn, "flow_ack": ack, "flow_reset": 0, "flow_fin": 0,
            "source_packets": source_count, "source_bytes": source_bytes,
            "source_distinct_peers": 1, "source_distinct_ports": ports,
            "target_packets": source_count, "target_bytes": source_bytes,
            "target_distinct_peers": 1, "target_distinct_ports": ports,
            "window_packets": window_count, "window_bytes": window_bytes, "service_port": service_port,
        }
