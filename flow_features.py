import numpy as np

def extract_flow_features(packets):

    sizes = [len(p) for p in packets]

    total_packets = len(sizes)
    total_bytes = sum(sizes)

    duration = packets[-1].time - packets[0].time

    if duration == 0:
        duration = 1

    avg_size = total_bytes / total_packets

    # 🔥 New meaningful features
    packet_rate = total_packets / duration
    byte_rate = total_bytes / duration

    return [
        total_packets,
        total_bytes,
        avg_size,
        duration,
        packet_rate,
        byte_rate
    ]