from collections import defaultdict

flows = defaultdict(list)

def add_packet(packet):

    if not packet.haslayer("IP"):
        return None

    src = packet["IP"].src
    dst = packet["IP"].dst

    flow_id = (src, dst)

    flows[flow_id].append(packet)

    # 🔥 Reduced from 10 → 3 (FASTER RESPONSE)
    if len(flows[flow_id]) >= 3:

        packets = flows[flow_id]

        del flows[flow_id]

        return packets

    return None