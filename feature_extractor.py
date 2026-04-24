def extract_features(packet):

    length = len(packet)

    ttl = 0
    sport = 0
    dport = 0

    if packet.haslayer("IP"):
        ttl = packet["IP"].ttl

    if packet.haslayer("TCP"):
        sport = packet["TCP"].sport
        dport = packet["TCP"].dport

    return [
        length,
        ttl,
        sport,
        dport
    ]