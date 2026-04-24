from scapy.all import IP, TCP, send

target = "127.0.0.1"

print("Simulating attack traffic...")

for port in range(1, 50):

    packet = IP(dst=target)/TCP(dport=port)

    send(packet, verbose=False)

print("Simulation complete")