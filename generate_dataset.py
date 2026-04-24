import pandas as pd
import random

data = []

# NORMAL traffic
for _ in range(500):
    packet_count = random.randint(10, 50)
    duration = random.uniform(1, 5)

    total_bytes = packet_count * random.randint(400, 600)
    avg_size = total_bytes / packet_count

    packet_rate = packet_count / duration
    byte_rate = total_bytes / duration

    data.append([
        packet_count, total_bytes, avg_size,
        duration, packet_rate, byte_rate, 0
    ])

# ATTACK traffic
for _ in range(500):
    packet_count = random.randint(100, 500)
    duration = random.uniform(0.1, 1)

    total_bytes = packet_count * random.randint(300, 500)
    avg_size = total_bytes / packet_count

    packet_rate = packet_count / duration
    byte_rate = total_bytes / duration

    data.append([
        packet_count, total_bytes, avg_size,
        duration, packet_rate, byte_rate, 1
    ])

df = pd.DataFrame(data, columns=[
    "packet_count",
    "total_bytes",
    "avg_packet_size",
    "duration",
    "packet_rate",
    "byte_rate",
    "label"
])

df.to_csv("data/dataset.csv", index=False)

print("Dataset generated successfully")