import pandas as pd
import networkx as nx
import matplotlib.pyplot as plt

data = pd.read_csv(
    "logs/intrusion_log.csv",
    names=["time","src","dst","event"]
)

G = nx.Graph()

for _,row in data.iterrows():

    src = row["src"]
    dst = row["dst"]

    color = "green"

    if row["event"] != "Normal":
        color = "red"

    G.add_edge(src,dst,color=color)

edges = G.edges()

colors = [G[u][v]["color"] for u,v in edges]

nx.draw(G,with_labels=True,edge_color=colors,node_size=2000)

plt.show()