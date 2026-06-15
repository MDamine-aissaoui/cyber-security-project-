import matplotlib.pyplot as plt
import networkx as nx
from matplotlib.patches import Patch
from graph.graph_engine import NetworkGraph
from detection.baseline import BaselineProfiler
from detection.anomaly_scorer import AnomalyScorer


def visualize(graph, scorer):

    # get scores for all devices
    results = scorer.score_all()
    score_map = {r['ip']: r['score'] for r in results}

    G = graph.graph

    # define node colors based on score
    node_colors = []
    for node in G.nodes():
        score = score_map.get(node, 0)
        if score >= 0.75:
            node_colors.append('red')
        elif score >= 0.4:
            node_colors.append('orange')
        else:
            node_colors.append('green')

    # define node sizes based on score
    node_sizes = []
    for node in G.nodes():
        score = score_map.get(node, 0)
        node_sizes.append(1000 + score * 4000)

    # define edge thickness based on bytes transferred
    edge_widths = []
    for u, v, data in G.edges(data=True):
        width = min(data.get('bytes', 1) / 500000, 5)
        edge_widths.append(max(width, 0.5))

    # draw the graph
    plt.figure(figsize=(16, 12))
    plt.title('NDR — Network Graph Visualization', fontsize=16)

    pos = nx.spring_layout(G, seed=42, k=3, iterations=100)

    nx.draw_networkx_nodes(G, pos,
                           node_color=node_colors,
                           node_size=node_sizes,
                           alpha=0.9)

    # show IP + score inside each node
    labels = {node: f"{node}\n{score_map.get(node, 0):.2f}" for node in G.nodes()}
    nx.draw_networkx_labels(G, pos,
                            labels=labels,
                            font_size=7,
                            font_color='white',
                            font_weight='bold')

    nx.draw_networkx_edges(G, pos,
                           width=edge_widths,
                           edge_color='gray',
                           arrows=True,
                           arrowsize=20)

    # legend
    legend = [
        Patch(color='red',    label='ALERT — score >= 0.75'),
        Patch(color='orange', label='Suspicious — score 0.4 to 0.75'),
        Patch(color='green',  label='Normal — score < 0.4')
    ]
    plt.legend(handles=legend, loc='upper left', fontsize=12)

    plt.axis('off')
    plt.tight_layout()
    plt.show()


if __name__ == '__main__':

    # load baseline
    profiler = BaselineProfiler()
    profiler.load()

    # load attack traffic into graph
    graph = NetworkGraph(window_minutes=9999)
    graph.load_from_csv('data/attack_flows.csv')

    # score devices
    scorer = AnomalyScorer(profiler, graph)

    # show the graph
    visualize(graph, scorer)