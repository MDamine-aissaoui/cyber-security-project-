import json
import matplotlib.pyplot as plt
from graph.graph_engine import NetworkGraph
from detection.baseline import BaselineProfiler
from detection.anomaly_scorer import AnomalyScorer


def evaluate():
    # step 1: load attacker IPs from file (saved during simulation)
    print("[*] Loading attacker IPs ...")
    with open('data/attackers.json') as f:
        ATTACKERS = set(json.load(f))
    print(f"    Known attackers: {ATTACKERS}")

    # step 2: load graph from attack traffic
    print("[*] Loading attack graph ...")
    graph = NetworkGraph(window_minutes=9999)
    graph.load_from_csv('data/attack_flows.csv')

    # step 3: load baseline
    print("[*] Loading baseline ...")
    profiler = BaselineProfiler()
    profiler.load()

    # step 4: run anomaly scorer
    print("[*] Running anomaly scorer ...")
    scorer = AnomalyScorer(profiler, graph)
    results = scorer.score_all()

    # -------------------------------------------------------
    # step 5: compare results against ground truth
    # -------------------------------------------------------
    TP = 0  # attacker correctly flagged
    FN = 0  # attacker missed
    FP = 0  # normal machine wrongly flagged
    TN = 0  # normal machine correctly cleared

    for r in results:
        ip = r['ip']
        flagged = r['alert']
        is_attacker = ip in ATTACKERS

        if is_attacker and flagged:
            TP += 1
        elif is_attacker and not flagged:
            FN += 1
            print(f"  [MISSED] {ip} — attacker not detected (score: {r['score']:.2f})")
        elif not is_attacker and flagged:
            FP += 1
            print(f"  [FALSE POSITIVE] {ip} — normal machine wrongly flagged")
        else:
            TN += 1

    # -------------------------------------------------------
    # step 6: print metrics
    # -------------------------------------------------------
    detection_rate = TP / (TP + FN) * 100 if (TP + FN) > 0 else 0
    fp_rate = FP / (FP + TN) * 100 if (FP + TN) > 0 else 0

    print("\n" + "="*50)
    print("  EVALUATION RESULTS")
    print("="*50)
    print(f"  True Positives  (attackers caught)   : {TP}")
    print(f"  False Negatives (attackers missed)   : {FN}")
    print(f"  False Positives (normal flagged)     : {FP}")
    print(f"  True Negatives  (normal cleared)     : {TN}")
    print(f"  Detection Rate                       : {detection_rate:.1f}%")
    print(f"  False Positive Rate                  : {fp_rate:.1f}%")
    print("="*50)

    # -------------------------------------------------------
    # step 7: plot score distribution chart
    # -------------------------------------------------------
    attack_scores = [r['score'] for r in results if r['ip'] in ATTACKERS]
    normal_scores = [r['score'] for r in results if r['ip'] not in ATTACKERS]

    plt.figure(figsize=(10, 5))

    plt.subplot(1, 2, 1)
    labels = ['Normal Machines', 'Attackers']
    averages = [
        sum(normal_scores) / len(normal_scores) if normal_scores else 0,
        sum(attack_scores) / len(attack_scores) if attack_scores else 0
    ]
    colors = ['green', 'red']
    plt.bar(labels, averages, color=colors)
    plt.title('Average Anomaly Score')
    plt.ylabel('Score (0 to 1)')
    plt.ylim(0, 1)

    plt.subplot(1, 2, 2)
    all_ips = [r['ip'] for r in results]
    all_scores = [r['score'] for r in results]
    bar_colors = ['red' if ip in ATTACKERS else 'green' for ip in all_ips]
    plt.bar(range(len(all_ips)), all_scores, color=bar_colors)
    plt.xticks(range(len(all_ips)), all_ips, rotation=90, fontsize=7)
    plt.title('Score per Device')
    plt.ylabel('Score (0 to 1)')
    plt.axhline(y=0.4, color='orange', linestyle='--', label='Threshold')
    plt.legend()

    plt.tight_layout()
    plt.savefig('data/evaluation.png')
    plt.show()
    print("[+] Chart saved to data/evaluation.png")


if __name__ == '__main__':
    evaluate()