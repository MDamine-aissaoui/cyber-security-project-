import csv
import random
import os
import json
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(__file__))

from graph.graph_engine import NetworkGraph
from detection.baseline import BaselineProfiler
from detection.anomaly_scorer import AnomalyScorer
from firewall import Firewall
from simulation.attack_simulator import run_all_attacks


def generate_clean_traffic(output_path, num_flows=500):
    devices = [f'10.0.0.{i}' for i in range(1, 16)]
    servers  = ['10.0.0.10', '10.0.0.11']

    # simulate traffic over the last 24 hours
    base_time = datetime.now() - timedelta(hours=24)

    os.makedirs('data', exist_ok=True)
    flows = []
    t = base_time

    while len(flows) < num_flows:
        hour = t.hour

        # time patterns: busy during work hours, silent at night
        if 9 <= hour < 18:
            chance = 0.95   # business hours
        elif 7 <= hour < 9 or 18 <= hour < 22:
            chance = 0.50   # morning/evening
        else:
            chance = 0.05   # night

        if random.random() < chance:
            src = random.choice(devices)

            traffic_type = random.choices(
                ['web', 'dns', 'ping'],
                weights=[0.75, 0.15, 0.10]
            )[0]

            if traffic_type == 'web':
                # HTTP/HTTPS to servers
                dst       = random.choice(servers)
                port      = random.choice([80, 443])
                protocol  = 'TCP'
                bytes_val = random.randint(200, 3000)

            elif traffic_type == 'dns':
                # UDP DNS queries
                dst       = random.choice(servers)
                port      = 53
                protocol  = 'UDP'
                bytes_val = random.randint(40, 200)

            else:
                # ICMP ping to servers only
                dst       = random.choice(servers)
                port      = 0
                protocol  = 'ICMP'
                bytes_val = random.randint(32, 64)

            flows.append({
                'timestamp': t.isoformat(),
                'src_ip':    src,
                'dst_ip':    dst,
                'dst_port':  port,
                'protocol':  protocol,
                'bytes':     bytes_val
            })

        t += timedelta(seconds=random.randint(1, 30))

    with open(output_path, 'w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['timestamp','src_ip','dst_ip','dst_port','protocol','bytes'])
        writer.writeheader()
        writer.writerows(flows)

    print(f"[+] Clean traffic generated: {output_path} ({len(flows)} flows)")


if __name__ == '__main__':

    # step 0: generate fresh attack traffic with random victims
    print("\n[STEP 0] Generating fresh attack traffic ...")
    if os.path.exists('data/attack_flows.csv'):
        os.remove('data/attack_flows.csv')
    attackers = run_all_attacks()
    with open('data/attackers.json', 'w') as f:
        json.dump(list(attackers), f)
    print(f"[+] Attacker IPs saved to data/attackers.json")

    # step 1: generate clean traffic and train baseline
    print("\n[STEP 1] Generating clean traffic and training baseline ...")
    generate_clean_traffic('data/clean_flows.csv')
    profiler = BaselineProfiler()
    profiler.train('data/clean_flows.csv')
    profiler.save()

    # step 2: load attack traffic into the graph
    print("\n[STEP 2] Loading attack traffic into graph ...")
    graph = NetworkGraph(window_minutes=9999)
    graph.load_from_csv('data/attack_flows.csv')

    # step 3: score all devices and print alerts
    print("\n[STEP 3] Running anomaly detection ...")
    scorer = AnomalyScorer(profiler, graph)
    scorer.print_report()

    # step 4: apply firewall rules
    print("\n[STEP 4] Applying firewall response ...")
    firewall = Firewall()
    results = scorer.score_all()
    firewall.apply_rules(results)
    firewall.save_rules()
    firewall.save_log()