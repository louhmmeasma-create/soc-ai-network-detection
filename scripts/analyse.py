# analyse.py - Analyse les fichiers .pcap avec scapy
from scapy.all import rdpcap, IP, TCP, UDP
import pandas as pd
import os
from datetime import datetime

def analyse_pcap(filepath):
    """Analyse un fichier pcap et extrait les infos importantes"""
    
    print(f"📊 Analyse de : {filepath}")
    
    # Lit le fichier pcap avec scapy
    packets = rdpcap(filepath)
    packets_data = []

    for packet in packets:
        try:
            if IP in packet:
                packet_info = {
                    'src_ip': packet[IP].src,
                    'dst_ip': packet[IP].dst,
                    'protocol': packet[IP].proto,
                    'length': len(packet),
                    'src_port': None,
                    'dst_port': None
                }

                if TCP in packet:
                    packet_info['src_port'] = packet[TCP].sport
                    packet_info['dst_port'] = packet[TCP].dport
                elif UDP in packet:
                    packet_info['src_port'] = packet[UDP].sport
                    packet_info['dst_port'] = packet[UDP].dport

                packets_data.append(packet_info)
        except Exception:
            continue

    df = pd.DataFrame(packets_data)

    print(f"✅ {len(df)} paquets analysés")
    print(f"\n📋 Top 5 IPs sources :")
    print(df['src_ip'].value_counts().head())

    # Sauvegarde CSV
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = f"logs/analyse_{timestamp}.csv"
    df.to_csv(csv_file, index=False)
    print(f"\n💾 Sauvegardé → {csv_file}")

    return df

if __name__ == "__main__":
    pcap_files = [f for f in os.listdir("data") if f.endswith(".pcap")]
    if pcap_files:
        latest = sorted(pcap_files)[-1]
        analyse_pcap(f"data/{latest}")
    else:
        print("❌ Aucun fichier .pcap trouvé dans data/")