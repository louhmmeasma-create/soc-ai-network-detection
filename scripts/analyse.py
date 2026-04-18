import pyshark
import pandas as pd
import os
from datetime import datetime

def analyse_pcap(filepath):
    """Analyse un fichier pcap et extrait les infos importantes"""
    
    print(f"📊 Analyse de : {filepath}")
    
    packets_data = []
    
    cap = pyshark.FileCapture(filepath)
    
    for packet in cap:
        try:
            packet_info = {
                'timestamp': str(packet.sniff_time),
                'src_ip': packet.ip.src,
                'dst_ip': packet.ip.dst,
                'protocol': packet.transport_layer,
                'length': int(packet.length)
            }
            
            if hasattr(packet, 'tcp'):
                packet_info['src_port'] = packet.tcp.srcport
                packet_info['dst_port'] = packet.tcp.dstport
            elif hasattr(packet, 'udp'):
                packet_info['src_port'] = packet.udp.srcport
                packet_info['dst_port'] = packet.udp.dstport
            else:
                packet_info['src_port'] = None
                packet_info['dst_port'] = None
                
            packets_data.append(packet_info)
            
        except AttributeError:
            continue
    
    cap.close()
    
    df = pd.DataFrame(packets_data)
    
    print(f"✅ {len(df)} paquets analysés")
    print(f"\n📋 Top 5 IPs sources :")
    print(df['src_ip'].value_counts().head())
    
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