from analyse import analyse_pcap
from detect import run_detection
from alert import save_alerts
import os

def main():
    print("🚀 SOC AI - Système de détection d'attaques réseau")
    print("="*50)
    
    pcap_files = [f for f in os.listdir("data") if f.endswith(".pcap")]
    
    if not pcap_files:
        print("❌ Aucun fichier .pcap dans data/")
        print("💡 Capture d'abord avec Wireshark et place le fichier dans data/")
        return
    
    latest_pcap = f"data/{sorted(pcap_files)[-1]}"
    print(f"\n📁 Fichier détecté : {latest_pcap}")
    
    df = analyse_pcap(latest_pcap)
    
    csv_files = [f for f in os.listdir("logs") if f.endswith(".csv")]
    latest_csv = f"logs/{sorted(csv_files)[-1]}"
    alerts = run_detection(latest_csv)
    
    save_alerts(alerts)
    
    print("\n✅ Pipeline terminé !")

if __name__ == "__main__":
    main()