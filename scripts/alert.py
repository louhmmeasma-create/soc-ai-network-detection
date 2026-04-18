import json
import os
from datetime import datetime

def save_alerts(alerts, output_dir="alerts"):
    """Sauvegarde les alertes en JSON et TXT"""
    
    if not alerts:
        print("✅ Aucune alerte à sauvegarder")
        return
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    
    json_file = f"{output_dir}/alerts_{timestamp}.json"
    with open(json_file, 'w') as f:
        json.dump(alerts, f, indent=4)
    
    txt_file = f"{output_dir}/alerts_{timestamp}.txt"
    with open(txt_file, 'w') as f:
        f.write(f"=== ALERTES SOC - {timestamp} ===\n\n")
        for alert in alerts:
            f.write(f"[{alert['severity']}] {alert['type']}\n")
            f.write(f"IP Source : {alert['src_ip']}\n")
            f.write(f"Message   : {alert['message']}\n")
            f.write(f"{'='*40}\n")
    
    print(f"\n💾 Alertes sauvegardées :")
    print(f"   → {json_file}")
    print(f"   → {txt_file}")

if __name__ == "__main__":
    from detect import run_detection
    import os
    
    csv_files = [f for f in os.listdir("logs") if f.endswith(".csv")]
    if csv_files:
        latest = sorted(csv_files)[-1]
        alerts = run_detection(f"logs/{latest}")
        save_alerts(alerts)
    else:
        print("❌ Aucun fichier CSV trouvé")