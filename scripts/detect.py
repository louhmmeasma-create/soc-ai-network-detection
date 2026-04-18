import pandas as pd
from sklearn.ensemble import IsolationForest
import os
from datetime import datetime

def detect_ddos(df, threshold=100):
    """Détecte les attaques DDoS"""
    alerts = []
    
    ip_counts = df['src_ip'].value_counts()
    
    for ip, count in ip_counts.items():
        if count > threshold:
            alerts.append({
                'type': 'DDoS',
                'src_ip': ip,
                'count': count,
                'severity': 'HIGH',
                'message': f'🚨 DDoS détecté depuis {ip} ({count} paquets)'
            })
    
    return alerts

def detect_portscan(df, threshold=10):
    """Détecte les scans de ports"""
    alerts = []
    
    if 'dst_port' not in df.columns:
        return alerts
    
    port_scans = df.groupby('src_ip')['dst_port'].nunique()
    
    for ip, port_count in port_scans.items():
        if port_count > threshold:
            alerts.append({
                'type': 'PORT_SCAN',
                'src_ip': ip,
                'count': port_count,
                'severity': 'MEDIUM',
                'message': f'⚠️ Scan de ports depuis {ip} ({port_count} ports)'
            })
    
    return alerts

def detect_anomalies_ml(df):
    """Détecte anomalies avec Isolation Forest"""
    alerts = []
    
    try:
        features = df.groupby('src_ip').agg({
            'length': ['mean', 'sum', 'count']
        }).reset_index()
        
        features.columns = ['src_ip', 'avg_size', 'total_size', 'packet_count']
        
        model = IsolationForest(contamination=0.1, random_state=42)
        features['anomaly'] = model.fit_predict(
            features[['avg_size', 'total_size', 'packet_count']]
        )
        
        anomalies = features[features['anomaly'] == -1]
        
        for _, row in anomalies.iterrows():
            alerts.append({
                'type': 'ANOMALIE_IA',
                'src_ip': row['src_ip'],
                'count': row['packet_count'],
                'severity': 'MEDIUM',
                'message': f'🤖 Anomalie IA détectée : {row["src_ip"]}'
            })
    except Exception as e:
        print(f"Erreur ML : {e}")
    
    return alerts

def run_detection(csv_file):
    """Lance toutes les détections"""
    
    print(f"\n🔍 Détection sur : {csv_file}")
    
    df = pd.read_csv(csv_file)
    all_alerts = []
    
    all_alerts += detect_ddos(df)
    all_alerts += detect_portscan(df)
    all_alerts += detect_anomalies_ml(df)
    
    print(f"\n🚨 {len(all_alerts)} alertes détectées :")
    for alert in all_alerts:
        print(alert['message'])
    
    return all_alerts

if __name__ == "__main__":
    csv_files = [f for f in os.listdir("logs") if f.endswith(".csv")]
    if csv_files:
        latest = sorted(csv_files)[-1]
        run_detection(f"logs/{latest}")
    else:
        print("❌ Aucun fichier CSV trouvé dans logs/")