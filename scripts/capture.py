from scapy.all import sniff, wrpcap
import datetime
import os

def capture_traffic(interface="eth0", duration=60, output_dir="data"):
    """Capture le trafic réseau pendant X secondes"""
    
    print(f"🔍 Capture démarrée sur {interface} pendant {duration}s...")
    
    packets = sniff(iface=interface, timeout=duration)
    
    timestamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"{output_dir}/capture_{timestamp}.pcap"
    
    wrpcap(filename, packets)
    print(f"✅ {len(packets)} paquets capturés → {filename}")
    
    return filename

if __name__ == "__main__":
    capture_traffic()