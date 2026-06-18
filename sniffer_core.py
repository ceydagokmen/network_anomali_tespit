from scapy.all import sniff, IP, TCP, UDP, ICMP, Raw
import csv
import os
from datetime import datetime
import detector_rules

LOG_FILE = "network_traffic.csv"

# İçerik tabanlı saldırı anahtar kelimeleri (genişletildi)
HOT_KEYWORDS = [
    b"root", b"admin", b"etc/passwd", b"bin/sh", b"/bin/bash",
    b"cmd.exe", b"whoami", b"cat ", b"wget ", b"curl ",
    b"chmod", b"exec(", b"eval(", b"system(", b"passw",
    b"shadow", b"sudoers", b"nc -e", b"bash -i"
]

def save_to_csv(data):
    file_exists = os.path.isfile(LOG_FILE)
    with open(LOG_FILE, mode='a', newline='') as f:
        writer = csv.writer(f)
        if not file_exists:
            writer.writerow([
                "Timestamp", "Src_IP", "Dst_IP", "Protocol",
                "Src_Port", "Dst_Port", "Payload_Size",
                "Wrong_Frag", "Urgent", "Hot"
            ])
        writer.writerow(data)

def extract_payload_safe(packet):
    """
    Raw katmanından ham byte'ları güvenli şekilde okur.
    str() dönüşümü yerine doğrudan bytes karşılaştırması yapar.
    Bu yöntem encoding hatalarını tamamen önler.
    """
    if packet.haslayer(Raw):
        # Raw.load zaten bytes tipindedir, decode gerekmez
        return packet[Raw].load
    return b""

def check_hot_indicator(payload_bytes):
    """
    Payload içinde tehlikeli içerik arar.
    Bytes seviyesinde karşılaştırma yaparak encoding sorununu çözer.
    """
    if not payload_bytes:
        return 0
    payload_lower = payload_bytes.lower()
    for keyword in HOT_KEYWORDS:
        if keyword in payload_lower:
            return 1
    return 0

def packet_callback(packet):
    if not packet.haslayer(IP):
        return

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    payload_size = len(packet)

    src_port = 0
    dst_port = 0
    protocol_name = "OTHER"
    wrong_fragment = 0
    urgent_flag = 0
    hot_indicator = 0

    # Fragmented packet tespiti
    if packet[IP].frag > 0 or (packet[IP].flags & 0x1):  # MF flag da kontrol
        wrong_fragment = 1

    # Payload'ı tek seferinde güvenli şekilde çek
    payload_bytes = extract_payload_safe(packet)

    if packet.haslayer(TCP):
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
        protocol_name = "TCP"

        # URG flag kontrolü (0x20 bit)
        if packet[TCP].flags & 0x20:
            urgent_flag = 1

        # İçerik tabanlı tehdit tespiti (bytes seviyesinde)
        hot_indicator = check_hot_indicator(payload_bytes)

        # DEBUG: Payload yakalandıysa logla (üretimde kaldırılabilir)
        if payload_bytes and len(payload_bytes) > 0:
            print(f"[PAYLOAD] {src_ip}:{src_port} → :{dst_port} | "
                  f"{len(payload_bytes)} bytes | Hot:{hot_indicator}")

    elif packet.haslayer(UDP):
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
        protocol_name = "UDP"
        # UDP payload da kontrol et (DNS tünelleme vb.)
        hot_indicator = check_hot_indicator(payload_bytes)

    elif packet.haslayer(ICMP):
        protocol_name = "ICMP"
        # ICMP payload kontrolü (covert channel tespiti için)
        hot_indicator = check_hot_indicator(payload_bytes)

    # Analize gönder
    try:
        detector_rules.analyze_packet(
            src_ip, dst_port, protocol_name, payload_size,
            wrong_fragment, urgent_flag, hot_indicator,
            dst_ip=dst_ip          # count/srv_count hesabı için gerekli
        )
    except Exception as e:
        print(f"[-] Analiz Hatası: {e}")

    # CSV'ye kaydet
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    data_row = [
        timestamp, src_ip, dst_ip, protocol_name,
        src_port, dst_port, payload_size,
        wrong_fragment, urgent_flag, hot_indicator
    ]
    save_to_csv(data_row)

def main():
    print("=" * 55)
    print("  Hibrit IDS/IPS Sistemi Başlatıldı")
    print("  İzlenen: Flood | Scan | Fragment | Exploit")
    print("=" * 55)

    sniff(iface="enp0s3", prn=packet_callback, store=0, filter="ip")
    # sniff(prn=packet_callback, store=0, filter="ip")

if __name__ == "__main__":
    main()
