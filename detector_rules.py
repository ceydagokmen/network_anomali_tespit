
import collections
import time
import ips_blocker
import joblib
import numpy as np
import warnings
warnings.filterwarnings("ignore", category=UserWarning)

# Model ve Scaler yükleme
try:
    model = joblib.load('anomaly_model.pkl')
    scaler = joblib.load('scaler.pkl')
    print("[AI] 9 Öznitelikli Random Forest Modeli Aktif!")
except FileNotFoundError:
    model = None
    scaler = None
    print("[!] HATA: anomaly_model.pkl veya scaler.pkl bulunamadı. Sadece kural tabanlı çalışılıyor.")

WHITELIST = {
    "127.0.0.1", "192.168.1.142", "192.168.1.116", "192.168.1.1",
    "91.189.91.96", "91.189.91.101", "185.125.188.57", "185.125.188.58",
    "172.20.10.1", "172.20.10.13"
}

# Kural motoru için
packet_history   = collections.deque(maxlen=5000)
dst_host_history = collections.deque(maxlen=500)
failed_login_counter = collections.defaultdict(int)
blocked_ips          = set()

port_scan_tracker   = collections.defaultdict(lambda: {"ports": set(), "last_reset": time.time()})
PORT_SCAN_THRESHOLD = 15
PORT_SCAN_WINDOW    = 5

flood_tracker   = collections.defaultdict(lambda: {"count": 0, "last_reset": time.time()})
FLOOD_THRESHOLD = 200

# =====================================================
# FLOW TABLOSU — Her bağlantıyı biriktiriyoruz
# Anahtar: (src_ip, dst_ip, dst_port)
# =====================================================
FLOW_TIMEOUT = 5.0  # 5 saniye dolunca flow'u modele gönder

flow_table = {}  # (src_ip, dst_ip, dst_port) → flow verisi

def update_flow(src_ip, dst_ip, dst_port, packet_size, urgent):
    """
    Her paket geldiğinde ilgili flow'u günceller.
    Flow 5 saniye dolunca tamamlanmış sayılır ve döndürülür.
    """
    key = (src_ip, dst_ip, dst_port)
    now = time.time()

    if key not in flow_table:
        flow_table[key] = {
            "start_time": now,
            "last_time": now,
            "fwd_packets": 0,
            "fwd_bytes": 0,
            "urg_flags": 0,
        }

    flow = flow_table[key]
    flow["fwd_packets"] += 1
    flow["fwd_bytes"]   += packet_size
    flow["urg_flags"]   += urgent
    flow["last_time"]    = now

    # Flow 5 saniye doldu mu?
    flow_duration = now - flow["start_time"]
    if flow_duration >= FLOW_TIMEOUT:
        # Flow tamamlandı, modele gönderilecek özellikleri hazırla
        completed = flow.copy()
        completed["duration_us"] = flow_duration * 1_000_000  # mikrosaniye
        completed["dst_port"]    = dst_port
        # Flow tablosundan sil, yeni flow başlasın
        del flow_table[key]
        return completed

    return None  # henüz tamamlanmadı


def build_features(flow, dst_port):
    """
    Tamamlanmış flow'dan modelin beklediği 9 özelliği üretir.
    """
    duration_us  = flow["duration_us"]
    fwd_packets  = flow["fwd_packets"]
    fwd_bytes    = flow["fwd_bytes"]
    urg_flags    = flow["urg_flags"]

    duration_sec = duration_us / 1_000_000
    if duration_sec <= 0:
        duration_sec = 0.0001

    # Geriye dönük trafik canlı sniff'te ölçülemez, 0 alıyoruz
    bwd_packets = 0
    bwd_bytes   = 0

    flow_packets_s = (fwd_packets + bwd_packets) / duration_sec
    flow_bytes_s   = (fwd_bytes   + bwd_bytes)   / duration_sec

    features = np.array([[
        duration_us,      # Flow Duration (mikrosaniye)
        dst_port,         # Destination Port
        fwd_bytes,        # Total Length of Fwd Packets
        bwd_bytes,        # Total Length of Bwd Packets
        fwd_packets,      # Total Fwd Packets
        bwd_packets,      # Total Backward Packets
        flow_packets_s,   # Flow Packets/s
        flow_bytes_s,     # Flow Bytes/s
        urg_flags,        # Fwd URG Flags
    ]])

    return features


# =====================================================
# KURAL MOTORU
# =====================================================
def check_static_rules(src_ip, dst_port, protocol, packet_size, wrong_frag, urgent, hot):
    now = time.time()

    if hot == 1:
        failed_login_counter[src_ip] += 1
        return True, f"İçerik Tabanlı Saldırı (exploit denemesi #{failed_login_counter[src_ip]})"

    if urgent == 1:
        return True, "Sinsi Tarama (URG flag)"

    if wrong_frag == 1:
        return True, "Fragment Saldırısı"

    tracker = port_scan_tracker[src_ip]
    if now - tracker["last_reset"] > PORT_SCAN_WINDOW:
        tracker["ports"].clear()
        tracker["last_reset"] = now
    tracker["ports"].add(dst_port)
    if len(tracker["ports"]) > PORT_SCAN_THRESHOLD:
        return True, f"Port Tarama ({len(tracker['ports'])} farklı port)"

    if dst_port == 22 and protocol == "TCP":
        ssh_count = sum(
            1 for t, s, d, p, size in packet_history
            if t > now - 5 and s == src_ip and p == 22
        )
        if ssh_count > 20:
            return True, f"SSH Brute Force ({ssh_count} deneme/5sn)"

    if protocol in ("UDP", "ICMP"):
        ft = flood_tracker[src_ip]
        if now - ft["last_reset"] > 1.0:
            ft["count"] = 0
            ft["last_reset"] = now
        ft["count"] += 1
        if ft["count"] > FLOOD_THRESHOLD:
            return True, f"UDP/ICMP Flood ({ft['count']} paket/sn)"

    if packet_size > 65000:
        return True, f"Anormal Paket Boyutu ({packet_size} bytes)"

    return False, ""


# =====================================================
# AI KATMANI — Flow tamamlanınca çalışır
# =====================================================
def ai_check_flow(completed_flow, dst_port, src_ip):
    if model is None or scaler is None:
        return False, 0.0

    try:
        features        = build_features(completed_flow, dst_port)
        features_scaled = scaler.transform(features)
        prediction      = model.predict(features_scaled)[0]
        attack_prob     = model.predict_proba(features_scaled)[0][1]

        print(f"[AI] Flow tamamlandı: {src_ip} → :{dst_port} | "
              f"Paket:{completed_flow['fwd_packets']} | "
              f"Olasılık: %{attack_prob*100:.1f}")

        if prediction == 1 or attack_prob > 0.85:
            return True, attack_prob

        return False, attack_prob

    except Exception as e:
        print(f"[AI Hatası] {e}")
        return False, 0.0


# =====================================================
# ANA ANALİZ FONKSİYONU
# =====================================================
def analyze_packet(src_ip, dst_port, protocol, packet_size,
                   wrong_frag=0, urgent=0, hot=0, dst_ip="0.0.0.0"):
    if src_ip in blocked_ips:
        return
    if src_ip in WHITELIST:
        return

    # Paket geçmişine ekle (kural motoru için)
    packet_history.append((time.time(), src_ip, dst_ip, dst_port, packet_size))

    threat_detected = False
    reason          = ""

    # 1. Kural motoru — anlık kontrol
    rule_hit, rule_reason = check_static_rules(
        src_ip, dst_port, protocol, packet_size, wrong_frag, urgent, hot
    )
    if rule_hit:
        threat_detected = True
        reason = f"[KURAL] {rule_reason}"

    # 2. Flow tablosunu güncelle
    completed_flow = update_flow(src_ip, dst_ip, dst_port, packet_size, urgent)

    # 3. Flow tamamlandıysa AI'ya gönder
    if completed_flow and not threat_detected:
        ai_hit, ai_prob = ai_check_flow(completed_flow, dst_port, src_ip)
        if ai_hit:
            threat_detected = True
            reason = f"[AI] Tespit Olasılığı: %{ai_prob*100:.1f}"

    # 4. Tehdit varsa engelle
    if threat_detected:
        print(f"\n{'='*50}")
        print(f"  SALDIRI TESPİT EDİLDİ")
        print(f"  Kaynak : {src_ip}")
        print(f"  Hedef  : {dst_ip}:{dst_port} ({protocol})")
        print(f"  Sebep  : {reason}")
        print(f"{'='*50}\n")

        blocked_ips.add(src_ip)
        ips_blocker.block_ip(src_ip)
