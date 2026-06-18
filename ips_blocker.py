import subprocess
from datetime import datetime

def block_ip(target_ip):
    """Saldırgan IP'yi listenin en başına ekler ve mevcut bağlantıları keser."""
    try:
        # Önce bu IP zaten engelli mi kontrol et (Tekrar kural birikmesin)
        check_cmd = f"sudo iptables -C INPUT -s {target_ip} -j DROP"
        result = subprocess.run(check_cmd, shell=True, capture_output=True)
        
        if result.returncode != 0: # Eğer kural yoksa ekle
            # -I INPUT 1: Kuralı zorla 1. sıraya (en tepeye) koyar
            command = f"sudo iptables -I INPUT 1 -s {target_ip} -j DROP"
            subprocess.run(command, shell=True, check=True)
            
            timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            print(f"[{timestamp}] [🛡️ IPS] KRİTİK: {target_ip} ENGELLENDİ!")
            
            with open("ips_actions.log", "a") as log:
                log.write(f"[{timestamp}] {target_ip} engellendi.\n")
    except Exception as e:
        pass # Hata durumunda sessiz kal (zaten engelli olabilir)

def clear_rules():
    """Yeni testler için tüm engelleri temizle."""
    subprocess.run("sudo iptables -F", shell=True)
    print("[🛡️ IPS] Firewall temizlendi.")
