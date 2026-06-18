import pandas as pd

# NSL-KDD Sütun İsimleri (Orijinal dosyada başlık yok, biz ekliyoruz)
columns = ["duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", 
           "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", 
           "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations", 
           "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login", 
           "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate", 
           "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate", 
           "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count", 
           "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate", 
           "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate", 
           "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty_level"]

# Veriyi oku (KDDTrain+.txt dosyasının aynı klasörde olduğundan emin ol)
df = pd.read_csv("KDDTrain+.txt", names=columns)

print("\n=== AI EĞİTİM VERİSİ ÖN ANALİZ ===")
print(f"Toplam Satır Sayısı: {len(df)}")
print(f"Tespit Edilen Sütun Sayısı: {len(df.columns)}")

# En önemli sütunlara bir bakalım
print("\n[İnceleme] İlk 5 Kayıt:")
print(df[['protocol_type', 'service', 'label']].head())

# Saldırıların dağılımı (AI ne kadar saldırı görecek?)
print("\n[İstatistik] Veri Setindeki Trafik Türleri:")
print(df['label'].value_counts().head(10))
