import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import LabelEncoder
import joblib

#1. veri sütun isimleri

columns = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes",
    "land", "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in",
    "num_compromised", "root_shell", "su_attempted", "num_root", "num_file_creations",
    "num_shells", "num_access_files", "num_outbound_cmds", "is_host_login",
    "is_guest_login", "count", "srv_count", "serror_rate", "srv_serror_rate",
    "rerror_rate", "srv_rerror_rate", "same_srv_rate", "diff_srv_rate",
    "srv_diff_host_rate", "dst_host_count", "dst_host_srv_count",
    "dst_host_same_srv_rate", "dst_host_diff_srv_rate", "dst_host_same_src_port_rate",
    "dst_host_srv_diff_host_rate", "dst_host_serror_rate", "dst_host_srv_serror_rate",
    "dst_host_rerror_rate", "dst_host_srv_rerror_rate", "label", "difficulty_level"
]

df = pd.read_csv("KDDTrain+.txt", names=columns) #txt dosyasına sütn isimlerini başlık olarak attık
print(f"[*] Veri yüklendi: {len(df)} satır, {len(df.columns)} sütun")

# 2. Ön İşleme her sütun için AYRI encoder
le_protocol = LabelEncoder()
le_service  = LabelEncoder()
le_flag     = LabelEncoder()

df['protocol_type'] = le_protocol.fit_transform(df['protocol_type'])
df['service']       = le_service.fit_transform(df['service'])
df['flag']          = le_flag.fit_transform(df['flag'])


# 3. Öznitelik Seti 12 feature 
#
# Seçim kriterleri
#   - duration      : bağlantı süresi (canlıda 0, tutarlılık için eklendi)
#   - protocol_type : TCP/UDP/ICMP encoding
#   - src_bytes     : paket boyutu proxy'si
#   - dst_bytes     : yanıt boyutu (canlıda 0, model robust)
#   - count         : aynı hedefe son 2sn bağlantı
#   - srv_count     : aynı servise son 2sn bağlantı
#   - dst_host_count     : hedef host geçmiş bağlantı sayısı
#   - dst_host_srv_count : hedef host+port geçmiş bağlantı sayısı
#   - wrong_fragment: bozuk paket parçası
#   - urgent        : URG flag
#   - hot           : zararlı içerik göstergesi
#   - num_failed_logins: başarısız giriş denemesi

features = [
    "duration", "protocol_type", "src_bytes", "dst_bytes",
    "count", "srv_count", "dst_host_count", "dst_host_srv_count",
    "wrong_fragment", "urgent", "hot", "num_failed_logins"
]

X = df[features]        #sadece seçtiğimiz 12 öznitelik. gürültü engellemek için 

print(f"\n--- Model Eğitimi Başlıyor ---")
print(f"Özellikler ({len(features)}): {features}")
print(f"Eğitim örneği sayısı: {len(X)}")

# 4. Isolation Forest
model = IsolationForest(
    n_estimators=500, #ağaç sayısı
    contamination=0.46,
    random_state=42, #tekrarlanabilme (modelin)
    n_jobs=-1          # Çok çekirdekli eğitim
)
model.fit(X)

# 5. Kaydet
joblib.dump(model, 'anomaly_model.pkl')
joblib.dump({                          # Tüm encoder'ları tek dosyada sakla
    "protocol": le_protocol,
    "service": le_service,
    "flag": le_flag
}, 'label_encoders.pkl')

print("\n[OK] Model başarıyla eğitildi ve kaydedildi!")
print("     anomaly_model.pkl  → Isolation Forest modeli")
print("     label_encoders.pkl → Kategorik encoder'lar")


# 6. Hızlı Doğrulama
sample = X.sample(5, random_state=1)
preds = model.predict(sample)
scores = model.decision_function(sample)
print("\n[Doğrulama] 5 rastgele örnek üzerinde tahmin:")
for i, (pred, score) in enumerate(zip(preds, scores)):
    label = "NORMAL" if pred == 1 else "ANOMALİ"
    print(f"  Örnek {i+1}: {label} (skor: {score:.4f})")
