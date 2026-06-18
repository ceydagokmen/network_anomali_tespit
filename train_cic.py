import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib
import os

# CIC CSV dosyalarının bulunduğu klasör
VERI_KLASORU = "/home/ubuntu/projenw/MachineLearningCVE"

# Kullanacağımız CIC sütunları
CIC_SUTUNLAR = [
    "Flow Duration",
    "Destination Port",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Packets/s",
    "Flow Bytes/s",
    "Fwd URG Flags"
]

print("[1] CSV dosyaları okunuyor...")
tum_veri = []
for dosya in os.listdir(VERI_KLASORU):
    if dosya.endswith(".csv"):
        print(f"    Okunuyor: {dosya}")
        df = pd.read_csv(
            os.path.join(VERI_KLASORU, dosya),
            encoding="utf-8",
            low_memory=False
        )
        df.columns = df.columns.str.strip()
        tum_veri.append(df)

df = pd.concat(tum_veri, ignore_index=True)
print(f"[2] Toplam satır: {len(df)}")

print("[3] Label dönüştürülüyor...")
df["label"] = df["Label"].apply(lambda x: 0 if str(x).strip() == "BENIGN" else 1)
print(df["label"].value_counts())

print("[4] Özellikler seçiliyor...")
X = df[CIC_SUTUNLAR].copy()

print("[5] NaN ve inf temizleniyor...")
X.replace([np.inf, -np.inf], np.nan, inplace=True)
X.dropna(inplace=True)
df = df.loc[X.index]
print(f"[6] Temiz satır sayısı: {len(X)}")

print("[7] Eğitim/Test olarak bölünüyor (%80/%20)...")
# Veriyi ölçeklendirmeden ÖNCE bölüyoruz (veri sızıntısını önlemek için akademik standart)
X_train, X_test, y_train, y_test = train_test_split(
    X, df["label"], test_size=0.2, random_state=42
)
print(f"    Eğitim: {len(X_train)} satır | Test: {len(X_test)} satır")

print("[8] Test verisi evaluate_model.py için kaydediliyor...")
# X_test verisini ve etiketleri birleştirip CSV olarak kaydediyoruz
df_test = X_test.copy()
df_test["label_bin"] = y_test
df_test.to_csv("CIC_Test_Data.csv", index=False)
print("    CIC_Test_Data.csv başarıyla oluşturuldu.")

print("[9] Eğitim verisi normalize ediliyor...")
scaler = StandardScaler()
X_train_scaled = scaler.fit_transform(X_train)
joblib.dump(scaler, "scaler.pkl")
print("    scaler.pkl kaydedildi.")

print("[10] Model eğitiliyor (Random Forest)...")
model = RandomForestClassifier(
    n_estimators=100,
    random_state=42,
    n_jobs=-1
)
model.fit(X_train_scaled, y_train)

print("[11] Model kaydediliyor...")
joblib.dump(model, "anomaly_model.pkl")
print("Tamamlandı! anomaly_model.pkl ve scaler.pkl güncellendi.")
