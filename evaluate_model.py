import pandas as pd
import numpy as np
import joblib
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, accuracy_score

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

print("Test verisi yükleniyor (CIC_Test_Data.csv)...")
try:
    df = pd.read_csv("CIC_Test_Data.csv")
except FileNotFoundError:
    print("[HATA] CIC_Test_Data.csv bulunamadı! Lütfen önce train_cic.py dosyasını çalıştırın.")
    exit()

print(f"Toplam test edilecek satır: {len(df)}")
print(f"  Normal (0) : {(df['label_bin']==0).sum()}")
print(f"  Saldırı (1): {(df['label_bin']==1).sum()}")

# Özellikleri ve etiketleri ayır
X_test = df[CIC_SUTUNLAR]
y_test = df["label_bin"]

print("Model ve Scaler yükleniyor...")
model = joblib.load("anomaly_model.pkl")
scaler = joblib.load("scaler.pkl")

print("Test verisi normalize ediliyor...")
# Sadece transform yapıyoruz (fit_transform DEĞİL), çünkü scaler eğitim verisinden öğrendi
X_test_scaled = scaler.transform(X_test)

print("Tahminler hesaplanıyor...")
y_pred = model.predict(X_test_scaled)

tn, fp, fn, tp = confusion_matrix(y_test, y_pred).ravel()

print("\n" + "=" * 55)
print("  MODEL PERFORMANS RAPORU")
print("  Random Forest — CIC-IDS-2017 (%20 Ayrılmış Test Seti)")
print("=" * 55)
print(f"  TP (Doğru Pozitif) : {tp}    FP (Yanlış Pozitif): {fp}")
print(f"  FN (Yanlış Negatif): {fn}    TN (Doğru Negatif) : {tn}")
print("-" * 55)
print(f"  Accuracy  (Doğruluk) : %{accuracy_score(y_test, y_pred)*100:.2f}")
print(f"  Precision (Kesinlik) : %{precision_score(y_test, y_pred)*100:.2f}")
print(f"  Recall    (Duyarlılık): %{recall_score(y_test, y_pred)*100:.2f}")
print(f"  F1 Skoru             : %{f1_score(y_test, y_pred)*100:.2f}")
print("=" * 55)
