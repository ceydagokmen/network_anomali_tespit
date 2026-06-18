# Gerçek Zamanlı Hibrit Saldırı Tespit ve Engelleme Sistemi (IDS/IPS)

## Kural Tabanlı ve Makine Öğrenmesi Destekli Hibrit Yaklaşım

**Geliştiriciler:** Ceyda Gökmen, Azra Günay

**Danışman:** Prof. Dr. Ercan Buluş

**Kurum:** Tekirdağ Namık Kemal Üniversitesi, Çorlu Mühendislik Fakültesi, Bilgisayar Mühendisliği Bölümü

---

# 1. Proje Özeti

Bu proje, Python tabanlı gerçek zamanlı bir Saldırı Tespit ve Engelleme Sistemi (IDS/IPS) geliştirmeyi amaçlamaktadır. Sistem, kural tabanlı bir tespit motoru ile Random Forest makine öğrenmesi modelini tek bir mimaride birleştiren hibrit bir yaklaşım sunmaktadır.

Ağ trafiği Scapy kütüphanesi ile gerçek zamanlı olarak yakalanmakta, hem önceden tanımlı kurallarla hem de eğitilmiş bir yapay zeka modeliyle analiz edilmektedir. Saldırı olarak tespit edilen IP adresleri iptables aracılığıyla otomatik olarak engellenmektedir.

Sistem, Ubuntu (IDS/IPS sunucusu) ve Kali Linux (saldırgan makine) sanal makineleri arasında gerçek ağ koşullarında test edilmiştir.

---

# 2. Sistem Mimarisi

Sistem üç katmandan oluşmaktadır:

```text
Paket Yakalama (Scapy)
           ↓

┌───────────────────┬──────────────────────┐
│   Kural Motoru    │      AI Katmanı      │
│   (Anlık karar)   │ (5 sn flow penceresi)│
└───────────────────┴──────────────────────┘
           ↓

Engelleme (iptables DROP)
           ↓

Loglama (ips_actions.log)
```

## 2.1 Katman 1 — Kural Tabanlı Tespit Motoru

Her paket geldiği anda aşağıdaki kurallara göre kontrol edilir:

| Saldırı Türü          | Tespit Kriteri                                           |
| --------------------- | -------------------------------------------------------- |
| SSH Brute Force       | 5 saniyede 20+ bağlantı denemesi                         |
| UDP/ICMP Flood        | Saniyede 200+ paket                                      |
| Port Tarama           | 5 saniyede 15+ farklı porta SYN paketi                   |
| IP Fragment Saldırısı | MF flag veya fragment offset > 0                         |
| Zararlı Payload       | Paket içeriğinde passwd, nc, shell vb. anahtar kelimeler |
| Anormal Paket Boyutu  | 65000 byte üzeri paket                                   |

## 2.2 Katman 2 — Yapay Zeka Destekli Tespit

Kural motorunun yakalayamadığı, istatistiksel olarak anormal olan trafiği tespit etmek için geliştirilmiştir.

### Çalışma Prensibi

1. Her (kaynak IP, hedef IP, hedef port) kombinasyonu için paketler 5 saniyelik bir flow penceresinde biriktirilir.
2. Pencere dolunca 9 özellik hesaplanır.
3. Özellikler StandardScaler ile normalize edilir.
4. Random Forest modeli tahmin yapar.
5. Saldırı olasılığı %85 üzerindeyse tehdit olarak işaretlenir.

### Kullanılan 9 Öznitelik

* Flow Duration
* Destination Port
* Total Length of Fwd Packets
* Total Length of Bwd Packets
* Total Fwd Packets
* Total Backward Packets
* Flow Packets/s
* Flow Bytes/s
* Fwd URG Flags

## 2.3 Katman 3 — Engelleme

Tehdit tespit edilen IP adresleri iptables INPUT zincirine DROP kuralı olarak eklenir ve `ips_actions.log` dosyasına kaydedilir.

---

# 3. Veri Seti

**Kullanılan Veri Seti:** CIC-IDS-2017 (Canadian Institute for Cybersecurity)

| Özellik               | Değer                                            |
| --------------------- | ------------------------------------------------ |
| Toplam kayıt          | 2.830.743 ağ akışı                               |
| Normal (BENIGN)       | 2.273.097 kayıt (%80.3)                          |
| Saldırı               | 557.646 kayıt (%19.7)                            |
| Eğitim/Test Bölünmesi | %80 Eğitim / %20 Test                            |
| Ön İşlem              | NaN/Inf temizleme, StandardScaler normalizasyonu |

### İçerilen Saldırı Türleri

* DoS Hulk
* PortScan
* DDoS
* SSH-Patator
* FTP-Patator
* Web Attacks
* Infiltration

Modelin önceki sürümü NSL-KDD veri setiyle eğitilmişti; modern saldırı tiplerini içermediği için CIC-IDS-2017 veri setine geçilmiştir.

---

# 4. Model Performansı

| Model                   | Accuracy | Precision | Recall | F1-Skoru |
| ----------------------- | -------- | --------- | ------ | -------- |
| Isolation Forest (Eski) | %46.9    | %53.6     | %50.7  | %52.1    |
| Random Forest (Yeni)    | %99.7    | %99.2     | %99.1  | %99.2    |

### Canlı Saldırı Testleri

| Saldırı Türü          | Tespit Yöntemi    | Sonuç      |
| --------------------- | ----------------- | ---------- |
| SSH Brute Force       | Kural Motoru      | Engellendi |
| UDP Flood             | Kural Motoru / AI | Engellendi |
| IP Fragment Saldırısı | Kural Motoru      | Engellendi |
| Port Tarama           | Kural Motoru      | Engellendi |
| Zararlı Payload       | Kural Motoru      | Engellendi |

---

# 5. Proje Dosya Yapısı

```text
projenw/
├── sniffer_core.py
├── detector_rules.py
├── ips_blocker.py
├── train_cic.py
├── evaluate_model.py
├── anomaly_model.pkl
├── scaler.pkl
├── CIC_Test_Data.csv
├── network_traffic.csv
├── ips_actions.log
└── venv/
```

---

# 6. Kullanılan Teknolojiler

* Python 3
* Scapy
* Scikit-learn
* Pandas
* NumPy
* Joblib
* iptables
* Wireshark
* VirtualBox
* Ubuntu Linux
* Kali Linux

---

# 7. Kurulum ve Çalıştırma

### Bağımlılıkları Kurma

```bash
pip install scapy scikit-learn pandas numpy joblib --break-system-packages
```

### Modeli Eğitme

```bash
python3 train_cic.py
```

### Model Performansını Değerlendirme

```bash
python3 evaluate_model.py
```

### Sistemi Başlatma

```bash
sudo python3 sniffer_core.py
```

---

# 8. Sonuç ve Gelecek Çalışmalar

Geliştirilen hibrit IDS/IPS sistemi, kural tabanlı ve yapay zeka destekli iki katmanlı mimarisiyle beş farklı saldırı türünü gerçek zamanlı olarak başarıyla tespit edip engellemiştir.

### Gelecek Çalışmalar

* Cross-domain validation çalışmaları
* LSTM ve derin öğrenme tabanlı modellerle karşılaştırma
* Daha büyük ağ ortamlarında canlı testler
* Dinamik flow pencere süreleri
* Web tabanlı izleme ve yönetim paneli geliştirilmesi
