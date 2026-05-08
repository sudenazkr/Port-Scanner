# 🔍 Advanced Port Scanner

Gelişmiş Python tabanlı port tarayıcı — Banner Grabbing, OS Fingerprinting, Threading ve JSON/CSV rapor desteğiyle.

![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)
![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=flat-square)

---

## ✨ Özellikler

| Özellik | Detay |
|---|---|
| 🔌 **TCP Port Tarama** | Hızlı bağlantı tabanlı tarama |
| ⚡ **Multi-Threading** | Ayarlanabilir thread sayısı (varsayılan: 200) |
| 🏷️ **Banner Grabbing** | HTTP, SSH, FTP, SMTP, Redis, VNC probe desteği |
| 🖥️ **OS Fingerprinting** | TTL tabanlı işletim sistemi tespiti |
| 🗂️ **Servis Tespiti** | 50+ bilinen port eşlemesi |
| 📄 **JSON/CSV Rapor** | Otomatik rapor üretimi |
| 🌐 **Web Arayüzü** | Flask tabanlı modern web UI |

---

## 🚀 Kurulum

```bash
git clone https://github.com/kullaniciadi/port-scanner.git
cd port-scanner
pip install -r requirements.txt
```

---

## 💻 CLI Kullanımı

```bash
# Temel tarama (port 1-1024)
python port_scanner.py 192.168.1.1

# Tüm portlar, 500 thread
python port_scanner.py scanme.nmap.org -p 1-65535 -T 500

# Sadece belirli port aralığı
python port_scanner.py 10.0.0.1 -p 80-8443

# Banner grabbing kapalı
python port_scanner.py hedef.com --no-banner

# Özel rapor dosyaları
python port_scanner.py hedef.com --json rapor.json --csv rapor.csv

# Sessiz mod
python port_scanner.py 10.0.0.1 -q
```

### Argümanlar

| Argüman | Açıklama | Varsayılan |
|---|---|---|
| `target` | Hedef IP veya hostname | — |
| `-p`, `--ports` | Port aralığı (`1-1024`, `80`, `22-443`) | `1-1024` |
| `-t`, `--timeout` | Bağlantı timeout (saniye) | `1.0` |
| `-T`, `--threads` | Thread sayısı | `200` |
| `-b`, `--no-banner` | Banner grabbing devre dışı | — |
| `--no-os` | OS fingerprinting devre dışı | — |
| `--show-closed` | Kapalı portları da göster | — |
| `--json FILE` | JSON rapor dosya yolu | otomatik |
| `--csv FILE` | CSV rapor dosya yolu | otomatik |
| `-q`, `--quiet` | Sessiz mod | — |

---

## 🌐 Web Arayüzü

```bash
python app.py
# http://localhost:5000 adresini aç
```

---

## 📁 Proje Yapısı

```
port-scanner/
├── port_scanner.py     # Ana tarama motoru
├── app.py              # Flask web uygulaması
├── templates/
│   └── index.html      # Web arayüzü
├── requirements.txt
├── .gitignore
└── README.md
```

---

## ⚠️ Yasal Uyarı

Bu araç yalnızca **izin verilen sistemlerde** kullanılmak üzere tasarlanmıştır. İzinsiz port taraması yasalara aykırı olabilir. Kullanıcı tüm sorumluluğu kabul eder.

---

## 📜 Lisans

MIT License — detaylar için `LICENSE` dosyasına bakın.
