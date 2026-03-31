# Network Vulnerability Scanner 🛡️

<div align="center">

```
██╗   ██╗██╗   ██╗██╗     ███╗   ██╗    ███████╗ ██████╗ █████╗ ███╗   ██╗███╗   ██╗███████╗██████╗
██║   ██║██║   ██║██║     ████╗  ██║    ██╔════╝██╔════╝██╔══██╗████╗  ██║████╗  ██║██╔════╝██╔══██╗
██║   ██║██║   ██║██║     ██╔██╗ ██║    ███████╗██║     ███████║██╔██╗ ██║██╔██╗ ██║█████╗  ██████╔╝
╚██╗ ██╔╝██║   ██║██║     ██║╚██╗██║    ╚════██║██║     ██╔══██║██║╚██╗██║██║╚██╗██║██╔══╝  ██╔══██╗
 ╚████╔╝ ╚██████╔╝███████╗██║ ╚████║    ███████║╚██████╗██║  ██║██║ ╚████║██║ ╚████║███████╗██║  ██║
  ╚═══╝   ╚═════╝ ╚══════╝╚═╝  ╚═══╝    ╚══════╝ ╚═════╝╚═╝  ╚═╝╚═╝  ╚═══╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝
```

[![Python Version](https://img.shields.io/badge/Python-3.8%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)](https://opensource.org/licenses/MIT)
[![GitHub Stars](https://img.shields.io/github/stars/muhammetozkaya/vuln-scanner?style=social)](https://github.com/muhammetozkaya/vuln-scanner)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Windows%20%7C%20macOS-blue)](https://github.com/muhammetozkaya/vuln-scanner)

**Ağınızdaki açık portları, çalışan servisleri ve bilinen zafiyetleri (CVE) tespit eden profesyonel siber güvenlik aracı.**

[🚀 Başlarken](#-kurulum) · [📖 Kullanım](#-kullanım) · [🎯 Senaryolar](#-pentest-senaryoları) · [🗺️ Mimari](#️-proje-yapısı)

</div>

---

## ✨ Temel Özellikler

| Özellik | Açıklama |
|---------|----------|
| ⚡ **Multithreaded Port Tarama** | Socket ve ThreadPoolExecutor ile eş zamanlı hızlı tarama |
| 🔍 **Banner Grabbing** | Apache, OpenSSH, vsftpd, IIS, MySQL servislerini tespit eder |
| 🛡️ **CVE Eşleştirme** | 20 gerçek CVE içeren yerel JSON veritabanıyla çevrimdışı analiz |
| 🎨 **CVSS Renk Kodlaması** | Critical 🔴 / High 🟠 / Medium 🟡 / Low 🟢 terminalde renkli çıktı |
| 📊 **HTML Rapor** | Yönetime sunulabilecek profesyonel, stil kullanılmış HTML raporu |
| 🖥️ **Şık Terminal Çıktısı** | Colorama ile zenginleştirilmiş tarama özeti ve zafiyet tablosu |

---

## 📂 Proje Yapısı

```
vuln-scanner/
├── src/
│   ├── scanner.py          ← Ana CLI aracı (argparse + threading)
│   ├── vuln_checker.py     ← CVE eşleştirme motoru
│   └── reporter.py         ← Terminal + HTML raporlama
├── data/
│   └── cve_database.json   ← 20 gerçek CVE kaydı
├── reports/                ← Üretilen HTML raporları
├── tests/
│   └── test_scanner.py     ← pytest ile birim testleri (11 test)
├── docs/
│   └── usage.md            ← Detaylı kullanım rehberi
├── requirements.txt
└── .gitignore
```

---

## 🚀 Kurulum

```bash
# 1 — Projeyi klonla
git clone https://github.com/muhammetozkaya/vuln-scanner.git
cd vuln-scanner

# 2 — (Önerilen) Sanal ortam oluştur
python -m venv venv
source venv/bin/activate      # Linux / macOS
venv\Scripts\activate         # Windows

# 3 — Bağımlılıkları kur
pip install -r requirements.txt
```

---

## 📖 Kullanım

```
python src/scanner.py -t <HEDEF> -p <PORTLAR> [--output DIZIN] [--threads N]
```

| Parametre | Açıklama | Örnek |
|-----------|---------|-------|
| `-t / --target` | Hedef IP veya domain **(Zorunlu)** | `192.168.1.10` |
| `-p / --ports` | Port ya da aralık **(Zorunlu)** | `21,22,80-443` |
| `-o / --output` | HTML rapor dizini *(Opsiyonel)* | `reports/` |
| `--threads` | Thread sayısı *(Varsayılan: 100)* | `50` |

### Hızlı Başlangıç

```bash
# Temel tarama — birkaç port
python src/scanner.py -t 192.168.1.10 -p 21,22,80,443

# Geniş aralık + HTML raporu
python src/scanner.py -t hedef.com -p 1-1000 --output reports/

# Daha az thread (stealth mod)
python src/scanner.py -t 10.0.0.5 -p 1-65535 --threads 50
```

---

## 🎯 Pentest Senaryoları

### Senaryo 1 — FTP Backdoor Tespiti (vsftpd 2.3.4)
```
Hedef    : 192.168.56.101 (Metasploitable 2)
Port     : 21
```
```bash
python src/scanner.py -t 192.168.56.101 -p 21 --output reports/

# Örnek terminal çıktısı:
[*] Port    21 | State: open     | Banner: 220 (vsFTPd 2.3.4)
    └ [CRITICAL] [CVE-2011-2523] vsftpd 2.3.4 detected!
      (CVSS: 9.8 - Backdoor Command Execution)
```
> **Not:** CVE-2011-2523, vsftpd 2.3.4 sürümüne yerleştirilmiş bir backdoor'dur. Kullanıcı adına `:)` eklenmesi root shell açar. Bu zafiyet Metasploit modülü `exploit/unix/ftp/vsftpd_234_backdoor` ile sömürülebilir.

---

### Senaryo 2 — Apache Path Traversal (CVE-2021-41773)
```
Hedef    : Savunmasız Apache 2.4.49 Web Sunucusu
Port     : 80
```
```bash
python src/scanner.py -t savunmasiz-sunucu.com -p 80 --output reports/

# Örnek çıktı:
[*] Port    80 | State: open | Banner: Server: Apache/2.4.49 (Unix)
    └ [HIGH] [CVE-2021-41773] Apache 2.4.49 detected!
      (CVSS: 7.5 - Path traversal / source code disclosure)
```
> Bu açık, Apache HTTP Server 2.4.49'da yolun normalleştirilmesi sırasında yaşanan bir hatadan kaynaklanır; web root dışındaki dosyalar okunabilir. Manuel doğrulama: `curl -s "http://hedef/cgi-bin/.%2e/%2e%2e/etc/passwd"`

---

### Senaryo 3 — OpenSSH Kullanıcı Sayımı (CVE-2018-15473)
```
Hedef    : SSH servisi çalışan herhangi bir sunucu
Port     : 22
```
```bash
python src/scanner.py -t 10.10.10.100 -p 22

# Örnek çıktı:
[*] Port    22 | State: open | Banner: SSH-2.0-OpenSSH_7.7 Ubuntu
    └ [MEDIUM] [CVE-2018-15473] OpenSSH 7.7 detected!
      (CVSS: 5.3 - Username Enumeration Vulnerability)
```
> OpenSSH 7.7 ve öncesinde, geçerli/geçersiz kullanıcı adları için verilen tepki süresi farklılığı sayesinde kullanıcı enumeration yapılabilir.

---

### Senaryo 4 — IIS Remote Code Execution (CVE-2017-7269)
```
Hedef    : Eski Windows Server (IIS 6.0 çalıştıran)
Port     : 80
```
```bash
python src/scanner.py -t eski-windows-server.local -p 80,443

# Örnek çıktı:
[*] Port    80 | State: open | Banner: Server: Microsoft-IIS/6.0
    └ [CRITICAL] [CVE-2017-7269] Microsoft-IIS 6.0 detected!
      (CVSS: 9.8 - Buffer Overflow via WebDAV → Remote Code Execution)
```
> IIS 6.0 WebDAV bileşeninde heap-based buffer overflow açığı. Metasploit modülü: `exploit/windows/iis/iis_webdav_scstoragepathfromurl`

---

## 🗃️ CVE Veritabanı

`data/cve_database.json` içinde 20 adet gerçek kayıt bulunmaktadır:

| Servis | CVE ID | CVSS | Seviye |
|--------|--------|------|--------|
| vsftpd 2.3.4 | CVE-2011-2523 | 9.8 | 🔴 Critical |
| Apache 2.4.50 | CVE-2021-42013 | 9.8 | 🔴 Critical |
| Apache 2.4.49 | CVE-2021-41773 | 7.5 | 🟠 High |
| OpenSSH < 9.3p2 | CVE-2023-38408 | 9.8 | 🔴 Critical |
| OpenSSH 8.3p1 | CVE-2020-15778 | 7.8 | 🟠 High |
| OpenSSH 7.7 | CVE-2018-15473 | 5.3 | 🟡 Medium |
| IIS 6.0 | CVE-2017-7269 | 9.8 | 🔴 Critical |
| IIS 10.0 | CVE-2021-31166 | 9.8 | 🔴 Critical |
| MySQL ≤ 5.7.14 | CVE-2016-6662 | 9.8 | 🔴 Critical |
| ProFTPD 1.3.5 | CVE-2015-3306 | 9.8 | 🔴 Critical |
| … | … | … | … |

---

## 🧪 Testler

```bash
python -m pytest tests/test_scanner.py -v
# 11 passed ✅
```

---

## ⚖️ Yasal Uyarı

> Bu araç **yalnızca eğitim amaçlı**, **size ait sistemlerde** veya **yazılı izin alınmış** ağlarda kullanılmalıdır.  
> Yetkisiz ağlara yapılan taramalar ilgili ülke yasaları kapsamında **suç teşkil edebilir**.

---

<div align="center">

**Author:** [Muhammet Özkaya](https://github.com/muhammetozkaya) &nbsp;|&nbsp; **Repo:** [muhammetozkaya/vuln-scanner](https://github.com/muhammetozkaya/vuln-scanner)

</div>
