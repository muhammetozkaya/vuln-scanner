# Network Vulnerability Scanner - Kullanım Rehberi

Network Vulnerability Scanner aracı, bir ağ üzerindeki TCP portlarını taramak, banner zenginleştirme (banner grabbing) işlemi yapmak ve tespit ettiği servis versiyonlarını bilinen zafiyetlerle (CVE) karşılaştırmak amacıyla tasarlanmıştır.

## Gereksinimler

Projenin çalışması için `colorama` gibi standart paketlere ihtiyaç duyulabilir.

```bash
pip install -r requirements.txt
```

---

## Temel Parametreler

```bash
python src/scanner.py -h

Options:
  -h, --help            Yardım mesajını gösterir.
  -t, --target TARGET   Hedef IP Adresi veya Alan Adı (Zorunlu)
  -p, --ports PORTS     Taranacak port ya da port aralığı (Zorunlu)
  -o, --output OUTPUT   (Opsiyonel) Raporların kaydedileceği dizin
  --threads THREADS     (Opsiyonel) Tarama için kullanılacak maksimum thread sayısı (Varsayılan: 100)
```

---

## Kullanım Örnekleri

### 1. Tek Bir IP ve Birkaç Port Taraması
Bir sunucudaki bazı standart portların durumunu ve servislerini hızlıca tarayın:
```bash
python src/scanner.py -t 192.168.1.10 -p 21,22,80,443
```

### 2. Geniş Kapsamlı (Aralık) Taraması
İlk 1000 genel portu multithreaded olarak seri bir şekilde tarayıp banner yakalayın:
```bash
python src/scanner.py -t testphp.vulnweb.com -p 1-1000
```

### 3. Rapor Üretme
Taramayı bitirdikten sonra sonuçları güzel ve paylaşılabilir bir HTML raporuna dönüştürmek isterseniz `--output` (veya `-o`) parametresini kullanabilirsiniz:
```bash
python src/scanner.py -t hedef.com -p 1-1000 -o reports/
```
Tarama bittiğinde `reports/` dizininde (örn: `scan_report_hedef_com.html`) isminde detaylı bir HTML dökümanı oluşacaktır.

### 4. Performansı Ayarlama (Threads)
Hedef makinenin yükünü düşürmek (Stealth mode - Yavaş) veya daha hızlı sonuç almak için `--threads` parametresi ile eşzamanlı işlemi ayarlayabilirsiniz.
```bash
python src/scanner.py -t 10.0.0.5 -p 1-65535 --threads 50
```

---

## Güvenlik Bildirimi

Ağ zafiyet tarama aracını yalnızca sahibinden yazılı yetki aldığınız sistemlerde (CTF ortamları, size ait test laboratuvarları veya profesyonel sözleşmeli Sızma Testleri sırasında) kullanın. İzinsiz kullanımlar yasal yaptırımlarla sonuçlanabilir.
