# Suricata IPS Simülatörü

![Lab senaryoları testleri](https://github.com/Kutay-0/suricata-ips-simulator/actions/workflows/testler.yml/badge.svg)

Kastamonu Üniversitesi, Ağ ve Bilgi Güvenliği dersi araştırma projesi: **Suricata IPS entegrasyonu ve kural ayarlama**.

OPNsense üzerinde çalışan Suricata'yı (ET Open kuralları, IDS ve inline IPS modları) üç sanal makinelik bir laboratuvarda test ettim. Bu depo o laboratuvarın **simülasyonunu** içerir: sanal makine kurmadan, laboratuvardaki saldırıları gönderip Suricata'nın her pakete nasıl karar verdiğini izleyebilirsiniz. Uygulama gerçek ağ trafiği üretmez; kurallar, eşikler, gecikmeler ve port sırası laboratuvardan alınmıştır.

![Simülatör ekranı](docs/img/simulator.png)

## Hızlı başlangıç

Python 3.10 veya üstü gerekir.

```bash
git clone https://github.com/Kutay-0/suricata-ips-simulator.git
cd suricata-ips-simulator
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python main.py
```

Ubuntu'da `venv` bulunamazsa `sudo apt install python3-venv`, pencere `xcb` hatasıyla açılmazsa `sudo apt install libxcb-cursor0` kurun.

Testler (laboratuvar sonuçlarıyla karşılaştırma): `pip install pytest` ve ardından `pytest`.

## Uygulamada neler var

| Sekme | Ne yapılır |
|---|---|
| **Simülatör** | Suricata modunu seçin (Kapalı / IDS / IPS), bir kategori açın (Port taramaları, SQL Injection, Other, Karışık), türleri işaretleyip **Gönder**'e basın. Her paket için Suricata'nın kararı (Geçti / Uyarı / Düştü), eşleşen kural, hedefin cevabı ve gecikme listelenir. Bir satıra tıklayınca nedeni açıklanır. Saldırganın gördüğü sonuç (nmap port tablosu, sızan veri) ve eve.json kayıtları alt sekmelerdedir. |
| **Lab senaryoları** | Laboratuvarda yaptığım S1–S7 testleri ve gecikme ölçümü, aynı ayarlarla simülatörde çalışır ve sonuçlar laboratuvardakilerle yan yana gösterilir. |
| **Kurallar** | Kuralları açıp kapatma, aksiyonu (alert/drop) değiştirme, gerçek Suricata söz dizimiyle yeni kural ekleme. Değişiklikler o oturum için geçerlidir. |

Trafik türleri:

- **Port taramaları (11):** SYN, Connect, UDP, FIN, Xmas, Null, sürüm (-sV), işletim sistemi (-O), agresif (-A), yavaş (-T1), parçalı (-f)
- **SQL Injection (6):** tautoloji, UNION, hata tabanlı, boolean kör, zaman tabanlı kör, otomatik araç
- **Güvenli trafik (6):** web gezinme, normal DVWA araması, ping, DNS, SSH, FTP

Laboratuvarda gerçekten denenen türler arayüzde **Ölçülmüş**, denenmeyenler **Modellenmiş** olarak işaretlidir.

## Laboratuvar ortamı

Testler 22 Aralık 2026'da, Ubuntu 26.04 ana makinede VirtualBox 7.2.6 ile yapıldı.

| Bölge | Alt ağ | Cihazlar | Rolü |
|---|---|---|---|
| WAN | 10.0.2.0/24 (VirtualBox NAT) | OPNsense em0 | Kural güncelleme |
| LAN | 10.10.10.0/24 | OPNsense em1 (.1), Kali Linux 2026.3 (.10) | Saldırgan, yönetim |
| DMZ | 192.168.20.0/24 | OPNsense em2 (.1), Metasploitable 2 + DVWA (.10) | Korunan sunucu |

- Güvenlik duvarı: OPNsense 26.7, Suricata LAN arayüzünde (em1). IDS = PCAP live mode, IPS = Netmap (inline).
- `HOME_NET` = 192.168.20.0/24. ET Open'dan 7 kategori, 11.514 kural.
- Politika: emerging-scan ve emerging-web_server kategorilerinde alert → drop.
- S6'dan sonra 2010937 (MySQL) kuralı yanlış pozitif nedeniyle alert'e çekildi.
- Araçlar: Nmap 7.99, ping, ab, nc, tcpdump; çevrimdışı PCAP analizi için Suricata 8.0.8.

## Simülasyon nasıl çalışıyor

| Dosya | Görevi |
|---|---|
| `config/lab.yaml` | Laboratuvarın tarifi: bölgeler, IP'ler, HOME_NET, politika, kural istisnası, hedefin açık portları, ölçülen gecikmeler |
| `rules/*.rules` | Laboratuvarda tetiklenen ET Open kuralları (gerçek Suricata söz dizimi) ve özel kural 9000001 |
| `engine/rules.py` | Suricata kural söz diziminin bu kuralların kullandığı alt kümesi: adres/port listeleri, flags, flow, threshold, content, http.uri, http.user_agent, pcre, dsize |
| `engine/suricata.py` | Karar motoru: mod, politika, kural istisnası, eşikler, akış düşürme, eve.json kaydı |
| `engine/target.py` | Metasploitable 2'nin paketlere cevabı ve DVWA (low) SQL sorgusunun girdilere tepkisi |
| `engine/traffic.py` | nmap, tarayıcı ve SQLi araçlarının davranışını adım adım taklit eden trafik türleri |
| `engine/simulator.py` | Türleri aynı anda, zaman sırasına göre çalıştırır; metrikleri hesaplar |
| `engine/scenarios.py` | S1–S7 ve gecikme ölçümü, laboratuvar değerleriyle karşılaştırmalı |
| `data/nmap_port_sirasi.txt` | nmap'in laboratuvarda taradığı 1000 port, PCAP'teki gerçek sırasıyla |

## Laboratuvar ile karşılaştırma

Sekiz senaryonun 38 karşılaştırma ölçütünün tamamı laboratuvar sonucuyla uyuşuyor (`tests/test_senaryolar.py`).

| Senaryo | Laboratuvar | Simülasyon |
|---|---|---|
| S1: SYN taraması, IDS | 23 açık port, 5 uyarı, 0,68 sn | aynı |
| S2: Agresif tarama, IDS | 83 uyarı, 9 kural, 227 sn | aynı (kalibre edildi) |
| S3: SQLi, IDS | UNION yakalandı, tautoloji kaçtı | aynı |
| S4: SYN taraması, IPS | 6 port engellendi, açık port 23 → 21, 2,12 sn | aynı |
| S5: SQLi, IPS | UNION engellendi, tautoloji geçti (%50) | aynı |
| S6: Yanlış pozitif | drop iken nc zaman aşımı, alert'e çekilince açıldı | aynı |
| S7: Özel kural | algılama 1/2 → 2/2 | aynı |
| Gecikme | IPS +0,705 ms | +0,700 ms |

![Lab senaryoları](docs/img/lab_senaryolari.png)

## Sınırlılıklar

- Simülasyonda OPNsense'teki 11.514 kuraldan yalnızca laboratuvarda tetiklenen 12'si var. "Modellenmiş" türlerde gerçek Suricata başka kurallarla farklı sonuç verebilir (örneğin FIN/Xmas/Null taramaları burada hiç yakalanmıyor).
- S2'de NSE betiklerinin bağlantı sayıları laboratuvardaki uyarı dağılımına göre ayarlandı; bu senaryodaki uyum tasarım gereğidir.
- S4'te hangi iki VNC portunun düştüğü nmap'in rastgele port sırasına bağlıdır. Simülasyon PCAP'teki sırayı kullanır (5802, 5810); laboratuvardaki S4 taramasında 5811 ve 5815 düşmüştü. Sayı her iki durumda 2'dir.
- IPS'te eşikli kuralın (2002910) davranışı, Suricata dokümanına değil laboratuvar loglarına göre modellendi.
- OPNsense'in Alerts ekranı düşen paketleri çoğunlukla iki satır gösteriyordu; simülasyon her paketi bir kez loglar.

## Depo yapısı

```
├── main.py                  uygulamayı başlatır
├── config/lab.yaml          laboratuvarın tarifi
├── rules/                   Suricata kuralları
├── engine/                  simülasyon motoru
├── ui/                      PySide6 arayüzü
├── data/                    laboratuvardan alınan veriler
├── tests/                   laboratuvar sonuçlarıyla karşılaştırma testleri (68)
├── lab/                     gerçek laboratuvar dosyaları
│   ├── vm/                  sanal makineleri oluşturan betikler
│   ├── opnsense/            OPNsense yapılandırma yedeği (maskelenmiş) ve suricata.yaml
│   ├── pcap/                Kali'de kaydedilen test trafiği
│   └── suricata_offline/    PCAP'in gerçek Suricata ile okunmasından çıkan uyarılar
└── docs/                    rapor ve ekran görüntüleri
```

## Laboratuvarı yeniden kurmak

`lab/vm/` betikleri VirtualBox'ta üç sanal makineyi oluşturur. ISO ve imajlar (OPNsense 26.7 DVD, Kali 2026.3 VirtualBox imajı, Metasploitable 2) depoya eklenmedi; resmi sitelerinden indirilip `~/Downloads` klasörüne konmalıdır. Laboratuvarda OPNsense'e 3 GB bellek verildi; IDS/IPS projeleri için 4 GB önerilir.

`lab/opnsense/config_maskelenmis.xml` OPNsense'in yapılandırma yedeğidir. İçe aktarıldıktan sonra root parolası yeniden belirlenmeli ve web arayüzü için yeni sertifika oluşturulmalıdır.

PCAP'in gerçek Suricata ile okunması (S7):

```bash
mkdir -p cikti
suricata -r lab/pcap/test_saldiri.pcap -S rules/local.rules -l cikti -k none \
  --set "vars.address-groups.HOME_NET=[192.168.20.0/24]"
```

`rules/local.rules` içindeki kural yorum satırıdır; denemeden önce baştaki `#` kaldırılmalıdır.

## Etik ve gizlilik

- Tüm saldırı ve taramalar VirtualBox iç ağlarında (internal network) yapıldı; saldırı trafiği laboratuvar dışına çıkmadı. PCAP'lerde yalnızca 10.10.10.10 ve 192.168.20.10 adresleri vardır.
- Hazır zararlı yazılım kullanılmadı; yalnızca nmap, tarayıcı, nc, ping ve ab gibi standart araçlar kullanıldı.
- IP adresleri özel laboratuvar adresleridir. OPNsense yedeğindeki parola özeti ve sertifika özel anahtarı maskelendi. PCAP'lerdeki DVWA giriş bilgileri uygulamanın herkesçe bilinen varsayılan test hesabıdır.

## Rapor

[docs/BMG_Islam_Kutay_Sahin_234410207_16.pdf](docs/BMG_Islam_Kutay_Sahin_234410207_16.pdf)

## Yapay zekâ kullanımı

Claude (Anthropic) yapay zekâ asistanından laboratuvar kurulum adımlarının planlanması, kavramların açıklanması, simülasyon uygulamasının kodlanması ve raporun düzenlenmesi aşamalarında yararlanıldı. Laboratuvar kurulumu, testler, ölçümler ve ekran görüntüleri tarafımdan yapıldı.

---

İslam Kutay Şahin · 234410207 · Ders sorumlusu: Dr. Öğr. Üyesi Ahmet Nusret Özalp
