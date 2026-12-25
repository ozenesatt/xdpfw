# Trafik izleme paneli ve API / Panel & API

[← Dokümantasyon](README.md) · [Mimari](mimari.md) · [Test planı](test.md)

<img src="assets/panel-overview.svg" alt="Trafik izleme tasarımının örnek verilerle çizilmiş temsili" width="100%">

*Bu görsel temsili bir tasarımdır, gerçek panel ekran görüntüsü değildir. Mevcut arayüzü incelemek için aşağıdaki önizleme aracını kullanabilirsiniz.*

## İki kullanım yolu

| | Çevrimdışı önizleme | Gerçek uygulama |
| :--- | :--- | :--- |
| Komut | `python3 scripts/preview_panel.py` | `sudo ./xdpfw serve` |
| Veri | Sentetik örnekler | BPF map'lerinden okunan sayaçlar |
| Bağımlılık | Python 3 ve tarayıcı | Linux, derlenmiş XDPFW, yetkili test ortamı |
| Ağ etkisi | Yok; tek HTML dosyası | Yerel HTTP sunucusu; filtreleme ayrı CLI işlemi |
| Arayüz | Mevcut kaynak HTML ve simüle edilen API | Mevcut kaynak HTML, gerçek API |

Önizleme için oluşan `xdpfw-panel-preview.html` dosyasını açın. Gerçek panel yalnızca loopback adresinde (varsayılan `127.0.0.1:8080`) çalışır; kimlik doğrulama/TLS sunmaz. Ağ dışına açmayın.

## Yerel API

Aşağıdaki alanlar [serve.c](../src/serve.c) ve [xdpfw.h](../src/xdpfw.h) kaynaklarından türetilmiştir. API salt okunurdur; kural değiştirme endpoint'i yoktur.

| Yol | Tür | Açıklama |
| :--- | :--- | :--- |
| `GET /` | HTML | Gömülü panel arayüzü |
| `GET /api/stats` | JSON | Mod, sayaçlar, IP/port kuralları ve kaynaklar |
| `GET /api/events` | SSE | Canlı drop olayları; en fazla 8 istemci |

### Sayaçlar

| Alan | Anlam |
| :--- | :--- |
| `mode` | blacklist / whitelist |
| `stats.total` | İşleme giren toplam paket |
| `stats.passed`, `stats.dropped` | Sayılan PASS/DROP kararları |
| `stats.tcp`, `udp`, `icmp`, `other` | Protokol sayaçları |
| `stats.drop_*` | IP, port, rate, dst, range, flow, whitelist neden sayaçları |
| `ips[]` | Kaynak CIDR ve eşleşme sayacı |
| `ports[]` | Protokol, hedef port ve eşleşme sayacı |
| `talkers[]` | İlk 512 okunan LRU kaydından en yüksek sayımlı en fazla 10 kaynak |

Stats map açılamazsa `stats` değeri null olabilir. Erken dönüşler nedeniyle toplam paket sayısı her zaman protokol veya PASS/DROP sayaçlarının toplamına eşit olmayabilir. IP/port listeleri tüm kural türlerini içermez.

### Olay akışı

Aşağıdaki **sentetik** SSE örneğindeki IP, dokümantasyon için ayrılmış örnek adrestir:

```text
data: {"ts":12345.321,"src":"192.0.2.10","dport":9999,"proto":"tcp","reason":"ip"}
```

`ts` Unix zamanı değil, sistem açılışından beri geçen saniyedir. `dport` hedef port yoksa 0 olabilir. `reason`: ip, port, hiz, hedef, aralik, akis veya izinsiz. Ring buffer yoğunlukta olay kaybedebilir; API eksiksiz denetim kaydı değildir.

## Uygulama ayrıntısı

Panel saniyede bir JSON sayaçlarını sorgular, önceki sayaç farklarından son 60 örneği çizer ve SSE üzerinden gelen son 100 olay satırını saklar. Çevrimdışı araç var olan panel HTML'ine görünür örnek veri etiketi ve yerel JavaScript fixture ekler; ağ bağlantısını engelleyen bir içerik politikası uygular. Kaynak panel ve C sunucu değiştirilmez.
