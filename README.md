<p align="center"><img src="docs/assets/cover.svg" alt="XDPFW — Linux XDP/eBPF firewall and traffic observability" width="100%"></p>

<p align="center">
  Linux çekirdeğinin XDP katmanında IPv4 paket filtreleme ve gerçek zamanlı trafik gözlemleme.
</p>

<p align="center">
  <a href="README.en.md">English</a> · <a href="#özellikler">Özellikler</a> · <a href="#mimari">Mimari</a> · <a href="#çevrimdışı-panel-önizlemesi">Panel önizleme</a> · <a href="#hızlı-başlangıç">Kurulum</a> · <a href="#performans">Performans</a> · <a href="docs/README.md">Dokümantasyon</a>
</p>

## Genel bakış

**XDPFW**, gelen ağ paketlerini Linux'un Express Data Path (XDP) katmanında değerlendiren C/eBPF tabanlı bir güvenlik duvarı ve trafik izleme projesidir. Paketler normal ağ yığınına ilerlemeden önce kurallarla karşılaştırılır; eşleşen paketler düşürülebilir veya geçişine izin verilebilir. Kullanıcı alanındaki libbpf tabanlı CLI, çekirdek map'lerini yönetirken yerel web paneli trafiği görünür kılar.

Bu proje, çekirdek ağ programlama ve ağ güvenliği yöntemlerini incelemek için geliştirilmiş bir **araştırma ve laboratuvar prototipidir**; üretim ortamında kullanılacak eksiksiz bir stateful firewall değildir.

## Özellikler

| Paket filtreleme | Trafik gözlemleme | Operasyon |
| :--- | :--- | :--- |
| Kaynak/hedef IPv4 ve CIDR | Paket ve protokol sayaçları | C + libbpf CLI (TR/EN) |
| TCP/UDP hedef port ve port aralığı | Düşürme sebebi ve canlı olay akışı | BPF map pinning |
| IP + protokol + port bileşik kuralı | Top talkers ve kural eşleşmeleri | Kural dosyası yükleme |
| IP başına token bucket | 60 saniyelik trafik grafiği | systemd ve JSON Lines log |
| Blacklist / whitelist | Yerel, salt okunur web paneli | logrotate yapılandırması |

## Trafik izleme paneli

<p align="center"><img src="docs/assets/panel-overview.svg" alt="XDPFW sunumundaki arayüz tasarımının anonim temsili: sayaçlar, trafik grafiği, protokol dağılımı, kural ve kaynak tabloları ile drop olayları" width="100%"></p>

*Sunumdaki arayüz tasarımının temsili yeniden çizimi. Adresler ve sayaçlar sentetik örneklerdir; kurum içi trafik verisi kullanılmamıştır. Depodaki mevcut panel, sunum tasarımından görsel olarak farklıdır.*

Panel, varsayılan olarak yalnızca `127.0.0.1:8080` adresinde çalışır. C HTTP sunucusu çekirdek map'lerinden sayaçları okur; düşürme olaylarını Server-Sent Events (SSE) ile yayınlar. Kurallar panelden değil CLI üzerinden yönetilir.

## Mimari

<p align="center"><img src="docs/assets/architecture.svg" alt="NIC ingress, XDP IPv4 filtreleme, PASS/DROP, BPF map ve ring buffer, libbpf CLI ve yerel panel veri akışı" width="100%"></p>

| Katman | Teknoloji | Görev |
| :--- | :--- | :--- |
| Kernel | XDP / eBPF, C | Paket ayrıştırma, kuralları değerlendirme, PASS/DROP |
| Veri | BPF maps, ring buffer | Filtre kuralları, sayaçlar, olaylar, top talkers |
| User space | C, libbpf, bpftool | Program yükleme, pinning, kural ve sayaç yönetimi |
| İzleme | HTML, CSS, JavaScript, SSE | Yerel web paneli |
| Operasyon | Make, systemd, logrotate | Derleme, servis, kalıcı log |

Detaylar: [Mimari ve tasarım kararları](docs/mimari.md).

## Çevrimdışı panel önizlemesi

Linux, root yetkisi veya ağ kurulumu olmadan mevcut web arayüzünü inceleyebilirsiniz. Python 3 ile, kaynak HTML'den tek başına açılabilen bir önizleme oluşturulur:

```bash
git clone https://github.com/ozenesatt/xdpfw.git
cd xdpfw
python3 scripts/preview_panel.py
```

Oluşturulan `xdpfw-panel-preview.html` dosyasını tarayıcıda açın. Sayaçları, grafikleri, kaynak IP listesini ve olay akışını örnek verilerle inceleyin. Bu önizleme **gerçek ağ trafiğini okumaz, XDP programını yüklemez ve hiçbir ağ kuralını değiştirmez**. Windows'ta Python 3 kuruluysa `py -3 scripts/preview_panel.py` kullanılabilir.

Gerçek uygulama için aşağıdaki Linux laboratuvar kurulumunu izleyin. [Panel ve API rehberi](docs/panel.md) · [Doğrulama planı](docs/test.md)

## Hızlı başlangıç

> [!WARNING]
> Yalnızca yetkili olduğunuz, izole ve gerektiğinde silinebilen bir **Linux test VM'sinde** deneyin. Mevcut XDP programları ve firewall kuralları olan bir sistemde deneme yapmayın. Whitelist yanlış yapılandırılırsa IPv4 erişimi kesilebilir.

**Gereksinimler:** Linux (hedef: kernel 5.15+, BTF), clang/LLVM, libbpf 1.0+, bpftool, GCC veya uyumlu C derleyici. Kernel ve sürücü desteği değişebilir; tüm sürümlerde bağımsız uyumluluk testi yapılmamıştır.

Debian/Kali test VM'sinde:

```bash
sudo apt install clang llvm libbpf-dev libelf-dev zlib1g-dev \
  bpftool gcc make iproute2 ethtool iputils-ping
git clone https://github.com/ozenesatt/xdpfw.git
cd xdpfw
ls /sys/kernel/btf/vmlinux
make
```

Ubuntu gibi dağıtımlarda bpftool paketi ve sürümü farklılık gösterebilir. Derleme, kernel BTF'den `vmlinux.h`, BPF nesnesi, libbpf skeleton ve panel başlığı üretir.

### İzole test akışı

Bu isimlerin (`xdptest`, `veth0`, `veth1`) ve `/sys/fs/bpf/xdpfw` pin alanının başka bir iş tarafından kullanılmadığını önceden kontrol edin.

```bash
sudo ./scripts/testenv.sh up
sudo ./xdpfw load veth0
sudo ./xdpfw block-ip 10.10.0.2
sudo ./xdpfw list
sudo ./xdpfw stats
```

Ayrı terminalde:

```bash
sudo ./xdpfw serve
```

Tarayıcıdan [http://127.0.0.1:8080](http://127.0.0.1:8080) adresini açın. Paneli ve sayaç ekranını Ctrl+C ile kapattıktan sonra:

```bash
sudo ./xdpfw unload veth0
sudo ./scripts/testenv.sh down
```

Pinlenmiş map'ler kalır; yalnızca başka bir XDPFW örneği kullanmıyorsa bu alana ait map'leri temizleyin. Detaylı komutlar, servis, kural dosyası, test ve geri alma: [Kullanım ve güvenli laboratuvar kılavuzu](docs/kullanim.md).

## Performans

<p align="center"><img src="docs/assets/benchmark.svg" alt="Gün 11 native XDP ölçümleri: PASS 289035 pps, DROP 454610 pps; Gün 26: kuralsız PASS 272888, 8 eşleşmeyen kural PASS 286933, ilk kuralda DROP 414985 pps" width="100%"></p>

| Ölçüm | PASS | DROP | Gözlenen fark |
| :--- | ---: | ---: | ---: |
| Gün 11 | 289.035 pps | 454.610 pps | yaklaşık %57 daha yüksek pps |
| Gün 26 (kuralsız PASS) | 272.888 pps | 414.985 pps | yaklaşık %52 daha yüksek pps |

**Ölçüm koşulları:** Kali Linux, VirtualBox, 4 vCPU ve sanal veth çifti; aynı laboratuvar ortamında yapılan önceki deneyler. Bunlar fiziksel NIC, üretim ağı veya bağımsız tekrar sonuçları değildir. DROP/PASS kıyaslaması, paket düşürüldüğünde normal ağ yığınına devam etmenin maliyetini de kapsar. Netfilter karşılaştırması, ham tekrarlar ve yöntemin sınırlamaları: [Performans raporu](docs/olcum.md).

## Depo yapısı

```text
xdpfw/
├── src/             # XDP programı, CLI, C HTTP sunucusu, panel
├── scripts/         # İzole ağ ortamı ve test araçları
├── docs/            # Mimari, kullanım, ölçüm ve geliştirme günlüğü
├── rules.conf       # Örnek IP/port kuralları
├── xdpfw.env        # Servis arayüz yapılandırması
├── xdpfw.service    # systemd birimi
├── xdpfw.logrotate  # Log rotasyonu
└── Makefile
```

| Doküman | İçerik |
| :--- | :--- |
| [Dokümantasyon merkezi](docs/README.md) | Tüm teknik belgeler ve okuma sırası |
| [Panel ve API](docs/panel.md) | Sayaçlar, JSON, SSE ve çevrimdışı önizleme |
| [Doğrulama planı](docs/test.md) | Test senaryoları ve kabul ölçütleri |
| [Mimari](docs/mimari.md) | BPF map seçimi, paket akışı, sınırlamalar |
| [Kullanım](docs/kullanim.md) | Kural komutları, servis ve güvenli laboratuvar |
| [Ölçümler](docs/olcum.md) | Ham sonuçlar ve metodoloji |
| [Geliştirme günlüğü](docs/gunluk.md) | Projenin tarihsel geliştirme notları |
| [Katkı rehberi](CONTRIBUTING.md) | Değişiklikler, test beklentileri |
| [Güvenlik](SECURITY.md) | Riskler ve sorumlu bildirim |

## Sınırlar ve yol haritası

Bugünkü kapsam: IPv4 ingress, stateless filtreleme, en fazla 16 port aralığı; IPv6 ve egress filtreleme yok. Web paneli salt okunur; kapsamlı erişim kontrolü veya üretim güvenlik denetimi bulunmaz. Ring buffer olayları eksiksiz denetim kaydı olarak kabul edilmemelidir. BPF map kapasitesi ve rate limit yarış durumları ayrıntılı olarak [mimaride](docs/mimari.md) açıklanmıştır.

**Sonraki hedefler:** IPv6, TC egress, bağlantı durumu takibi, TCP SYN tespiti, süreli kurallar, tehdit istihbaratı entegrasyonu, libxdp dispatcher.

## Geliştirici ve lisans durumu

**Esat Özen** — [GitHub](https://github.com/ozenesatt)

Kaynak dosyalarında mevcut SPDX lisans bildirimleri korunmuştur. Depo kökünde kapsamı tanımlayan ayrı bir LICENSE dosyası bulunmadığından burada yeni bir depo geneli lisans beyanı yapılmamaktadır.
