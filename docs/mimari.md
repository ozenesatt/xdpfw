# Mimari ve tasarım kararları

[← Ana sayfa](../README.md) · [Kullanım](kullanim.md) · [Ölçümler](olcum.md)

<img src="assets/architecture.svg" alt="XDPFW veri ve kontrol akışı" width="100%">

## Paket işleme

`src/xdpfw.bpf.c` Ethernet/IPv4 başlıklarını sınır kontrolüyle ayrıştırır. Geçerli IPv4 kaynak adresi top talkers map'inde sayılır. Kural değerlendirmesi blacklist modunda şu sırayla ilerler:

1. Kaynak IPv4/CIDR
2. Kaynak IP başına token bucket
3. Hedef IPv4/CIDR
4. TCP/UDP başlığı ve protokol sayacı
5. Kaynak IPv4 + protokol + hedef port
6. Port aralığı
7. Hedef port

İlk düşürme koşulunda sayaç ve olay güncellenip `XDP_DROP` döner. Diğer paketler `XDP_PASS` ile ağ yığınına devam eder. Bazı hatalı/kısa başlıklar erken PASS alabilir; her toplam paket protokol/PASS sayaçlarına yansımayabilir.

Whitelist modunda kaynak IP map'i izin listesi olarak yorumlanır: eşleşmeyen IPv4 düşer, eşleşen geçer. Diğer filtre kuralları bu modda uygulanmaz. ARP ve IPv4 dışındaki çerçeveler her iki modda da geçer. Bu nedenle whitelist, tüm Ethernet trafiği için varsayılan DROP anlamına gelmez.

## BPF map'leri

| Map | Tip | Amaç |
| :--- | :--- | :--- |
| `stats` | PERCPU_ARRAY | CPU başına sayaç; kullanıcı alanında toplanır |
| `blocked_ips` | LPM_TRIE | Kaynak IPv4/CIDR, en uzun önek eşleştirme |
| `blocked_dsts` | LPM_TRIE | Hedef IPv4/CIDR |
| `blocked_ports` | HASH | TCP/UDP ve hedef port tam eşleşmesi |
| `blocked_flows` | HASH | Kaynak IP, protokol ve hedef port tam eşleşmesi |
| `port_ranges` | ARRAY | Sabit 16 slotta aralık taraması |
| `rate_limits` | LPM_TRIE | Kaynak CIDR başına limit tanımı |
| `buckets` | LRU_HASH | IP'ye ait dinamik token bucket |
| `talkers` | LRU_HASH | Yaklaşık kaynak trafik sayımı |
| `events` | RINGBUF | Düşürme olaylarının kullanıcı alanına iletilmesi |
| `fw_config` | ARRAY | Çalışma modu |

Map ve link pin'leri `/sys/fs/bpf/xdpfw` altında tutulur. CLI ve HTTP sunucusu aynı map'leri okuyabilir. Yeniden yükleme sırasında önceden pinlenmiş map'ler yeniden kullanılabilir.

## Kullanıcı alanı

- `xdpfw.c`: libbpf skeleton üzerinden programın yüklenmesi, link pinning, çalışma modu ve kurallar, sayaçlar, top talkers, ring buffer olayları ve daemon.
- `serve.c`: localhost HTTP sunucusu; `/api/stats` JSON metrikleri, `/api/events` SSE olay akışı.
- `panel.html`: 1 saniye aralıkla sayaç sorgusu, son 60 örnekten çizgi grafik, protokol halkası, kaynak/port tablosu ve canlı olaylar. Mevcut panel, bütün kural türlerini tablo olarak göstermeyebilir.
- `Makefile`: kernel BTF → vmlinux başlığı → BPF nesnesi → skeleton → C binary; HTML de derleme sırasında başlığa gömülür.

## Teknik sınırlar

- IPv4 ingress dışında filtreleme yoktur. IPv6/ARP geçer; egress için ayrı TC yaklaşımı gerekir.
- Stateless yapı: bağlantı takibi, parçalanmış paketlere özel işlem ve VLAN ayrıştırması mevcut değildir.
- Bileşik kural yalnızca tam kaynak IPv4 adresini kabul eder, CIDR desteklemez.
- 16 port aralığı; her map'in sabit kapasitesi vardır.
- Token bucket güncellemesi tam atomik değildir; eşzamanlılıkta limit aşılabilir. LRU map kayıtları zamanla tahliye edilebilir.
- Ring buffer dolduğunda olay kaybı mümkündür. Daemon ile panel eşzamanlı olay tükettiğinde aynı olayın ikisine de ulaştığı garanti edilmez.
- Web paneli localhost ve salt okunur; kimlik doğrulama, TLS veya üretim düzeyi API güvenlik değerlendirmesi yoktur.
- Tek XDP attachment yaklaşımı kullanılır; libxdp dispatcher yoktur.
- Yeni çekirdek/verifier, farklı NIC sürücüleri ve üretim ağı üzerinde bu dokümantasyon güncellemesinde test yapılmamıştır.

Kaynaklar: [Kernel programı](../src/xdpfw.bpf.c), [paylaşılan tipler](../src/xdpfw.h), [CLI](../src/xdpfw.c), [HTTP sunucusu](../src/serve.c).
