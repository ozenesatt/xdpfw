# Kullanım ve güvenli test ortamı

[← Ana sayfa](../README.md) · [Mimari](mimari.md) · [Ölçümler](olcum.md)

## Önkoşullar

İşlemler Linux test VM'sinde yönetici yetkisi gerektirir. Sadece yetkili olduğunuz sistemlerde çalıştırın. Uzak yönetim için kullanılan arayüzde denemeyin. İlk adımlar için [README hızlı başlangıç](../README.md#hızlı-başlangıç) bölümüne bakın.

## Komut referansı

Aşağıdaki İngilizce / Türkçe karşılıklar mevcut CLI'da uygulanmıştır. Komutlar `sudo ./xdpfw <komut>` biçiminde çalıştırılır.

| İşlem | İngilizce | Türkçe |
| :--- | :--- | :--- |
| Program bağla | `load <arayüz>` | `basla <arayüz>` |
| Program ayır | `unload <arayüz>` | `durdur <arayüz>` |
| Mod | `mode [blacklist/whitelist]` | `mod [blacklist/whitelist]` |
| Kaynak IP / CIDR engelle | `block-ip <ip/cidr>` | `engelle <ip/cidr>` |
| Kaynağa izin ver | `allow-ip <ip/cidr>` | `izin <ip/cidr>` |
| Kaynak IP kaldır | `unblock-ip <ip/cidr>` | `kaldir <ip/cidr>` |
| Hedef IP / CIDR | `block-dst <ip/cidr>` | `engelle-hedef <ip/cidr>` |
| Hedef port | `block-port <tcp/udp> <port>` | `engelle-port <tcp/udp> <port>` |
| Port aralığı | `block-range <tcp/udp> <baş> <son>` | `engelle-aralik <tcp/udp> <baş> <son>` |
| Bileşik kural | `block-flow <ip> <tcp/udp> <port>` | `engelle-akis <ip> <tcp/udp> <port>` |
| Hız sınırı | `rate-limit <ip/cidr> <pkt/sn> [burst]` | `hiz-sinir <ip/cidr> <pkt/sn> [burst]` |
| Hız sınırı kaldır | `unrate-limit <ip/cidr>` | `sinir-kaldir <ip/cidr>` |
| Kural listesi | `list` | `kurallar` |
| Canlı sayaç | `stats [saniye]` | `durum [saniye]` |
| Drop olayları | `log` | `kayit` |
| En aktif adresler | `top [n]` | `zirve [n]` |
| Kural dosyası | `reload <dosya>` | `yenile <dosya>` |
| Web paneli | `serve [port]` | `panel [port]` |

Diğer kaldırma komutları: `unblock-dst` / `kaldir-hedef`, `unblock-port` / `kaldir-port`, `unblock-range` / `kaldir-aralik`, `unblock-flow` / `kaldir-akis`.

## Kural dosyası

[Örnek dosya](../rules.conf), yalnızca mevcut parser'ın desteklediği biçimleri kullanır:

```conf
# Örnek test politikası
block ip 192.0.2.0/24
block port tcp 9999
```

Boş satır ve başında # olan yorumlar atlanır. `reload` sadece kaynak IP ve hedef port map'lerini önce temizler, sonra satırları yükler; diğer map'ler değişmez. Geçersiz satırlar atlanabilir ve işlem kısmi sonuç bırakabilir. Bu bir atomik politika değişimi değildir. Kural dosyasını önceden kontrol edin; whitelist modunda aynı kaynak IP map'i izin listesi olarak yorumlanır.

| Mod | Kaynak listesi eşleşirse | Eşleşmezse |
| :--- | :--- | :--- |
| blacklist | DROP | Diğer filtreleri değerlendir |
| whitelist | PASS (geçerli IPv4) | DROP (geçerli IPv4) |

## İzleme ve servis

`serve` varsayılan port 8080; yalnızca loopback. HTTPS/kimlik doğrulama yoktur, ağ dışına açmayın. `log` ve panel, aynı BPF ring buffer'ı tüketebilir. Kalıcı log için daemon modu `/var/log/xdpfw/events.jsonl` dosyasını kullanır; logrotate yapılandırması vardır. Trafik adresi bilgilerini paylaşmadan önce anonimleştirin.

İzole VM'de manuel test başarılı olduktan sonra kalıcı kurulum istenirse `sudo make install` (binary, örnek kural, servis, logrotate ve env dosyalarını kurar/günceller). Var olan yapılandırmanın üzerine yazılabileceğini unutmayın. `/etc/xdpfw/xdpfw.env` içindeki `XDPFW_IF` değerini kontrol edin; örnek `veth0`'dır. Servisi otomatik başlatmadan önce test edin. `systemctl status xdpfw` ve `journalctl -u xdpfw` ile durumu gözleyin. Servisi durdurmak için `sudo systemctl stop xdpfw`; otomatik başlatmayı kaldırmak için `sudo systemctl disable xdpfw`. `make uninstall` yalnızca binary'yi kaldırır; kalan servis/ayar/log dosyalarını otomatik temizlemez.

## Test scriptleri

| Script | Açıklama |
| :--- | :--- |
| [testenv.sh](../scripts/testenv.sh) | veth çifti, network namespace ve iki kaynak IP oluşturur/siler |
| [demo.sh](../scripts/demo.sh) | Kaynak IP, bileşik kural, port aralığı, hız sınırı ve sayaç senaryoları |
| [bench.sh](../scripts/bench.sh) | Sanal test ağında paket/saniye sayacı |
| [compare.sh](../scripts/compare.sh) | Netfilter ve XDP için önceki karşılaştırma düzeneği |

> [!CAUTION]
> Scriptler sabit test adları ve pin yolları kullanır. `demo.sh` bu test ortamını ve XDPFW pin'lerini temizler. `compare.sh` host'un INPUT iptables zincirini **tamamen temizler**; yalnızca boş, gerektiğinde imha edilebilir ve yetkili test VM'sinde inceleyin. Üretim ağında veya başka işlerin bulunduğu sistemde çalıştırmayın. Demo çıktıları otomatik PASS/FAIL test paketi değildir.

## Sorun giderme

- Derleme sırasında BTF yoksa kernel BTF ve bpftool desteğini kontrol edin.
- `sudo bpftool net show` ile bağlı XDP programlarını gözden geçirin.
- `sudo bpftool prog show` ve `sudo bpftool map show` ile kernel nesnelerini inceleyin.
- `sudo env XDPFW_DEBUG=1 ./xdpfw load veth0` yalnızca ayrılmış test arayüzünde verifier ayrıntıları için kullanılabilir.
- Beklenmeyen filtreleme durumunda önce test arayüzünden XDPFW'yi ayırın; pin'leri elle temizlemeden önce başka örneğin kullanmadığını doğrulayın.
