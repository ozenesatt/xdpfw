# Performans Ölçümleri

[← Ana sayfa](../README.md) · [Mimari](mimari.md)

> Önceden kaydedilmiş laboratuvar sonuçlarıdır; bu dokümantasyon güncellemesinde yeniden ölçüm yapılmamıştır. Ham sonuçlar değiştirilmemiştir.

## Ortam
- Kali Linux, kernel 7.0.12+kali-amd64
- VirtualBox VM, 4 vCPU
- Arayüz: veth çifti (sanal), izole network namespace
- Yük üreteci: hping3 --flood --udp -p 9999
- Ölçüm: XDP stats map'indeki STAT_TOTAL farkı / süre
- Her yapılandırma için 10 saniyelik 3 tekrar

## Sonuçlar (paket/saniye)

| Yapılandırma | Ölçüm 1 | Ölçüm 2 | Ölçüm 3 | Ortalama |
|---|---|---|---|---|
| Native XDP, XDP_PASS | 286.729 | 288.624 | 291.751 | 289.035 |
| Native XDP, XDP_DROP | 450.967 | 468.833 | 444.030 | 454.610 |
| Generic XDP, XDP_PASS | 331.963 | — | — | 331.963 |

## Bulgular

**1. DROP, PASS'ten %57 hızlı (454.610 vs 289.035 pps)**

XDP_PASS durumunda paket kernel ağ yığınına devam eder: sk_buff yapısı
ayrılır, protokol katmanları işlenir, soket aranır, dinleyen bulunamadığı
için ICMP port unreachable üretilir. XDP_DROP'ta bu maliyetlerin hiçbiri
ödenmez; paket sürücü seviyesinde sonlanır.

Bu, XDP'nin DDoS savunmasında tercih edilme sebebinin doğrudan ölçümü:
saldırı trafiği ne kadar erken sonlandırılırsa sistemin geri kalanı o
kadar az etkilenir.

**2. Ölçüm tekrarlanabilir**

Native PASS ölçümlerinde sapma %2'nin altında (286.729–291.751).
Bu üç tekrarın kendi içindeki yakınlığı gösterir; fiziksel donanım genellemesi veya bağımsız doğrulama değildir.

**3. Generic mod native'den hızlı çıktı (veth üzerinde)**

Beklenenin tersi bir sonuç. Sebebi test ortamı: veth fiziksel bir NIC
değil, native XDP bu arayüzde NAPI yolundan ek maliyet çıkarıyor.
Fiziksel NIC üzerinde native modun avantajlı olması beklenebilir, ancak burada ölçülmemiştir.

## Ölçümün sınırları

- Sanal arayüz (veth) kullanıldı; fiziksel NIC sonuçları farklı olacaktır
- VirtualBox sanallaştırma katmanı araya girmektedir
- Mutlak değerler değil, aynı ortamdaki göreli karşılaştırma anlamlıdır
- Tek yönlü trafik ölçüldü (yalnızca ingress)

---

# Karşılaştırmalı Ölçüm (Gün 16)

## Yöntem

Aynı UDP paket seli (hping3 --flood, port 9999) dört farklı yapılandırmada
çalıştırıldı. Metrik: /proc/stat'tan okunan system+irq+softirq jiffy
değerinin milyon paket başına düşen miktarı. Düşük değer = paket başına
daha az CPU = daha verimli.

Her yapılandırma 10 saniye, 3 tekrar.

## Sonuçlar (jiffy / milyon paket)

| Yapılandırma | Tur 1 | Tur 2 | Tur 3 | Ortalama |
|---|---|---|---|---|
| 1. Filtresiz (kernel'e kadar) | 243 | 250 | 258 | 250 |
| 2. iptables DROP | 200 | 178 | 202 | 193 |
| 3. nftables drop | 177 | 193 | 179 | 183 |
| 4. XDP DROP | 155 | 187 | 162 | 168 |

## Bulgular

**1. Filtreleme yapmamak en pahalısı (%33 fark)**

Filtresiz durumda paket UDP soket tablosuna kadar ilerler, dinleyen
bulunamadığı için ICMP port unreachable üretilir. XDP'de paket sürücü
seviyesinde sonlandığı için bu maliyetlerin hiçbiri ödenmez.

**2. Ortalama sıralama: XDP < nftables < iptables < filtresiz**

Ortalamalar bu sırayı gösterse de ikinci tekrarda iptables (178), XDP (187)
ve nftables (193) sırası farklıdır. Bu nedenle tek tek tüm turların aynı
sırayı verdiği iddia edilemez. XDP paketleri erken sonlandırabilir; gözlenen
farkların büyüklüğü bu sanal laboratuvarda kesinleştirilemez.

**3. Farkların büyüklüğü bu ortamda kesinleştirilemez**

Filtreleme yaklaşımları arasındaki fark %13 civarında, ancak tur içi sapma
%10'a ulaşıyor. Ortalama sıralaması gözlemdir; evrensel bir üstünlük veya anlamlılık testi değildir.

## Ölçümün sınırları

- veth sanal arayüz kullanıldı; fiziksel NIC'te farklar belirginleşir
- Yük üreteci (hping3) ile alıcı aynı 4 çekirdekli VM'de çalışıyor;
  CPU maliyetinin ne kadarının gönderici tarafa ait olduğu ayrıştırılamıyor
- VirtualBox sanallaştırma katmanı araya girmektedir
- Sağlıklı bir karşılaştırma için ayrı fiziksel makineler ve gerçek NIC gerekir

Bu kısıtlar nedeniyle "XDP iptables'tan N kat hızlıdır" gibi bir iddia
bu ölçümlerle desteklenemez. Güvenilir olan bulgu, Gün 11'de aynı program
içinde ölçülen XDP_DROP vs XDP_PASS farkıdır (%57, sapma <%2).

---

# Kural Sayısının Etkisi (Gün 26)

Proje 26 gün boyunca 1 kural tipinden 7'ye çıktı. Her paket artık şu
kontrollerden geçiyor: kaynak IP (LPM trie), hız sınırı (LPM trie +
token bucket), hedef IP (LPM trie), bileşik kural (hash), port aralığı
(16 turluk döngü), hedef port (hash).

## Sonuçlar (paket/saniye)

| Yapılandırma | Ölçüm 1 | Ölçüm 2 | Ortalama |
|---|---|---|---|
| Kural yok | 268.874 | 276.901 | 272.888 |
| 8 kural yüklü, hiçbiri eşleşmiyor | 296.187 | 277.679 | 286.933 |
| İlk kuralda DROP | 414.985 | — | 414.985 |

## Bulgular

**1. Sekiz eşleşmeyen kuralın etkisi bu deneyde belirginleşmedi**

8 kural yüklüyken ve hiçbiri gelen trafiğe uymazken — yani her paket
tüm kontrollerden geçip XDP_PASS alırken — ölçülen değer kuralsız
duruma göre farklılık göstermedi (%5 fark, tur içi sapma %6).

BPF map aramaları düşük maliyetli: hash O(1), LPM trie IPv4 için en
fazla 32 adım, port aralığı döngüsü derleme zamanında açılmış 16 tur.

**2. DROP avantajı korunuyor (%52)**

İlk kuralda düşürülen paket 414.985 pps ile işlendi. Gün 11'deki
ölçümle (%57) tutarlı.

**3. Gün 11 ile Gün 26 PASS ölçümleri arasında yaklaşık %6 fark**

Gün 11 (tek kural kontrolü): 289.035 pps
Gün 26 (yedi kural kontrolü + ring buffer + top talkers): 272.888 pps

Aradaki %6 fark ölçüm gürültüsü mertebesinde.

## Ölçüm metodolojisi notu

İlk denemede "kurallı" ölçüm "kuralsız"dan yüksek çıktı. Sebep:
kural dosyasındaki 10.10.0.2/32 kuralı yük üretecinin kaynak adresiyle
eşleşiyordu, yani paketler ilk kuralda düşüyordu — "kurallı PASS" değil
"DROP" ölçülmüştü. Kurallar yük üretecinin adresine dokunmayacak
şekilde seçilerek ölçüm tekrarlandı.

