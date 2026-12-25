# Doğrulama planı / Validation plan

[← Dokümantasyon](README.md) · [Kullanım](kullanim.md) · [Ölçümler](olcum.md)

Bu belge gelecekteki testler için beklenen davranışı tanımlar. Aşağıdaki senaryoların tamamının geçtiğine dair yeni bir test sonucu değildir. Önceki ölçümler için [performans raporuna](olcum.md) bakın.

## Önizleme aracı

Python 3 ile `python3 -m unittest discover -s tests` çalıştırın. Önizleme oluşturduktan sonra tarayıcıda altı sayaç kartının, güncellenen grafiğin, kaynak/kural tablolarının ve sentetik olayların göründüğünü kontrol edin. Örnek veri etiketi görünür kalmalıdır. Bu işlem gerçek firewall testi değildir.

## Linux laboratuvarı

> [!WARNING]
> Yalnızca yetkili, izole ve imha edilebilir bir VM kullanın. Var olan XDP programlarını ve map pin yolunu önceden kontrol edin. Whitelist, reload ve karşılaştırma scriptleri bağlantı kaybına neden olabilir; üretim sisteminde çalıştırmayın.

[İzole ortamı ve geri alma adımlarını](kullanim.md) inceledikten sonra her senaryoyu ayrı, bilinen başlangıç politikasıyla yürütün.

| Senaryo | Beklenen davranış | Kanıt |
| :--- | :--- | :--- |
| Derleme ve yükleme | BPF nesnesi/skeleton/binary oluşur; test veth arayüzüne bağlanır | Derleme ve verifier çıktısı |
| Blacklist kaynak | Eşleşen IPv4 kaynak düşer, eşleşmeyen diğer kurallara ilerler | PASS/DROP sayaçları ve kural hit |
| Hedef / port / aralık | Eşleşen ilgili IPv4 trafik düşer | İlgili drop nedeni sayacı |
| Bileşik kural | Kaynak IP + protokol + hedef port birlikte değerlendirilir | Olumlu ve olumsuz eşleşme |
| Hız sınırı | Limit üstü paketlerin bir bölümü düşer | Gönderim/sayaç kayıtları; eşzamanlılık sınırları |
| Whitelist | Listede bulunan IPv4 geçer, bulunmayan IPv4 düşer | Mod ve sayaç karşılaştırması |
| IPv4 dışı trafik | ARP/IPv6 filtre tarafından düşürülmez | Kontrollü test ve paket alımı |
| Panel / SSE | Sayaç güncellemesi, canlı olay; yalnızca loopback | JSON ve olay örnekleri |
| Geri alma | Test arayüzünden program ayrılır; test namespace kaldırılır | `bpftool net show`, ortam kontrolü |

## Sonuç şablonu

```text
Commit SHA:
Kernel / dağıtım:
clang / libbpf sürümleri:
VM / vCPU:
Test arayüzü:
Senaryo:
Beklenen:
Gözlenen:
Durum: PASS / FAIL / NOT RUN
Sınırlamalar:
```

Gerçek kaynak IP, kullanıcı adı, kurum içi sistem adı veya erişim bilgisini rapora koymayın. Performans testlerinde ortalama yanında tekrar sayısı, ham sonuçlar ve ortam koşulları bulunmalıdır.
