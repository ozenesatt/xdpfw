# XDPFW · Dokümantasyon

[← Proje](../README.md) · [English overview](../README.en.md)

<img src="assets/cover.svg" alt="XDPFW" width="100%">

## Neredeyim, nereden başlamalıyım?

| Hedef | Kaynak | İçerik |
| :--- | :--- | :--- |
| Projeyi tanımak | [Ana sayfa](../README.md) | Özellikler, görseller ve ölçüm özeti |
| Arayüzü incelemek | [Panel ve API](panel.md) | Çevrimdışı önizleme, JSON, SSE |
| Derlemek ve denemek | [Kullanım](kullanim.md) | CLI, test VM, kurallar, geri alma |
| C/eBPF kodunu anlamak | [Mimari](mimari.md) | Paket akışı, map'ler ve sınırlar |
| Sonuçları değerlendirmek | [Performans](olcum.md) | Kayıtlı deneyler ve metodoloji |
| Yeni test yapmak | [Doğrulama planı](test.md) | Beklenen davranış ve rapor şablonu |
| Geliştirme geçmişini okumak | [Günlük](gunluk.md) | Teknik değişiklikler |
| Katkıda bulunmak | [Katkı rehberi](../CONTRIBUTING.md) | Test ve inceleme beklentileri |
| Güvenli kullanım | [Güvenlik](../SECURITY.md) | Riskler ve sorumlu bildirim |

## Kaynak rehberi

- [Kernel / eBPF](../src/xdpfw.bpf.c) — paket ayrıştırma ve filtreleme.
- [CLI](../src/xdpfw.c) — map erişimi, kurallar, yükleme ve izleme.
- [Web paneli](../src/panel.html) ve [HTTP sunucusu](../src/serve.c) — salt okunur gözlem.
- [Çevrimdışı önizleme aracı](../scripts/preview_panel.py) — root gerektirmeyen örnek arayüz.
- [Test araçları](../scripts/) — yalnızca izole ve yetkili Linux VM için.

XDPFW bir laboratuvar prototipidir. Performans verileri önceki test ortamına aittir; çevrimdışı panelin sentetik sayaçları ile karıştırılmamalıdır.
