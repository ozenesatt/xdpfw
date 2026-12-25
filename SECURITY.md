# Güvenlik / Security

## Kullanım kapsamı

XDPFW, ağ güvenliği ve XDP/eBPF öğrenimi için bir laboratuvar prototipidir. Üretim kullanımı için güvenlik ve uyumluluk denetimi yapılmış bir ürün değildir.

- Root veya ağ yönetimi yetkileriyle çalışır; yalnızca kendi/yetkili test sisteminizde kullanın.
- Varsayılan web paneli loopback adresinde salt okunur çalışır. Kimlik doğrulama veya TLS olmadan ağ üzerinden yayımlamayın.
- Whitelist, kural reload ve pin alanı temizliği bağlantı kesintisi veya politika kaybına yol açabilir.
- Karşılaştırma scriptinin INPUT zincirini temizlediğini unutmayın. [Laboratuvar uyarıları](docs/kullanim.md#test-scriptleri) zorunlu olarak gözden geçirilmelidir.
- Log'lar kaynak IP ve trafik bilgisi içerebilir. Gerçek trafik verilerini veya gizli bilgileri herkese açık rapora eklemeyin.

## Güvenlik açığı bildirimi

Güvenlik açığı bulduğunuzda mümkünse GitHub'ın özel güvenlik raporlama kanalını kullanın (depo ayarlarında etkinse); aksi hâlde bakımcıyla uygun özel bir kanal üzerinden iletişime geçin. Herkese açık issue içerisinde canlı ağ verisi, erişim bilgisi veya zararlı istismar ayrıntısı yayımlamayın.

Rapor için: etkilenen bileşen ve kernel sürümü, beklenen/gerçek davranış, güvenli test ortamındaki yeniden üretim koşulları ve olası etki.

For English readers: XDPFW is an experimental lab prototype. Test only on systems you own or are authorized to use; do not expose the unauthenticated loopback UI remotely, or run the comparison script on a production firewall. Report sensitive findings privately.
