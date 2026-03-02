# Vault — Şifre Yöneticisi

Şifrelerinizi MongoDB'de saklayan, tarayıcıda AES-GCM ile şifrelenen modern şifre yöneticisi.

## Özellikler

- **MongoDB** ile veri saklama (kullanıcılar ve şifreler)
- **Uçtan uca şifreleme**: Şifreler yalnızca sizin ana parolanızla türetilen anahtarla şifrelenir; sunucu düz metin görmez
- **Lucide ikonlar** (emoji yok)
- **Arama**: Site veya kullanıcı adına göre anlık filtreleme
- **Karanlık / aydınlık tema** (tercih kaydedilir)
- **Toast bildirimleri** ve yükleme göstergesi
- **Dışa aktarma**: Tüm şifreleri JSON olarak indirme
- **Şifre gücü göstergesi** ve güçlü şifre üretici

## Kurulum

### 1. Backend (API)

```bash
cd server
npm install
```

`.env` dosyası zaten MongoDB bağlantı bilginizi içeriyor. Değiştirmek isterseniz:

- `MONGODB_URI`: MongoDB connection string
- `JWT_SECRET`: Giriş token'ları için gizli anahtar
- `PORT`: API portu (varsayılan 3000)

Sunucuyu başlatın:

```bash
npm start
```

Geliştirme için otomatik yenileme:

```bash
npm run dev
```

### 2. Frontend

`index.html` dosyasını tarayıcıda açın veya bir yerel sunucu kullanın:

```bash
# Örnek: npx ile
npx serve .
```

API varsayılan olarak `http://localhost:3000` adresindedir. Farklı bir adres kullanıyorsanız `script.js` içindeki `API_BASE` değişkenini güncelleyin.

## Kullanım

1. **Giriş / Kayıt**: İlk açılışta "Giriş / Kayıt" ile hesap oluşturun veya giriş yapın.
2. **Yeni şifre**: "Yeni Şifre" ile site, kullanıcı adı ve şifre ekleyin. Şifreler cihazınızda şifrelenip MongoDB'ye gönderilir.
3. **Arama**: Üstteki arama kutusu ile kayıtları filtreleyin.
4. **Kopyala / Düzenle / Sil**: Her kayıt üzerindeki ikonlarla işlem yapın.
5. **Tema**: Header'daki "Tema" ile karanlık/aydınlık moda geçin.
6. **Dışa aktar**: Verilerinizi yedeklemek için JSON indirin.

## Teknolojiler

- **Frontend**: Vanilla JS, Web Crypto API (AES-GCM, PBKDF2), Lucide Icons
- **Backend**: Node.js, Express, MongoDB, JWT, bcrypt
