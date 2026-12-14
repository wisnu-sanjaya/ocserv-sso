# ocserv-sso

VPN **OpenConnect (ocserv)** dengan login **Google** lewat **Keycloak (SAML)**, lengkap dengan GUI admin berbahasa Indonesia. Hanya email yang didaftarkan admin yang bisa masuk. Semua setup lewat wizard di browser, tanpa edit file konfigurasi.

## Isi paket

| Komponen | Fungsi |
|---|---|
| **ocserv** (fork `wisnu-sanjaya/ocserv-vpn`, `--enable-saml-auth`) | Server VPN, kompatibel Cisco Secure Client dan OpenConnect |
| **Keycloak 26 + PostgreSQL 16** | Broker SAML ke Google, daftar user, sesi SSO |
| **vpn-admin** (Flask + gunicorn) | GUI admin: wizard, user, group, sesi, log, blacklist |
| **NPM** (milikmu sendiri, terpisah) | HTTPS untuk domain GUI dan domain SSO |

## Fitur

- **Dashboard**: status VPN dan SSO (up/down, lama aktif), jumlah dan daftar sesi aktif, tombol Putuskan.
- **Mode Tunnel**: Full Tunnel atau Split Tunnel (hanya subnet terdaftar), daftar pengecualian IP (`no-route`), perubahan langsung diterapkan.
- **Users**: tambah user (nama, Gmail, group, masa berlaku), batas **sesi bersamaan per user** (default 1), nonaktifkan atau hapus, **OTP Authenticator** opsional tiap login, Reset OTP.
- **Group dan ACL**: group menentukan subnet yang boleh diakses; firewall di container menolak tujuan lain.
- **Admin GUI banyak user**: peran Admin dan Viewer, log aktivitas admin.
- **Blacklist IP**: IP atau CIDR diblokir di dalam container ocserv, sesi aktif langsung diputus.
- **Log**: riwayat login (IP publik, IP VPN, perangkat, trafik), Top 10 user berdasarkan lama terhubung, filter tanggal.
- **Pengaturan**: DNS, subnet klien, auto-login ulang, ganti port VPN, backup dan pulihkan, zona waktu, tema dan warna.
- Sertifikat self-signed atau dari NPM (Let's Encrypt, diperbarui otomatis).

## Persiapan

- Server Linux dengan akses root. Docker dipasang otomatis bila belum ada.
- Dua domain yang mengarah ke NPM: satu untuk **SSO** (contoh `sso.domainkamu.com`) dan satu untuk **GUI** (contoh `vpnadmin.domainkamu.com`). Satu host untuk **VPN** (contoh `vpn.domainkamu.com`) yang mengarah langsung ke server.
- Akun Google untuk membuat OAuth Client ID (gratis, lihat bagian Google di bawah).
- Port VPN (default **10433 TCP dan UDP**) dibuka di firewall dan NAT ke server.

## Install

**Cara cepat (image jadi dari Docker Hub, tanpa build):**

```bash
git clone https://github.com/wisnu-sanjaya/ocserv-sso.git
cd ocserv-sso
sudo REGISTRY=wisnusanjaya ./install.sh
```

**Build sendiri dari kode** (beberapa menit karena ocserv dikompilasi):

```bash
sudo ./install.sh
```

Opsi tambahan: `NPM_IP=192.168.x.x` (ufw hanya membuka port 18080 dan 8444 untuk IP NPM), `TAG=2.11.4` (versi image tertentu), `INSTALL_DIR=/opt/docker/ocserv-sso`.

Tanpa pertanyaan. Skrip menyalin paket ke `/opt/docker/ocserv-sso`, membuat semua password acak di `.env`, lalu menjalankan Keycloak, Postgres, dan GUI. Di akhir dicetak alamat wizard dan **token setup**. Token dibaca ulang dengan `grep SETUP_TOKEN /opt/docker/ocserv-sso/.env`.

## NPM (HTTPS)

Buat dua Proxy Host (**Websockets Support On**, SSL Let's Encrypt, Force SSL):

| Domain | Forward ke |
|---|---|
| `sso.domainkamu.com` | `http://IP-SERVER:18080` |
| `vpnadmin.domainkamu.com` | `http://IP-SERVER:8444` |

Domain SSO wajib berupa domain (Google menolak redirect ke IP). Batasi akses port 18080 dan 8444 dengan firewall ke IP NPM.

## Google OAuth Client ID

1. Buka [console.cloud.google.com](https://console.cloud.google.com), buat project.
2. **Google Auth Platform**: isi Branding (nama app, email support, Authorized domain = domain SSO), User type **External**.
3. **Clients**: Create client, tipe **Web application**, Authorized redirect URI
   `https://DOMAIN-SSO/realms/vpn/broker/google/endpoint` (wizard menampilkan nilai yang tepat).
4. Salin Client ID dan Client secret ke wizard.

Mode **Testing**: hanya akun di **Audience, Test users** yang bisa login (maksimal 100), jadi tiap user baru didaftarkan juga di sana. Setelah **Publish app** (Audience), cukup mendaftarkan user di GUI. Scope yang dipakai hanya `openid email profile`. Panduan bergambar ada di halaman Setup GUI.

## Wizard (browser)

Buka `https://vpnadmin.domainkamu.com` (atau `http://IP-SERVER:8444` dari LAN):

1. Masukkan token setup dan buat password admin.
2. Isi domain SSO, host VPN, port VPN, Google Client ID dan Secret, email user awal, serta sertifikat (opsional).
3. Klik **Jalankan setup**. Realm, login Google, klien SAML, user, dan container ocserv dibuat otomatis. Aman diulang.

Klien VPN: OpenConnect atau Cisco Secure Client ke `host-vpn:10433`, login lewat Google.

## Update

```bash
cd /opt/docker/ocserv-sso
tar czf ../ocserv-sso-backup-$(date +%F-%H%M).tgz vpn-admin-data ocserv-config .env
git pull            # atau ganti file dari zip
./update.sh
```

- Jika `.env` berisi `VPN_ADMIN_IMAGE` dan `OCSERV_IMAGE` (mode Docker Hub), `update.sh` menarik image dari registry.
- Jika tidak, `update.sh` build lokal dari kode di folder ini.
- Data (user, setelan, sertifikat) tidak berubah. Container ocserv dibuat ulang, sesi VPN aktif putus sebentar.

**Publikasi image sendiri** (pemelihara): `docker login`, lalu `./push.sh NAMA_DOCKERHUB`. Hasilnya `NAMA_DOCKERHUB/ocserv-sso-admin` dan `NAMA_DOCKERHUB/ocserv-sso-ocserv` dengan tag versi dan `latest`.

## Port

| Port | Fungsi |
|---|---|
| 10433 TCP+UDP | VPN (bisa diubah di Pengaturan) |
| 8444 | GUI admin (lewat NPM) |
| 18080 | Keycloak / SSO (lewat NPM) |

## Login ulang dan OTP

- **Auto-login ulang** (Pengaturan, dalam detik): klien yang terputus lalu konek lagi dalam waktu itu langsung masuk. Isi `0` agar setiap putus wajib login lagi. Tombol Putuskan dari admin selalu membatalkan sesi.
- Google **tidak mendukung** `prompt=login`, jadi password Google tidak bisa dipaksa. App memakai `prompt=select_account` (layar Pilih akun tiap login). Sesi SSO Keycloak dibuat singkat (1 menit).
- Untuk kode tambahan tiap login, aktifkan **OTP Authenticator** di Users (Google Authenticator, scan QR sekali). Bila ada masalah, matikan dari kartu yang sama. Login GUI admin memakai password sendiri, jadi tidak ikut terkunci.

## Keamanan

- GUI memegang `/var/run/docker.sock` (setara root di host). Batasi domain GUI dengan Access List NPM atau IP allowlist.
- Rahasia hanya ada di `.env`, `vpn-admin-data/`, dan `ocserv-config/` (chmod 600, **diabaikan Git**). Jangan pernah di-commit.
- Image dan repo tidak berisi password, domain, atau kunci: semuanya dibuat saat install dan lewat wizard.
- Password Gmail tidak pernah dilihat Keycloak maupun ocserv.
- Email di luar daftar user ditolak dan tidak dibuatkan akun.

## Backup

Menu **Pengaturan** menyediakan unduh dan pulihkan setelan (JSON). Untuk backup penuh jalankan `./backup.sh` (dump database Keycloak) dan arsipkan `vpn-admin-data`, `ocserv-config`, dan `.env`.

## Masalah umum

| Gejala | Penyebab dan solusi |
|---|---|
| Login Google ditolak sebelum masuk Keycloak | Consent screen mode Testing: tambahkan email di **Audience, Test users**, atau Publish app |
| Klien menampilkan "Page not found" dari Keycloak | `hostname` ocserv harus `HOST:PORT` (template sudah benar), build ulang image |
| SAML gagal HTTP 401, log `lasso_query_sign ... rsa` | Kunci SAML harus RSA. Dipakai otomatis (`sp-cert.pem`), jalankan `update.sh` |
| Konek langsung masuk tanpa login | Auto-login ulang masih terisi, atau konek ulang kurang dari 1 menit dari login terakhir |
| Klien tidak bisa membuka IP publik server VPN | Mode Tunnel, **Kecualikan IP publik host VPN** |

Catatan teknis per versi ada di [`docs/riwayat-versi.md`](docs/riwayat-versi.md).

## Struktur repo

```
docker-compose.yml     Keycloak, Postgres, vpn-admin
install.sh             install pertama (mode build atau Docker Hub)
update.sh              update (build lokal atau pull)
push.sh                build dan push image ke Docker Hub
backup.sh              dump database Keycloak
vpn-admin/             GUI (Flask), template, kcsetup.py
ocserv-build/          Dockerfile ocserv, entrypoint, template konfigurasi, patch
docs/                  catatan per versi
```

## Lisensi

ocserv berlisensi GPL-2.0-or-later. Lisensi paket ini belum ditentukan oleh pemilik repo.
