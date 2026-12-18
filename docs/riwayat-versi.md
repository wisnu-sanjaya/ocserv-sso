# Riwayat versi dan catatan teknis (arsip)

Catatan lama per versi. Panduan utama ada di README.md di root repo; beberapa nama menu di sini sudah berubah.

Tidak ada edit `.env`, tidak ada perintah Keycloak/ocserv. Terminal hanya untuk satu perintah install.

## 1. Install (sekali)

Upload `ocserv-sso.zip` ke `/opt/docker` di server (dari Windows PowerShell: `scp "C:\Users\user\Downloads\ocserv-sso.zip" root@IP-SERVER:/opt/docker/`), lalu di server sebagai root (jika bukan root, tambahkan `sudo`):

```bash
cd /opt/docker
ls ocserv-sso.zip
unzip ocserv-sso.zip
cd ocserv-sso
chmod +x install.sh backup.sh
./install.sh
```

Jika `unzip: command not found`: `apt install -y unzip`.

Tanpa pertanyaan. Skrip memasang Docker (jika belum ada), menyalin ke `/opt/docker/ocserv-sso`, membuat semua password acak di `.env`, lalu menjalankan Keycloak, Postgres dan GUI. Di akhir dicetak alamat wizard dan **token setup**.

Opsional: `sudo NPM_IP=192.168.x.x ./install.sh` agar ufw hanya membuka port 18080/8444 untuk NPM.

## 2. NPM (HTTPS, di NPM terpisah milikmu)

Buat dua Proxy Host (**Websockets Support wajib On**, SSL Let's Encrypt, Force SSL):

| Domain | Forward ke |
|---|---|
| sso.domainkamu.com | http://IP-SERVER:18080 |
| vpnadmin.domainkamu.com | http://IP-SERVER:8444 |

Header Host/X-Forwarded-* dikirim NPM secara otomatis. Domain SSO wajib (Google menolak redirect ke IP).

## 3. Wizard di browser

Buka `https://vpnadmin.domainkamu.com` (atau `http://IP-SERVER:8444` di LAN):

1. Masukkan token setup dan buat password admin GUI (min 8 karakter). Token setup = kode acak sekali pakai dari `install.sh` yang membuktikan kamu pemilik server, supaya orang lain tidak bisa mengambil alih GUI. Lihat lagi: `grep SETUP_TOKEN /opt/docker/ocserv-sso/.env`. Setelah password dibuat, halaman setup tertutup.
2. Isi data: domain SSO, host VPN, port VPN, Google Client ID/Secret, email user awal, sertifikat (opsional).
   Halaman ini menampilkan Redirect URI yang harus dimasukkan di Google Cloud Console.
3. Tekan **Jalankan setup** (biarkan kotak "build ulang image ocserv" tidak dicentang; centang hanya untuk membuild ulang image yang sudah ada). Otomatis: realm, login Google, klien SAML, akun API, user, metadata IdP, sertifikat, build image ocserv dari Dockerfile milikmu (beberapa menit), lalu jalankan container. Aman diulang.

Di halaman Setup ada tombol **Panduan Google Cloud Console (PDF)** (file `vpn-admin/docs/panduan-google-cloud.pdf`). Ringkasnya: APIs and Services, OAuth consent screen (mode Testing, tambahkan email ke Test users), Credentials, OAuth client ID tipe Web application, Authorized redirect URI sesuai yang ditampilkan wizard.

## 4. Pakai

- Klien: OpenConnect / Cisco Secure Client ke `host-vpn:10433`, login lewat Google.
- Hanya email yang terdaftar di menu User yang bisa masuk. Email Google lain ditolak dan tidak dibuatkan akun.
- Password Gmail tidak pernah dilihat Keycloak maupun ocserv. Ganti password Gmail tidak berpengaruh ke VPN.
- Menu GUI: Mode Tunnel (tambah/hapus route, mode full/split, Terapkan), Setelan (DNS, subnet klien), User (tambah/nonaktifkan/hapus), Sesi (putus sesi), Backup, Setup.
- Terapkan membuat ulang container ocserv, user aktif perlu konek ulang.

## 5. Catatan penting

- Sertifikat self-signed memunculkan peringatan di klien. Untuk sertifikat resmi, tempel cert (fullchain) dan key di wizard lalu jalankan setup lagi.
- Port VPN (default 10433 TCP+UDP) harus dibuka/di-forward di firewall/NAT ke server.
- GUI memegang `docker.sock` (setara root di host). Batasi domain GUI (Access List NPM atau IP allowlist).
- Rahasia ada di `/opt/docker/ocserv-sso/.env` (chmod 600). Jalankan `./backup.sh` sebelum upgrade.
- Keycloak admin console: `https://sso.domainkamu.com/admin/`, user `admin`, password `KC_ADMIN_PASSWORD` di `.env`.
- Uninstall wg-easy lama: `cd /opt/docker/wg-easy && docker compose down -v` (hapus foldernya jika sudah tidak dipakai).

## 6. Sertifikat Let's Encrypt dari NPM (opsional)

Terbitkan sertifikat untuk domain VPN di NPM (SSL Certificates, Add, Let's Encrypt). Di wizard, pilih sertifikat itu di kolom "Ambil dari NPM". Wizard menyalin sertifikat dan key, lalu aplikasi memeriksa tiap 6 jam: jika NPM memperbarui sertifikat, salinan diganti otomatis dan ocserv di-restart. Folder NPM dibaca read-only dari `NPM_LE_DIR` di `.env` (default `/opt/docker/npm/letsencrypt`). Kolom ini kosong = self-signed.

Cara manual (NPM di server lain): salin `fullchain.pem` dan `privkey.pem` ke `ocserv-config/certs/server-cert.pem` dan `server-key.pem`, kosongkan kolom sertifikat di wizard, dan restart `ocserv-saml` saat sertifikat diperbarui.

## 7. Google Client ID dan Secret

Wajib diisi. Buat di console.cloud.google.com: project baru, OAuth consent screen (External, mode Testing, tambahkan email user ke Test users), lalu Credentials, OAuth client ID, Web application, Authorized redirect URI `https://DOMAIN-SSO/realms/vpn/broker/google/endpoint`. Salin Client ID dan Client secret ke wizard.

## 8. Sesi, riwayat login, dan masa berlaku user

- Menu **Sesi**: 15 baris per halaman untuk sesi aktif dan riwayat, dengan pilihan halaman. Sesi aktif (user, IP, waktu konek, durasi, RX/TX, perangkat) dengan tombol Putuskan, dan riwayat 100 sesi terakhir. Riwayat dicatat tiap 15 detik, jadi sesi yang lebih singkat bisa tidak tercatat.
- Menu **User**: kolom "Berlaku sampai" per user (kosong = tanpa batas). Setelah lewat, user otomatis dinonaktifkan di Keycloak dan sesinya diputus. Memperpanjang tanggal mengaktifkan user lagi.
- Data masa berlaku dan riwayat ada di `vpn-admin-data/` (ikut `backup.sh`).
- Belum teruji di server asli: setelah sesi diputus, pastikan klien tidak bisa tersambung lagi lewat cookie lama (uji dengan user dummy yang masa berlakunya 2 menit).

## 9. Klien menampilkan "Page not found" dari Keycloak saat login

Penyebab: ocserv membuat alamat login SAML dari `hostname` tanpa port, sehingga klien dikirim ke port 443 (NPM), bukan ke port VPN. Template sekarang memakai `hostname = HOST:PORT`. Setelah memperbarui file, buka menu Setup, centang "build ulang image ocserv", lalu Jalankan setup (build cepat karena layer kompilasi di-cache).

## 10. Ubah port VPN dari GUI

Menu **Setelan**, kartu **Change Port VPN**: isi port baru lalu Ubah port. Klien SAML di Keycloak dibuat ulang untuk port baru (yang lama dihapus), container ocserv dibuat ulang, dan config dibuat ulang dari template oleh entrypoint, jadi image tidak perlu dibuild ulang. Jika port gagal dipakai, otomatis kembali ke port lama. Setelahnya buka port baru TCP+UDP di firewall/NAT dan ubah alamat di klien VPN. Port 22, 80, 443, 8444, 18080 dicadangkan.

## 11. Login SAML gagal (HTTP 401) setelah memakai sertifikat NPM

Log ocserv: `lasso_query_sign: assertion failed: (rsa)`. Penyebab: lasso (SAML) hanya bisa memakai kunci RSA, sedangkan sertifikat Let's Encrypt dari NPM bisa berkunci ECDSA. Sekarang SAML memakai pasangan kunci RSA sendiri (`ocserv-config/certs/sp-cert.pem` dan `sp-key.pem`, dibuat otomatis), terpisah dari sertifikat TLS. Setelah memperbarui file, centang "build ulang image ocserv" lalu Jalankan setup. Cek jenis kunci TLS dengan: `openssl pkey -in ocserv-config/certs/server-key.pem -noout -text | head -1`.

## 12. Menyimpan paket ini di Git

Aman di-commit: semua file di paket ini (tidak ada rahasia, domain, atau password; semuanya dibuat saat install dan lewat wizard). `.gitignore` sudah menyingkirkan yang berisi rahasia: `.env`, `pgdata/`, `vpn-admin-data/`, `ocserv-config/`, dan file kunci. Jangan hapus aturan itu dan jangan commit folder tersebut: `vpn-admin-data/` berisi secret Google dan hash password admin, `ocserv-config/` berisi kunci privat. Jika repo dibuat publik, cek `git status` sebelum commit pertama. Install baru dari git: `git clone ... /opt/docker/ocserv-sso && cd /opt/docker/ocserv-sso && chmod +x install.sh backup.sh && ./install.sh`.

## 13. Trafik, perangkat, Blacklist IP, Top 10

Update ini hanya mengubah kode vpn-admin, jadi cukup:

```bash
cd /opt/docker/ocserv-sso
unzip -o ocserv-sso.zip -x .env
docker compose up -d --build vpn-admin
```

(Tidak perlu build ulang image ocserv.)

- **Sesi**: trafik dalam B/KB/MB/GB, kecepatan dalam kbps/Mbps/Gbps (dihitung dari selisih dua pembacaan tiap 15 detik, jadi baru muncul setelah sesi terbaca dua kali). ↑ = upload klien, ↓ = download klien.
- **Perangkat** diambil dari hostname laptop yang dikirim klien ke ocserv, dan **IP VPN** adalah IP dari pool VPN (192.168.248.0/24). IP LAN asli laptop tidak dikirim klien, jadi tidak bisa ditampilkan. Jika kolom kosong, klien belum mengirim hostname; cek dengan `docker exec ocserv-saml occtl -j show users`.
- **Blacklist IP**: menu Blacklist IP atau tombol "Blokir IP" di tabel Sesi. IP/CIDR (IPv4, minimal /8) di-DROP lewat chain `VPNBL` di dalam container ocserv, sesi aktif langsung diputus. Disimpan di `vpn-admin-data/blacklist.json` dan diterapkan ulang otomatis bila container dibuat ulang. Jangan blokir IP sendiri.
- **Top 10** user berdasarkan lama terhubung (hari ini / 7 / 30 hari / semua), dihitung sejak update ini aktif. Zona waktu harian default WIB; ubah dengan env `TZ_OFFSET_HOURS`.

Zona waktu, format tanggal (13/12/2026, 13 Des 2026, 2026-12-13) dan format jam (default 24 jam) diatur di menu **Setelan**; default WIB. Menu Port VPN sudah dipindah ke Setelan sebagai "Change Port VPN".

Halaman **Mode Tunnel** menampilkan mode yang sedang aktif di ocserv (Full/Split beserta route-nya), terpisah dari pilihan yang belum diterapkan. Koneksi tanpa user (`(none)`) tidak ditampilkan di Sesi dan otomatis diputus bila menggantung lebih dari 2 menit (jeda agar login SAML yang sedang berjalan tidak terputus).

**Auto-login ulang**: di Setelan, kolom "Auto-login ulang (detik)" (default 300). Klien yang terputus lalu konek lagi dalam waktu itu langsung masuk tanpa login. Perlu Terapkan (restart ocserv). Perilaku: user yang disconnect sendiri atau koneksinya drop bisa konek lagi tanpa login selama waktu itu. Tombol **Putuskan** (admin) membatalkan cookie, jadi user wajib login Google lagi. Ini memakai patch kecil di source ocserv (`ocserv-build/patch-cookie.py`, dijalankan saat build image) dan `persistent-cookies = true`; **perlu build ulang image ocserv** (centang "build ulang image ocserv" di Setup > Jalankan). User yang kedaluwarsa otomatis diputus lagi tiap 15 detik.

**Kecualikan dari VPN** (menu Mode Tunnel): daftar IP/jaringan yang tidak lewat terowongan (`no-route` di ocserv), berlaku di Full dan Split. Tombol "Kecualikan IP publik host VPN" menambah IP dari host VPN otomatis, supaya klien bisa mengakses IP publik server sendiri saat VPN aktif. Perlu **build ulang image ocserv** sekali (entrypoint berubah) lalu Terapkan.

Ikon gear di samping "VPN Admin" (di HP: pojok kanan atas): ganti tema (Otomatis/Terang/Gelap, tersimpan di browser) dan About.

## 14. Admin GUI banyak user, Group dan ACL

- **Admin** (menu Admin): tambah admin dengan peran Admin atau Viewer. Viewer hanya melihat Sesi dan Top 10. Akun `admin` memakai password dari Setup. Login memakai kolom username (kosong = admin). Ganti password sendiri lewat ikon gear > Akun. Aktivitas admin dicatat di halaman Admin.
- **Group** (menu Group): buat group, pilih route yang diizinkan (dari daftar Mode Tunnel), lalu masukkan user ke group. Anggota hanya menerima route group-nya (file `ocserv-config/config-per-user/<email>`) dan firewall di container ocserv menolak tujuan lain (`ocserv-config/acl/<email>`, dipasang oleh `vpn-acl.sh` saat konek dan dilepas saat putus). Group tanpa route berarti tidak ada akses. User tanpa group memakai Mode Tunnel. Mengubah group memutus sesi user terkait.
- Perlu **build ulang image ocserv** (ada `vpn-acl.sh`, connect-script, dan `config-per-user`), lalu Terapkan.
- Uji: user dengan group NOC (route 10.1.0.0/24) konek, lalu `docker exec ocserv-saml iptables -S FORWARD` harus menampilkan aturan `VPNACL_<ip>` untuk IP VPN user itu.

## 15. Menu Log, Backup di Setelan, update.sh

- Menu **Sesi** diganti **Log**: sesi aktif, Top 10, dan Riwayat login. Filter tanggal untuk Top 10 dan Riwayat: Hari ini, Kemarin, 7 hari, 30 hari, 1 tahun, Semua, atau Custom (Dari dan Sampai). Hari dihitung menurut zona waktu di Setelan.
- **Backup** dipindah ke menu Setelan (kartu "Backup setelan"), bersama "Change Port VPN" dan zona waktu.
- Di Mode Tunnel: "Tambah split route" dan "Daftar split tunnel".
- **Update langsung dari terminal** (build vpn-admin dan image ocserv, lalu buat ulang container ocserv):

```bash
cd /opt/docker/ocserv-sso
unzip -o ocserv-sso.zip -x .env
chmod +x update.sh && ./update.sh
```

Favicon (ikon perisai biru, juga di `/favicon.svg`) dan halaman login dengan latar gradasi dan pola jaringan (terang dan gelap mengikuti tema).

## 16. Cek versi

Versi aplikasi tampil di login (bawah kartu), di sidebar bawah, dan di ikon gear > About (versi, waktu build GUI, waktu build image ocserv, dan peringatan jika container ocserv belum memakai image terbaru). Dari terminal:

```bash
docker compose exec vpn-admin sh -c 'grep "^APP_VERSION" /app/app.py; cat /app/BUILD_TIME'
docker images ocserv-saml:local --format '{{.CreatedAt}}'
```
Jika versi tidak berubah setelah update: pastikan `unzip -o ocserv-sso.zip -x .env` dijalankan di folder yang sama dengan docker-compose.yml, lalu `./update.sh`, dan tekan Ctrl+F5 di browser.

## 17. Menu baru (v2.3.0)

- **Session** (paling atas): sesi VPN aktif, tombol Putuskan dan Blokir IP.
- **Log**: Riwayat login (filter tanggal) lalu Top 10 di paling bawah.
- **Users**: tab User dan tab Group dalam satu menu.
- **Simpan = terapkan otomatis**: perubahan di Mode Tunnel (mode, split route, pengecualian), Setelan, dan Pulihkan backup langsung diterapkan (ocserv di-restart, user terhubung ulang otomatis lewat auto-login). Jika gagal diterapkan, perubahan tetap tersimpan dan muncul tombol Terapkan manual.
- Ukuran tombol dan kolom isian diseragamkan; menu bawah di HP muat satu baris.

## 18. Group (v2.3.1)

- Group tanpa route yang dicentang = anggota otomatis bisa semua split route di Mode Tunnel (termasuk yang ditambah nanti).
- Daftar "Kecualikan dari VPN" (pengecualian IP) di Mode Tunnel berlaku juga untuk anggota group.

## 19. Akun, warna, login (v2.4.0)

- Kiri bawah: nama akun (klik untuk menu **Ganti password** dan **Keluar**). Versi hanya tampil di gear > About dan halaman login.
- Gear > **Warna**: Standar, Laut, Hutan, Langit, Samudra (tersimpan di browser, jalan di mode Terang dan Gelap).
- Login: **username wajib diisi** (akun bawaan: `admin`). Latar login bertema teknologi (grid, sirkuit, node).

- v2.4.1: kartu login di tengah layar (desktop, tablet, HP) dan responsif.
- v2.4.2: halaman login tanpa teks versi/build dan tanpa subjudul (versi tetap ada di gear > About).
- v2.4.3: warna bawaan Laut; About dan menu akun diringkas; teks Mode Tunnel split: "Hanya N daftar route yang lewat VPN".
- v2.4.4: halaman Ganti password tanpa baris "Login sebagai".

## 20. Paksa login ulang dan log lebih lengkap (v2.5.0)

- Log > Riwayat login sekarang punya kolom **IP publik, IP VPN, dan Perangkat** (nama + aplikasi klien).
- Trafik = total byte sejak sesi terhubung. Kecepatan = laju saat ini (dari dua pembacaan terakhir).
- **Login ulang dipaksa**: setelah cookie auto-login habis (300 detik, atur di Setelan), user harus login Google lagi. GUI mengatur Keycloak: SSO Session Idle 60 detik, Max 180 detik, dan identity provider Google memakai `prompt=login`.
  Instalasi lama diterapkan otomatis sekali beberapa detik setelah GUI jalan. Cek di Keycloak: Realm settings > Sessions, dan Identity providers > google > Prompt = Login.
- v2.5.1: Riwayat login punya kolom Trafik (upload dan download total per sesi).
- v2.5.2: judul halaman Setelan menjadi "Setelan VPN Client".
- v2.6.0: menu Admin dipindah ke menu Users (tab User, Group, Admin). Menu kiri: Session, Mode Tunnel, Setelan, Users, Blacklist IP, Log, Setup.
- v2.6.1: perapihan tampilan HP (kolom isian sama lebar, nama perangkat rata kanan, label mode aktif terbaca di tema gelap, baris ganti password admin tidak terpotong).
- v2.7.0: tab Group berbentuk tabel (Group, Anggota, Route diizinkan, Tambah route, Hapus). Route ditambah lewat pilihan + tombol Tambah, dicabut dengan tombol x di tiap route.
- v2.8.0: menu Session menjadi **Dashboard**: kartu status layanan (ocserv Up/Down + lama aktif, Keycloak Up/Down, jumlah sesi aktif) di atas daftar Session VPN aktif.
- v2.8.1: perbaikan HP: halaman Setup tidak lagi melebar ke samping (URL panjang dipatahkan), jadi menu bawah Akun tetap terlihat; menu bawah muat sampai layar 320 px.
- v2.8.2: nama perangkat di HP rata kanan (Log dan Dashboard).

## 21. Nama pemilik akun (v2.9.0)

- **Tambah user**: isi **Nama**, **akun Gmail**, **Group** (opsional), dan masa berlaku. Nama wajib.
- Nama bisa diubah langsung di tabel Users (ketik, lalu Enter atau klik di luar kolom). Disimpan di `vpn-admin-data/names.json` dan juga sebagai nama depan user di Keycloak.
- Nama tampil di **Dashboard** (Session VPN aktif), **Log** (Riwayat login dan Top 10), serta tabel anggota di tab Group. User lama yang belum diberi nama tetap tampil dengan emailnya saja.
- v2.9.1: kolom "Putus karena" dihapus dari tabel Riwayat login.
- v2.9.2: menu Akun > Ganti password membuka popup langsung (tanpa pindah halaman); pesan error tampil di popup, tertutup otomatis setelah berhasil. Halaman /akun tetap ada sebagai cadangan.
- v2.9.3: istilah disingkat: Dashboard "VPN" dan "SSO", menu "Setelan" menjadi "Pengaturan"; beberapa teks penjelasan di Pengaturan, Users, dan Setup dihapus.
- v2.9.4: catatan "Setiap perubahan ... diterapkan" di Mode Tunnel dihapus (perilaku tetap: simpan = terapkan otomatis).
- v2.9.5: pilihan mode di Mode Tunnel: "Hanya subnet terdaftar".
- v2.9.6: istilah Mode Tunnel: "Tambah split route" menjadi "Daftarkan subnet", "Daftar split tunnel" menjadi "Subnet terdaftar".
- v2.9.7: dua kalimat penjelasan di tab Group dihapus.
- v2.9.8: paragraf penjelasan di Blacklist IP dihapus.
- v2.9.9: kartu status Dashboard: label Up/Down rata kiri dengan titik status.
- v2.9.10: dua kalimat penjelasan di bawah tabel Blacklist IP dihapus.
- v2.9.11: Mode Tunnel: pilihan dan status jadi Split Tunnel (hanya subnet terdaftar) dan Full Tunnel.
- v2.9.12: sisa kata "full routing" di Mode Tunnel diganti Full Tunnel.
- v2.10.0: batas sesi bersamaan per user (menu Users, kolom Sesi maks, default 1). Jika melebihi batas, sesi paling lama diputus (dicek tiap 15 detik). Template ocserv: max-same-clients = 0 (butuh rebuild image, update.sh sudah menangani).
- v2.10.1: Pengaturan > Auto-login ulang bisa diisi 0: persistent-cookies=false, cookie batal saat user putus sendiri, wajib login ulang (butuh rebuild image).
- v2.10.2: Google tidak mendukung prompt=login, jadi diganti prompt=select_account: tiap konek Google menampilkan pilih akun. Diterapkan ulang otomatis di instalasi lama (reauth_v=2).
- v2.11.0: OTP Authenticator tiap login Google (Pengaturan > OTP Authenticator saat konek; flow pasca-login Keycloak vpn-otp-each-login). Users: tombol Reset OTP bila HP hilang.
- v2.11.1: kartu OTP Authenticator saat konek dipindah dari Pengaturan ke menu Users.
- v2.11.2: kolom Hari aktif di Top 10 dihapus.
- v2.11.3: tombol Blokir IP di Dashboard (sesi aktif) dihapus; blokir tetap lewat menu Blacklist IP.
- v2.11.4: mode registry. `./push.sh NAMA_DOCKERHUB` membuild dan push dua image (namauser/ocserv-sso-admin dan namauser/ocserv-sso-ocserv, tag versi dan latest). Di server tujuan isi VPN_ADMIN_IMAGE dan OCSERV_IMAGE di .env, lalu `./update.sh` memakai docker pull (tanpa build). Tanpa dua variabel itu, update.sh tetap build lokal.
- v2.11.5: install.sh mode Docker Hub: `sudo REGISTRY=namauser ./install.sh` (TAG opsional) mengisi .env dan memakai docker pull tanpa build. install.sh juga menyalin update.sh dan push.sh.

## 22. Docker Hub dan GitHub

- **Pakai image jadi (tanpa build, cepat):** `sudo REGISTRY=wisnusanjaya ./install.sh` (opsional `TAG=2.11.4`). Image: `wisnusanjaya/ocserv-sso-admin` dan `wisnusanjaya/ocserv-sso-ocserv`.
- **Build sendiri dari kode ini:** `sudo ./install.sh` (butuh beberapa menit karena ocserv dikompilasi).
- **Publikasi versi baru:** `./push.sh NAMA_DOCKERHUB` di server yang sudah `docker login`, lalu `./update.sh` di tiap server.
- Tidak ada rahasia di repo atau image: password Keycloak, kunci GUI, dan token setup dibuat acak oleh `install.sh` ke `.env` (diabaikan Git). Google Client ID dan Secret diisi tiap pengguna di wizard.
- v2.11.6: contoh IP di placeholder Blacklist IP diganti 203.0.113.x; README bagian 22 (Docker Hub dan GitHub).
- v2.11.7: README.md baru (untuk GitHub); README lama dipindah ke docs/riwayat-versi.md.
- v2.12.0: Metode login di Pengaturan: Google, Microsoft Entra ID (OIDC, alias azure), dan LDAP/AD (user federation Keycloak, editMode UNSYNCED). Wizard: Google dan email awal opsional. Halaman login Keycloak otomatis: satu IdP tanpa LDAP langsung redirect, selain itu halaman pilihan. OTP berlaku untuk google dan azure.
- v2.12.1: LDAP: kolom Group LDAP (DN) dengan opsi group bertingkat (AD, matching rule 1.2.840.113556.1.4.1941); filter memberOf dibuat otomatis dan di-escape, digabung dengan filter tambahan.
- v2.13.0: Menu Direktori (tabel group dan user Azure/LDAP), sinkron otomatis (Microsoft Graph dengan permission Application User.Read.All dan Group.Read.All; LDAP lewat ldap3 dan sinkron Keycloak). Anggota group otomatis jadi user, yang keluar dinonaktifkan dan di-logout, pengaman daftar kosong, kolom Sumber di Users, Group Azure di Pengaturan. Modul baru directory.py, dependensi ldap3.
- v2.13.1: Default interval sinkron Direktori 5 menit (sebelumnya 10).
- v2.14.0: Pengaturan Google, Entra ID, dan LDAP pindah ke menu Setup (tab Google, Entra ID, LDAP, Domain), tampilan tab seperti menu Users.
- v2.14.1: Blacklist IP pindah dari menu samping menjadi tab pertama di menu Log (tab Blacklist IP, Riwayat login).
- v2.14.2: Di menu Log, tab Blacklist IP jadi tab kedua (setelah Riwayat login).
- v2.14.3: Panduan PDF untuk Entra ID dan LDAP (link di tab Setup masing-masing).
- v2.14.4: Panduan Entra ID dirombak: user cukup ditambah di menu Users, sinkron group jadi bagian opsional.
- v2.15.0: Export CSV dan PDF untuk daftar User, daftar Group, dan Riwayat login (modul baru export.py, dependensi reportlab). Group punya daftar IP ditolak (/32, /24, dst; baris `!` di file acl, vpn-acl.sh diperbarui). Riwayat login bisa difilter per user. Top 10 user punya donut. Perlu build ulang kedua image (ocserv dan vpn-admin).
- v2.15.1: Perbaikan Dockerfile vpn-admin: semua modul .py ikut disalin ke image (sebelumnya hanya app.py dan kcsetup.py, sehingga export.py gagal diimpor dan directory.py tidak ikut).
- v2.16.0: Sumber user mengikuti metode login di Setup (Gmail, Entra ID, LDAP; dibaca dari link IdP di Keycloak, user yang belum login mengikuti metode yang terpasang). Export User dan Group digabung jadi satu file CSV atau PDF (tabel user dan tabel group dengan anggota, ACL, Blok IP). IP ditolak diganti nama jadi Blok IP. Group bisa diberi route bebas (/32, /25, dst) di luar daftar Mode Tunnel.
- v2.16.1: PDF riwayat login dirapikan: kolom IP, waktu, durasi, dan trafik tidak lagi terpotong ke baris kedua (lebar kolom diatur, isi tidak dipecah).
- v2.16.2: Nama kolom Blok IP di Group diganti menjadi Deny (tabel, tombol, export).
- v2.16.3: Top 10 user pindah ke tab sendiri bernama Top login (di samping Riwayat login). Tombol Unduh pengaturan (JSON) jadi Backup, Pulihkan jadi Restore.
- v2.16.4: menu Setup diganti nama SSO, route bebas di Group dihapus, teks di halaman Users jadi 3 baris.
- v2.16.5: README, bagian Masalah umum: klien Cisco gagal konek setelah ocserv restart (quit app client lalu buka lagi).
- v2.17.0: kartu Restart ocserv di Pengaturan (status, lama menyala, jumlah user konek, tombol dengan konfirmasi, tercatat di audit). Kartu Zona waktu dan format tanggal dibuat horizontal.
- v2.17.1: teks 'Quit total' diganti 'quit app client lalu buka lagi' (README, kartu Restart, pesan setelah restart).
- v2.17.2: notifikasi restart ocserv tampil di tengah layar (popup dengan tombol OK, hilang otomatis 12 detik).
- v2.17.3: kartu Restart ocserv jadi Restart Server, tombolnya cukup Restart.
- v2.17.4: konfirmasi Restart Server memakai dialog di tengah layar (bukan dialog bawaan browser di atas).
