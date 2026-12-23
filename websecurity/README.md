# WebSecurity

Pemantauan + pertahanan latar belakang (background) untuk https://zulfinjuliant.github.io — Rust (pemindai, WAF, rate-limit) + React (papan pemantau).

## Struktur

- `src/main.rs` — semua logika Rust (tanpa framework web, tanpa dependensi baru):
  - **Pemindai**: mengambil situs target setiap 60 detik, memeriksa 6 header keamanan (CSP, X-Frame-Options, X-Content-Type-Options, Strict-Transport-Security, Referrer-Policy, Permissions-Policy).
  - **WAF**: menolak request dengan pola serangan SQLi/XSS/traversal/command-injection, path sensitif (`/.env`, `/.git`, `/wp-*`, `*.php`, …), user-agent scanner (sqlmap, nikto, nuclei, …), dan user-agent kosong. Seluruh target URL — path **dan query string** — didekode dua kali agar double-encoding (`%252e%252e`) dan payload di `?q=…` tidak lolos.
  - **Rate-limit + ban otomatis**: maks. 60 request/10 detik per IP (kelebihan → `429`); 3 pelanggaran WAF → IP diblokir 10 menit (`403`).
  - **Anti-DoS**: thread per koneksi, read-timeout 2 detik (anti-Slowloris), maks. request 8 KiB, maks. 64 koneksi bersamaan, hanya metode `GET`/`HEAD`.
  - **Header respons**: semua respons membawa `X-Frame-Options: DENY`, `nosniff`, Referrer-Policy, Permissions-Policy. CSP per-route: dashboard memakai nonce acak per respons (script inline hanya yang ber-nonce yang jalan, tanpa `unsafe-inline`; `unsafe-eval` tetap ada karena bundle Tailwind browser mungkin membutuhkannya), respons lain memakai `default-src 'none'; sandbox`. Script CDN dilengkapi hash SRI (integritas file terverifikasi browser).
  - Routing allowlist persis `/` dan `/api/report` — tidak ada permukaan SSRF/path-traversal dari input pengguna.
  - Semua upaya blokir dicatat (`[block] …` di log) dan tampil di papan pemantau.
- Tiny HTTP server (standar Rust) di `127.0.0.1:8080`:
  - `GET /` — papan pemantau React
  - `GET /api/report` — JSON laporan pemindaian + `{ blocked, rate_limited, banned_total, banned_now, events }` dari lapisan pertahanan
- `index.html` — papan pemantau React (CDN, tidak perlu build): status situs, skor header, statistik blokir, dan daftar serangan terakhir yang diblokir.

## Menjalankan

Butuh Rust toolchain (`rustc`/`cargo`). Di lingkungan ini belum terpasang, jalankan pada mesin yang memiliki Rust:

```bash
cd websecurity
cargo run --release            # server + pemindaian latar belakang tiap 60 detik
cargo run --release -- --once  # satu kali pemindaian, JSON ke stdout (exit 1 bila situs tak terjangkau)
cargo test                     # uji WAF, double-encoding, rate-limit, dan ban
```

Buka http://127.0.0.1:8080 di browser. Papan meminta `/api/report` setiap 30 detik.

## Pantauan 24/7 dari GitHub

`.github/workflows/websecurity.yml` (di root repo) menjalankan `cargo test` + pemindaian (`--once`) setiap hari pukul 03:00 UTC dan mengunggah `websecurity-report.json` sebagai artifact — pemantauan tetap jalan saat PC lokal mati. `.github/dependabot.yml` memperbarui dependensi crate Rust dan GitHub Actions secara mingguan.

## Batasan yang jujur

- **Tidak ada kode yang bisa "menangkal semua serangan"**. Server Rust ini hanya melindungi dirinya sendiri di `127.0.0.1:8080`. Lalu lintas ke `zulfinjuliant.github.io` berhenti di infrastruktur GitHub Pages dan **tidak pernah melewati** server ini — pertahanan untuk traffic situs itu sendiri dikendalikan GitHub (mis. DDoS di edge, TLS). Yang diberikan di sini: pemantauan eksternal terjadwal + pertahanan maksimal untuk permukaan yang benar-benar lewat kode ini.
- GitHub Pages tidak mendukung file header custom (`.well-known/security.txt` ditambahkan sebagai kontak pelaporan sesuai RFC 9116, tetapi Jekyll/GitHub Pages dapat mengabaikan path berawalan titik).
- Rust belum terpasang di lingkungan pengembangan ini, sehingga kode belum dikompilasi/diuji di sini — jalankan `cargo test` untuk memverifikasi sebelum dipakai. Unit test sudah disertakan untuk logika WAF/rate-limit/ban.
