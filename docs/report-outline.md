# Kerangka Laporan PDF (BAB 1–7) & Checklist 14 Screenshot Wajib

Dokumen ini memetakan struktur laporan PDF (maksimal 10–15 halaman) dan daftar 14 screenshot wajib sesuai Bagian K.3 dan Bagian L pada instruksi tugas *Secure Containerized Application*.

---

## A. Outline Laporan PDF (BAB 1 – BAB 7)

1. **BAB 1 — Pendahuluan**
   - Latar belakang: pentingnya mengamankan aplikasi web yang dikemas dalam container agar tidak hanya berjalan, tetapi juga memenuhi kontrol keamanan dasar.
   - Tujuan tugas (mengacu 13 poin tujuan pada Bagian B).
   - Deskripsi aplikasi: **Sistem Perpustakaan Aman** berbasis Python + Flask + SQLite untuk mengelola **Buku**, **Anggota**, dan **Peminjaman**.

2. **BAB 2 — Perancangan Aplikasi**
   - Arsitektur aplikasi (Browser → Flask App + Auth/RBAC/CSRF Middleware → SQLite `library.db`).
   - Fitur utama: Dashboard, Manajemen Buku (CRUD + pencarian), Manajemen Anggota (CRUD + pencarian), Transaksi Peminjaman (pinjam, kembali, edit, hapus, integritas stok), serta Panel Admin & Audit.
   - Skema Database SQLite (`users`, `books`, `members`, `loans`, `audit_logs`).
   - Alur aplikasi (*flow* login → dashboard → operasi CRUD/read-only → logout).

3. **BAB 3 — Containerization**
   - Penjelasan instruksi `Dockerfile` (`FROM python:3.13-slim`, `WORKDIR`, `COPY`, `RUN`, `USER appuser`, `EXPOSE 5000`, `HEALTHCHECK`, `CMD`) dan fungsi `.dockerignore`.
   - Proses build image (`docker build -t sistem-perpustakaan .`).
   - Proses menjalankan container (`docker run -d --name perpus-app --env-file .env -p 5000:5000 -v perpus_data:/app/data sistem-perpustakaan`).
   - Hasil pengujian alur: `Source Code → Dockerfile → Docker Image → Docker Container → Web Application`.

4. **BAB 4 — Security Assessment**
   - Identifikasi 6 temuan & risiko awal (lihat [security-audit-matrix.md](security-audit-matrix.md) Bagian A).
   - Tabel **Security Audit Matrix** lengkap (Asset, Threat, Vulnerability, Risk, Security Control, Status).

5. **BAB 5 — Security Hardening**
   - **Authentication:** form login, `Werkzeug` password hashing, session flags (`HttpOnly`, `SameSite=Lax`), reset CSRF token saat login.
   - **Authorization / RBAC & Least Privilege:** `ADMIN` (CRUD penuh + `/admin`) vs `USER` (Read-Only, `403` saat akses fitur admin).
   - **Secret Management:** pemisahan `SECRET_KEY`, `ADMIN_PASSWORD`, `USER_PASSWORD` ke `.env` / environment variable, fail-fast startup jika kosong.
   - **Container Security:** base image `python:3.13-slim`, non-root user `appuser` (`uid=10001`), `.dockerignore`, serta security headers & parameterized SQL.
   - **Zero Trust Mini Analysis:** ringkasan dari [zero-trust-analysis.md](zero-trust-analysis.md).

6. **BAB 6 — Pengujian**
   - Skenario & hasil pengujian otomatis (`pytest`) serta pengujian manual di browser/container:
     - Test 1: Login berhasil (`ADMIN` & `USER`).
     - Test 2: Login gagal dengan password salah (`401`).
     - Test 3: `USER` mengakses `/admin` & endpoint tulis (`403 Access Denied`).
     - Test 4: Bukti tidak ada secret hard-coded di `app.py` / `Dockerfile`.
     - Test 5: Bukti container berjalan sebagai non-root (`docker exec perpus-app id` → `appuser`).
   - Lampiran screenshot & analisis hasil pengujian.

7. **BAB 7 — Kesimpulan**
   - Ringkasan hasil implementasi, containerization, dan verifikasi keamanan.
   - Keterbatasan (contoh: dijalankan lokal HTTP tanpa TLS/HTTPS termination karena belum memakai domain/reverse proxy production, belum memakai rate-limiter eksternal berbasis Redis).
   - Pengembangan selanjutnya (HTTPS/TLS via Nginx reverse proxy, password rotation & MFA, CI/CD vulnerability scanning seperti Trivy/Bandit).

---

## B. Checklist 14 Screenshot Wajib (Bagian L)

| No. | Item Screenshot Wajib | Cara Mengambil / Lokasi |
| :---: | :--- | :--- |
| 1 | **Source code aplikasi** | Tangkapan layar `app.py` di VS Code (bagian RBAC / env var / routes). |
| 2 | **Dockerfile** | Tangkapan layar file `Dockerfile` di VS Code (terlihat `FROM`, `USER appuser`, `EXPOSE`, `CMD`). |
| 3 | **Proses `docker build`** | Terminal saat menjalankan `docker build -t sistem-perpustakaan .`. |
| 4 | **Hasil `docker images`** | Terminal menampilkan image `sistem-perpustakaan`. |
| 5 | **Hasil `docker ps`** | Terminal menampilkan container `perpus-app` status `Up` & `healthy` pada port `5000`. |
| 6 | **Aplikasi berjalan melalui browser** | Halaman Dashboard (`http://localhost:5000/`) beserta data buku/peminjaman. |
| 7 | **Halaman login** | Halaman `http://localhost:5000/login`. |
| 8 | **Login berhasil** | Dashboard setelah login sebagai `ADMIN` (`admin_perpus`). |
| 9 | **Login gagal** | Tampilan pesan error `"Username atau password salah."` saat password keliru. |
| 10 | **Authorization / RBAC** | Perbandingan menu/halaman saat login sebagai `USER` (tanpa tombol tambah/edit/hapus & tanpa menu Admin) vs `ADMIN`. |
| 11 | **Akses yang ditolak** | User `USER` mencoba membuka `http://localhost:5000/admin` dan muncul halaman **403 — Akses Ditolak**. |
| 12 | **Konfigurasi security container** | Output `docker exec perpus-app id` (`uid=10001(appuser)`) dan potongan `.dockerignore` / `.env.example`. |
| 13 | **Security assessment matrix** | Tabel Security Audit Matrix di dokumen/laporan. |
| 14 | **Hasil security testing** | Output terminal `pytest -v --cov=app --cov-report=term-missing` dan tabel log `audit_logs` di `/admin`. |
