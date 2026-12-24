# Sistem Perpustakaan Aman (Secure Containerized Application)

Aplikasi web manajemen perpustakaan (**buku**, **anggota**, **peminjaman**) berbasis **Python + Flask + SQLite** yang dikemas menggunakan **Docker** dengan penerapan *security hardening* dan *Zero Trust* dasar sesuai panduan tugas **Build → Containerize → Test → Secure → Document**.

## Fitur Utama & RBAC

| Fitur / Endpoint | `ADMIN` | `USER` | Keterangan |
| :--- | :--- | :--- | :--- |
| Login & Logout (`/login`, `/logout`) | Ya | Ya | Password di-hash (`Werkzeug`), proteksi CSRF |
| Dashboard (`/`) | Read | Read | Ringkasan jumlah buku, stok, anggota, peminjaman aktif |
| Data Buku (`/books`) | CRUD | Read & Search | Validasi stok ≥ 0, ISBN unik, query SQL terparameterisasi |
| Data Anggota (`/members`) | CRUD | Read & Search | Validasi format email, kode anggota unik |
| Data Peminjaman (`/loans`) | CRUD + Return | Read | Transaksi atomik stok buku saat pinjam/kembali/hapus |
| Panel Admin & Audit (`/admin`) | Read | **403 Denied** | Menampilkan runtime user, posture cookie, daftar role, & audit log |
| Healthcheck (`/health`) | Public | Public | Verifikasi koneksi database (`{"status": "ok"}`) |

## Struktur Proyek

```text
.
├── app.py                     # Aplikasi Flask, schema SQLite, Auth, RBAC, CSRF, Audit Log
├── requirements.txt           # Dependensi Python (Flask, Werkzeug, gunicorn, python-dotenv)
├── Dockerfile                 # Image python:3.13-slim, non-root appuser, HEALTHCHECK
├── .dockerignore              # Mengecualikan .env, *.db, .venv, tests, docs dari image
├── .env.example               # Template environment variable (tanpa secret asli)
├── templates/                 # Template HTML Jinja2 (autoescaping aktif)
├── tests/                     # Automated unit, CRUD, & security tests (pytest)
└── docs/                      # Security Audit Matrix, Zero Trust, Jawaban Analisis, Outline Laporan
```

## Cara Menjalankan (Lokal tanpa Docker)

1. Salin `.env.example` menjadi `.env` dan isi nilai `SECRET_KEY`, `ADMIN_PASSWORD`, serta `USER_PASSWORD`:
   ```powershell
   Copy-Item .env.example .env
   ```
2. Aktifkan virtual environment dan pasang dependensi:
   ```powershell
   .\.venv\Scripts\python.exe -m pip install -r requirements.txt
   ```
3. Jalankan aplikasi:
   ```powershell
   .\.venv\Scripts\python.exe app.py
   ```
4. Buka `http://127.0.0.1:5001` di browser (atau sesuai `FLASK_PORT` di `.env`; port `5001` dipilih agar tidak bentrok jika port `5000` sedang dipakai aplikasi lain).

## Cara Menjalankan dengan Docker

1. Pastikan **Docker Desktop** sudah berjalan dan file `.env` sudah disiapkan.
   > Catatan: di dalam container Linux, atur `DATABASE_PATH=/app/data/library.db` pada `.env`.
2. Build Docker image:
   ```bash
   docker build -t sistem-perpustakaan .
   ```
3. Jalankan container (dengan `--env-file`, volume persisten, dan mapping host port `5001:5000` jika port `5000` sudah terpakai):
   ```bash
   docker run -d --name perpus-app --env-file .env -p 5001:5000 -v perpus_data:/app/data sistem-perpustakaan
   ```
   *(Jika port `5000` kosong, boleh pakai `-p 5000:5000`.)*
4. Verifikasi container & non-root user:
   ```bash
   docker images
   docker ps
   docker exec perpus-app id
   ```
   Output `id` akan menampilkan `uid=10001(appuser) gid=... (appgroup)` (bukan `root`).

## Menjalankan Pengujian Otomatis

```powershell
.\.venv\Scripts\python.exe -m pytest -v --cov=app --cov-report=term-missing
```

## Dokumentasi Tugas (`docs/`)

- [Security Assessment & Audit Matrix](docs/security-audit-matrix.md)
- [Zero Trust Mini Analysis](docs/zero-trust-analysis.md)
- [Jawaban 10 Pertanyaan Analisis](docs/analysis-questions.md)
- [Kerangka Laporan PDF (BAB 1–7) & Checklist 14 Screenshot](docs/report-outline.md)
