# Security Assessment & Security Audit Matrix

## A. Security Assessment Awal (Sebelum Hardening — Bagian F)

Identifikasi minimal 5 potensi risiko keamanan pada aplikasi web sederhana sebelum diterapkan *hardening*:

| No. | Temuan | Risiko | Dampak pada Sistem Perpustakaan |
| :---: | :--- | :--- | :--- |
| 1 | Tidak ada mekanisme authentication | User tidak teridentifikasi | Siapa saja dapat membuka dashboard, melihat data anggota, dan mengubah katalog buku tanpa login. |
| 2 | Semua user memiliki hak akses yang sama | Excessive privilege | Anggota biasa atau user read-only dapat menghapus buku, memanipulasi stok, atau menghapus riwayat peminjaman. |
| 3 | Password / `SECRET_KEY` ditulis langsung di source code | Credential leakage | Kredensial admin dan kunci sesi bocor ke repositori Git atau Docker image layer. |
| 4 | Container berjalan sebagai `root` | Privilege escalation | Jika ada celah di aplikasi web, penyerang mendapat hak akses `root` di dalam container. |
| 5 | File SQLite / `.env` ikut terbawa ke build context atau tanpa proteksi endpoint | Unauthorized access | File database atau secret ikut tersalin ke dalam image Docker atau dapat dimodifikasi tanpa otorisasi. |
| 6 | Form POST tanpa token CSRF dan potensi query SQL tidak terparameterisasi | Cross-Site Request Forgery & SQL Injection | Penyerang dapat memaksa admin mengirim aksi berbahaya atau menyisipkan payload SQL pada form login/pencarian. |

---

## B. Security Audit Matrix (Setelah Hardening — Bagian H)

| No. | Asset | Threat | Vulnerability | Risk | Security Control | Status |
| :---: | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | User Account | Credential theft & brute/weak secret | Password plaintext / lemah dan tidak ada hashing | High | Password policy (min 8 karakter), hashing dengan `Werkzeug` (`generate_password_hash` / `check_password_hash`), cookie `HttpOnly` & `SameSite=Lax` | Fixed |
| 2 | SQLite Database (`library.db`) | Unauthorized access & SQL Injection | Tidak ada authorization serta query string concatenation | High | RBAC (`ADMIN` vs `USER`), parameterized queries (`?`), `PRAGMA foreign_keys = ON`, `.dockerignore` mengecualikan `*.db` | Fixed |
| 3 | Source Code (`app.py`, `Dockerfile`) | Secret leakage | `SECRET_KEY` / password di-hardcode di source code | High | Environment variables (`SECRET_KEY`, `ADMIN_PASSWORD`, `USER_PASSWORD`), fail-fast `RuntimeError` jika kosong, `.env` di `.gitignore` & `.dockerignore` | Fixed |
| 4 | Docker Container | Privilege escalation & bloat attack surface | Container berjalan sebagai `root` dan memakai base image besar | Medium | Base image minimal `python:3.13-slim`, non-root user `appuser` (`uid=10001`), `.dockerignore`, `HEALTHCHECK` | Fixed |
| 5 | Web Endpoints / API Routes | Unauthorized operation | Akses langsung ke `/admin` atau endpoint `create`/`edit`/`delete` oleh user biasa | High | Decorator `@login_required` & `@role_required("ADMIN")` (HTTP `403` + pencatatan ke `audit_logs`) | Fixed |
| 6 | Web Forms & Templates | CSRF & Stored XSS | Form POST tanpa token & rendering HTML tanpa escaping | Medium | Validasi per-session CSRF token (`hmac.compare_digest`), Jinja2 autoescaping, header `X-Frame-Options: DENY`, `CSP`, `X-Content-Type-Options: nosniff` | Fixed |
