# Zero Trust Mini Analysis (Bagian J)

Prinsip utama **Zero Trust** adalah *"Never Trust, Always Verify"* — setiap permintaan yang masuk ke aplikasi tidak otomatis dipercaya meskipun berasal dari jaringan lokal atau user yang sudah pernah login, melainkan selalu diverifikasi identitas, peran, batas hak akses, dan dicatat aktivitasnya.

## Alur Zero Trust pada Sistem Perpustakaan

```text
User
 ↓
Authentication   (POST /login: verifikasi username + password hash + CSRF token)
 ↓
Authorization    (RBAC: cek session['role'] apakah ADMIN atau USER pada setiap endpoint)
 ↓
Least Privilege  (USER -> hanya Read/View; ADMIN -> CRUD buku, anggota, peminjaman, /admin)
 ↓
Application      (Validasi input, proteksi CSRF, security headers, container non-root appuser)
 ↓
Database         (Parameterized SQLite queries + foreign keys + audit_logs)
```

## Penerapan 5 Pilar Zero Trust

1. **Authentication**
   - Setiap akses ke halaman utama (`/`), `/books`, `/members`, `/loans`, dan `/admin` wajib melewati autentikasi sesi (`@login_required`).
   - Password tidak pernah disimpan dalam bentuk plaintext, melainkan di-hash menggunakan `werkzeug.security.generate_password_hash` dan diverifikasi dengan `check_password_hash`.
   - Saat login sukses, sesi lama dibersihkan (`session.clear()`) dan token CSRF baru dibuat untuk mencegah *session fixation*.

2. **Authorization**
   - Keberhasilan login tidak langsung memberi akses ke semua fitur. Setiap endpoint memeriksa role pada sesi aktif melalui `@role_required("ADMIN")`.
   - Jika user dengan role `USER` mencoba membuka `/admin` atau mengirim permintaan `POST` ke endpoint `create`/`edit`/`return`/`delete`, server langsung menolak dengan status **403 Forbidden**.

3. **Least Privilege**
   - **Role `USER`:** hanya diberi hak akses minimum untuk melihat dashboard, daftar buku, daftar anggota, dan daftar peminjaman (Read-Only). Tombol tulis disembunyikan di UI dan rute tulis diblokir di backend.
   - **Role `ADMIN`:** memiliki hak kelola penuh terhadap data operasional dan panel audit keamanan.
   - **Container Runtime:** proses aplikasi di dalam Docker berjalan sebagai user non-root `appuser` (`uid=10001`), bukan `root`.

4. **Verification (Continuous Validation)**
   - Setiap request `POST`/`PUT`/`PATCH`/`DELETE` diverifikasi ulang menggunakan token CSRF per-sesi (`hmac.compare_digest`).
   - Input form (stok ≥ 0, format email, format tanggal `YYYY-MM-DD`, stok buku > 0 saat peminjaman, relasi foreign key) divalidasi di sisi server sebelum menyentuh SQLite.
   - Startup aplikasi memverifikasi keberadaan `SECRET_KEY` dan kredensial bootstrap dari environment variable (*fail-fast* jika kosong).

5. **Monitoring / Logging**
   - Setiap kejadian penting dicatat ke tabel `audit_logs` di SQLite dan log stdout container (`perpus.audit`), mencakup: `LOGIN_SUCCESS`, `LOGIN_FAILED`, `LOGOUT`, `ACCESS_DENIED`, `CSRF_FAILED`, serta `CRUD_CREATE`, `CRUD_UPDATE`, dan `CRUD_DELETE`.
   - Admin dapat memantau 50 aktivitas keamanan terbaru langsung di halaman `/admin`.
