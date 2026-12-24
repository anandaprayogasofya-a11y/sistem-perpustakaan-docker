# Jawaban Pertanyaan Analisis (Bagian O)

1. **Apa perbedaan antara authentication dan authorization pada aplikasi Anda?**
   - **Authentication** adalah proses memverifikasi *siapa* pengguna yang masuk (dilakukan pada endpoint `/login` dengan mencocokkan `username` dan `password_hash` di tabel `users`).
   - **Authorization** adalah proses menentukan *apa yang boleh dilakukan* oleh pengguna setelah berhasil login (dilakukan oleh decorator `@role_required("ADMIN")` untuk membatasi akses `/admin` dan operasi tulis hanya bagi `ADMIN`, sedangkan `USER` hanya dapat membaca data).

2. **Mengapa aplikasi Anda membutuhkan RBAC?**
   - Karena dalam sistem perpustakaan terdapat pemisahan tanggung jawab antara pengelola perpustakaan (`ADMIN`) dan pengunjung/pembaca data (`USER`). Dengan RBAC (*Role-Based Access Control*), aturan akses dikelola berdasarkan peran sehingga lebih terstruktur, konsisten di setiap rute, dan mudah diaudit.

3. **Apa risiko jika seluruh user diberikan hak akses administrator?**
   - Terjadi *excessive privilege*: setiap pengguna (termasuk pengguna biasa atau akun yang disalahgunakan) dapat menghapus data buku, mengubah stok secara sembarangan, memanipulasi data anggota, menghapus catatan peminjaman, serta mengakses panel audit keamanan.

4. **Apa risiko jika password database ditulis langsung dalam source code?**
   - Terjadi *credential leakage*: siapa pun yang membaca source code, repository Git, atau layer Docker image dapat langsung mengetahui kredensial dan `SECRET_KEY`, lalu memalsukan cookie sesi atau mengakses sistem secara tidak sah.

5. **Apa risiko menjalankan container menggunakan user `root`?**
   - Terjadi risiko *privilege escalation*: jika penyerang berhasil mengeksploitasi celah pada aplikasi web (misalnya *remote code execution*), penyerang langsung memiliki hak `root` di dalam container sehingga lebih mudah mengubah sistem file container atau memperluas serangan ke host jika terjadi misconfiguration.

6. **Apa saja asset paling penting pada aplikasi Anda?**
   - Data akun pengguna (`users` beserta `password_hash` dan `role`), data transaksi & inventaris perpustakaan (`books`, `members`, `loans`), `SECRET_KEY` penanda tangan sesi, serta `audit_logs` sebagai jejak forensik keamanan.

7. **Sebutkan minimal tiga threat yang mungkin menyerang aplikasi Anda.**
   - *Credential Theft / Brute-Force Login* (pencurian atau penebakan akun).
   - *Broken Access Control / Privilege Escalation* (user biasa mencoba mengakses endpoint admin).
   - *SQL Injection*, *Cross-Site Scripting (XSS)*, dan *Cross-Site Request Forgery (CSRF)*.
   - *Secret Leakage* melalui source code atau Docker image.

8. **Sebutkan minimal tiga vulnerability yang ditemukan (pada kondisi awal sebelum hardening).**
   - Tidak adanya login dan hashing password.
   - Tidak adanya pembatasan role (semua pengguna setara).
   - Kredensial/secret berpotensi di-hardcode di kode atau Dockerfile.
   - Container default berjalan sebagai `root` dan menyalin seluruh direktori tanpa `.dockerignore`.

9. **Bagaimana security control yang Anda terapkan mengurangi risiko tersebut?**
   - Login + `Werkzeug` password hashing + cookie `HttpOnly`/`SameSite=Lax` mencegah pencurian sesi dan akses anonim.
   - RBAC (`@role_required("ADMIN")`) + Least Privilege memblokir operasi tulis oleh `USER` dengan HTTP `403`.
   - Environment variable + `.dockerignore` + `.gitignore` menghilangkan secret hard-coded dari source code dan image.
   - Parameterized SQL (`?`), CSRF token, dan Jinja2 autoescaping mencegah SQLi, CSRF, dan XSS.
   - `python:3.13-slim` + `USER appuser` (`uid=10001`) meminimalkan permukaan serangan dan hak akses runtime container.

10. **Bagaimana prinsip Zero Trust dapat diterapkan pada aplikasi Anda?**
    - Dengan menerapkan alur **Authentication → Authorization → Least Privilege → Continuous Verification → Monitoring/Logging** di setiap permintaan: setiap request wajib memiliki sesi valid, token CSRF valid, role yang sesuai, query terparameterisasi, serta tercatat di `audit_logs`, sementara container berjalan dengan hak minimum (`appuser`).
