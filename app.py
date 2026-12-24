import getpass
import hmac
import logging
import os
import re
import secrets
import sqlite3
from contextlib import closing
from datetime import date, datetime, timedelta
from functools import wraps
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from dotenv import load_dotenv
from flask import (
    Flask,
    abort,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

EMAIL_PATTERN = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
BASE_DIR = Path(__file__).resolve().parent

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
audit_logger = logging.getLogger("perpus.audit")


def _parse_bool(value: str | None, default: bool = False) -> bool:
    """Parse boolean strings from environment variables."""
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _is_safe_next_url(target: str | None) -> bool:
    """Validate relative redirect paths to prevent open-redirect attacks."""
    if not target:
        return False
    parsed = urlparse(target)
    return not parsed.scheme and not parsed.netloc and target.startswith("/") and not target.startswith("//")


def _parse_iso_date(raw_date: str) -> date | None:
    """Parse YYYY-MM-DD date strings safely."""
    try:
        return datetime.strptime(raw_date.strip(), "%Y-%m-%d").date()
    except ValueError:
        return None


def _validate_book_form(form: Any) -> tuple[str, str, str, int] | None:
    """Validate book form input; return tuple or None while flashing errors."""
    title = form.get("title", "").strip()
    author = form.get("author", "").strip()
    isbn = form.get("isbn", "").strip()
    raw_stock = form.get("stock", "").strip()

    if not title or not author or not isbn:
        flash("Judul, penulis, dan ISBN wajib diisi.", "error")
        return None

    try:
        stock = int(raw_stock)
    except ValueError:
        stock = -1

    if stock < 0:
        flash("Stok buku harus berupa angka 0 atau lebih.", "error")
        return None
    return title, author, isbn, stock


def _validate_member_form(form: Any) -> tuple[str, str, str] | None:
    """Validate member form input; return tuple or None while flashing errors."""
    name = form.get("name", "").strip()
    email = form.get("email", "").strip().lower()
    member_code = form.get("member_code", "").strip().upper()

    if not name or not email or not member_code:
        flash("Nama, email, dan kode anggota wajib diisi.", "error")
        return None

    if not EMAIL_PATTERN.match(email):
        flash("Format email tidak valid.", "error")
        return None
    return name, email, member_code


def _get_runtime_identity() -> str:
    """Return current OS user and UID (when available) without crashing on Windows."""
    user = getpass.getuser()
    if hasattr(os, "getuid"):
        return f"{user} (uid={os.getuid()})"
    return user


def get_db(app: Flask) -> sqlite3.Connection:
    """Return a request-scoped SQLite connection with foreign keys enabled."""
    if "db" not in g:
        conn = sqlite3.connect(app.config["DATABASE_PATH"], timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        g.db = conn
    return g.db


def close_db(exception: BaseException | None = None) -> None:
    """Close the request-scoped SQLite connection."""
    conn = g.pop("db", None)
    if conn is not None:
        conn.close()


def log_audit(
    conn: sqlite3.Connection,
    username: str,
    role: str,
    action: str,
    target: str,
    outcome: str,
    detail: str = "",
) -> None:
    """Persist security and CRUD events into audit_logs and structured stdout log."""
    ip_addr = request.remote_addr or "unknown"
    conn.execute(
        """
        INSERT INTO audit_logs (username, role, action, target, outcome, ip_address, detail)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (username, role, action, target, outcome, ip_addr, detail),
    )
    conn.commit()
    audit_logger.info(
        "action=%s outcome=%s user=%s role=%s target=%s ip=%s detail=%s",
        action,
        outcome,
        username,
        role,
        target,
        ip_addr,
        detail,
    )


def _require_env_var(name: str) -> str:
    """Fetch a required environment variable or fail fast with RuntimeError."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


def _bootstrap_users(conn: sqlite3.Connection) -> None:
    """Seed initial ADMIN and USER accounts from environment variables on empty DB."""
    count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if count > 0:
        return

    admin_user = _require_env_var("ADMIN_USERNAME")
    admin_pass = _require_env_var("ADMIN_PASSWORD")
    user_name = _require_env_var("USER_USERNAME")
    user_pass = _require_env_var("USER_PASSWORD")

    if admin_user == user_name:
        raise RuntimeError("ADMIN_USERNAME and USER_USERNAME must be different.")
    if len(admin_pass) < 8 or len(user_pass) < 8:
        raise RuntimeError("Initial account passwords must be at least 8 characters.")

    conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'ADMIN')",
        (admin_user, generate_password_hash(admin_pass)),
    )
    conn.execute(
        "INSERT INTO users (username, password_hash, role) VALUES (?, ?, 'USER')",
        (user_name, generate_password_hash(user_pass)),
    )
    conn.commit()


def init_db(app: Flask) -> None:
    """Initialize SQLite schema and bootstrap initial RBAC users if needed."""
    db_path = Path(app.config["DATABASE_PATH"])
    db_path.parent.mkdir(parents=True, exist_ok=True)

    with closing(sqlite3.connect(db_path, timeout=10.0)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("PRAGMA journal_mode = WAL")
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('ADMIN', 'USER')),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS books (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                author TEXT NOT NULL,
                isbn TEXT UNIQUE NOT NULL,
                stock INTEGER NOT NULL CHECK (stock >= 0),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS members (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                member_code TEXT UNIQUE NOT NULL,
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS loans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                book_id INTEGER NOT NULL REFERENCES books(id) ON DELETE RESTRICT,
                member_id INTEGER NOT NULL REFERENCES members(id) ON DELETE RESTRICT,
                borrow_date TEXT NOT NULL,
                return_date TEXT,
                status TEXT NOT NULL DEFAULT 'BORROWED' CHECK (status IN ('BORROWED', 'RETURNED')),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );

            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_time TEXT NOT NULL DEFAULT (datetime('now')),
                username TEXT NOT NULL,
                role TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                outcome TEXT NOT NULL,
                ip_address TEXT,
                detail TEXT
            );
            """
        )
        _bootstrap_users(conn)


def _get_or_create_csrf_token() -> str:
    """Return per-session CSRF token, creating one if absent."""
    token = session.get("_csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["_csrf_token"] = token
    return token


def _register_security_hooks(app: Flask) -> None:
    """Attach CSRF enforcement, security headers, and template context helpers."""

    @app.context_processor
    def inject_security_context() -> dict[str, Any]:
        return {
            "csrf_token": _get_or_create_csrf_token(),
            "current_user": session.get("username"),
            "current_role": session.get("role"),
        }

    @app.before_request
    def enforce_csrf() -> None:
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            expected = session.get("_csrf_token", "")
            submitted = request.form.get("csrf_token", "")
            if not expected or not hmac.compare_digest(expected, submitted):
                db = get_db(app)
                log_audit(
                    db,
                    session.get("username", "anonymous"),
                    session.get("role", "NONE"),
                    "CSRF_FAILED",
                    request.path,
                    "DENY",
                    "Invalid or missing CSRF token",
                )
                abort(403)

    @app.after_request
    def add_security_headers(response):
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; style-src 'self' 'unsafe-inline'; "
            "form-action 'self'; frame-ancestors 'none'"
        )
        return response


def _register_error_handlers(app: Flask) -> None:
    """Render clean HTML error pages without leaking stack traces."""

    @app.errorhandler(403)
    def forbidden_error(_error):
        return (
            render_template(
                "error.html",
                code=403,
                title="403 — Akses Ditolak (Access Denied)",
                message="Anda tidak memiliki hak akses (role ADMIN diperlukan) untuk membuka atau mengubah resource ini.",
            ),
            403,
        )

    @app.errorhandler(404)
    def not_found_error(_error):
        return (
            render_template(
                "error.html",
                code=404,
                title="404 — Halaman Tidak Ditemukan",
                message="Resource atau data yang Anda minta tidak ditemukan.",
            ),
            404,
        )

    @app.errorhandler(500)
    def internal_error(_error):
        return (
            render_template(
                "error.html",
                code=500,
                title="500 — Kesalahan Server",
                message="Terjadi kesalahan internal saat memproses permintaan Anda.",
            ),
            500,
        )


def _register_routes(app: Flask) -> None:
    """Register authentication, dashboard, CRUD, admin, and health routes."""

    def login_required(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            if not session.get("user_id") or not session.get("role"):
                next_url = request.path if _is_safe_next_url(request.path) else None
                return redirect(url_for("login", next=next_url))
            return view(*args, **kwargs)

        return wrapped

    def role_required(*allowed_roles: str):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                role = session.get("role", "NONE")
                if role not in allowed_roles:
                    db = get_db(app)
                    log_audit(
                        db,
                        session.get("username", "anonymous"),
                        role,
                        "ACCESS_DENIED",
                        request.path,
                        "DENY",
                        f"Role {role} blocked from {request.method} {request.path}",
                    )
                    abort(403)
                return view(*args, **kwargs)

            return wrapped

        return decorator

    @app.get("/health")
    def health():
        try:
            db = get_db(app)
            db.execute("SELECT 1").fetchone()
            return jsonify({"status": "ok"}), 200
        except sqlite3.Error:
            return jsonify({"status": "error"}), 503

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if session.get("user_id") and request.method == "GET":
            return redirect(url_for("dashboard"))

        if request.method == "POST":
            username = request.form.get("username", "").strip()
            password = request.form.get("password", "")
            db = get_db(app)
            user = db.execute(
                "SELECT id, username, password_hash, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()

            if user is None or not check_password_hash(user["password_hash"], password):
                log_audit(
                    db,
                    username or "unknown",
                    "NONE",
                    "LOGIN_FAILED",
                    "/login",
                    "DENY",
                    "Invalid username or password",
                )
                flash("Username atau password salah.", "error")
                return render_template("login.html"), 401

            csrf_token = secrets.token_urlsafe(32)
            session.clear()
            session.permanent = True
            session["_csrf_token"] = csrf_token
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            log_audit(
                db,
                user["username"],
                user["role"],
                "LOGIN_SUCCESS",
                "/login",
                "ALLOW",
                "User authenticated",
            )
            next_target = request.args.get("next") or request.form.get("next")
            if _is_safe_next_url(next_target):
                return redirect(next_target)
            return redirect(url_for("dashboard"))

        return render_template("login.html")

    @app.post("/logout")
    @login_required
    def logout():
        db = get_db(app)
        log_audit(
            db,
            session.get("username", "unknown"),
            session.get("role", "NONE"),
            "LOGOUT",
            "/logout",
            "ALLOW",
            "User signed out",
        )
        session.clear()
        flash("Anda berhasil logout.", "success")
        return redirect(url_for("login"))

    @app.get("/")
    @login_required
    def dashboard():
        db = get_db(app)
        metrics = {
            "total_books": db.execute("SELECT COUNT(*) FROM books").fetchone()[0],
            "total_stock": db.execute("SELECT COALESCE(SUM(stock), 0) FROM books").fetchone()[0],
            "total_members": db.execute("SELECT COUNT(*) FROM members").fetchone()[0],
            "active_loans": db.execute(
                "SELECT COUNT(*) FROM loans WHERE status = 'BORROWED'"
            ).fetchone()[0],
        }
        recent_loans = db.execute(
            """
            SELECT l.id, b.title AS book_title, m.name AS member_name,
                   l.borrow_date, l.return_date, l.status
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            ORDER BY l.id DESC
            LIMIT 5
            """
        ).fetchall()
        return render_template("dashboard.html", metrics=metrics, recent_loans=recent_loans)

    # ---------------- BOOKS (BUKU) ----------------
    @app.get("/books")
    @login_required
    def list_books():
        db = get_db(app)
        query = request.args.get("q", "").strip()
        if query:
            pattern = f"%{query}%"
            books = db.execute(
                """
                SELECT id, title, author, isbn, stock, created_at
                FROM books
                WHERE title LIKE ? OR author LIKE ? OR isbn LIKE ?
                ORDER BY id DESC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        else:
            books = db.execute(
                "SELECT id, title, author, isbn, stock, created_at FROM books ORDER BY id DESC"
            ).fetchall()
        return render_template("books.html", books=books, query=query, edit_book=None)

    @app.post("/books/create")
    @login_required
    @role_required("ADMIN")
    def create_book():
        parsed = _validate_book_form(request.form)
        if parsed is None:
            return redirect(url_for("list_books"))
        title, author, isbn, stock = parsed

        db = get_db(app)
        try:
            db.execute(
                "INSERT INTO books (title, author, isbn, stock) VALUES (?, ?, ?, ?)",
                (title, author, isbn, stock),
            )
            log_audit(
                db,
                session["username"],
                session["role"],
                "CRUD_CREATE",
                "/books/create",
                "SUCCESS",
                f"Created book ISBN={isbn}",
            )
            flash("Buku berhasil ditambahkan.", "success")
        except sqlite3.IntegrityError:
            db.rollback()
            flash("ISBN sudah terdaftar.", "error")
        return redirect(url_for("list_books"))

    @app.route("/books/<int:book_id>/edit", methods=["GET", "POST"])
    @login_required
    @role_required("ADMIN")
    def edit_book(book_id: int):
        db = get_db(app)
        book = db.execute(
            "SELECT id, title, author, isbn, stock FROM books WHERE id = ?",
            (book_id,),
        ).fetchone()
        if book is None:
            abort(404)

        if request.method == "POST":
            parsed = _validate_book_form(request.form)
            if parsed is None:
                return redirect(url_for("edit_book", book_id=book_id))
            title, author, isbn, stock = parsed

            try:
                db.execute(
                    "UPDATE books SET title = ?, author = ?, isbn = ?, stock = ? WHERE id = ?",
                    (title, author, isbn, stock, book_id),
                )
                log_audit(
                    db,
                    session["username"],
                    session["role"],
                    "CRUD_UPDATE",
                    f"/books/{book_id}/edit",
                    "SUCCESS",
                    f"Updated book id={book_id}",
                )
                flash("Data buku berhasil diperbarui.", "success")
                return redirect(url_for("list_books"))
            except sqlite3.IntegrityError:
                db.rollback()
                flash("ISBN sudah terdaftar pada buku lain.", "error")
                return redirect(url_for("edit_book", book_id=book_id))

        books = db.execute(
            "SELECT id, title, author, isbn, stock, created_at FROM books ORDER BY id DESC"
        ).fetchall()
        return render_template("books.html", books=books, query="", edit_book=book)

    @app.post("/books/<int:book_id>/delete")
    @login_required
    @role_required("ADMIN")
    def delete_book(book_id: int):
        db = get_db(app)
        book = db.execute("SELECT id FROM books WHERE id = ?", (book_id,)).fetchone()
        if book is None:
            abort(404)

        try:
            db.execute("DELETE FROM books WHERE id = ?", (book_id,))
            log_audit(
                db,
                session["username"],
                session["role"],
                "CRUD_DELETE",
                f"/books/{book_id}/delete",
                "SUCCESS",
                f"Deleted book id={book_id}",
            )
            flash("Buku berhasil dihapus.", "success")
        except sqlite3.IntegrityError:
            db.rollback()
            flash(
                "Buku tidak dapat dihapus karena masih tercatat pada riwayat peminjaman.",
                "error",
            )
        return redirect(url_for("list_books"))

    # ---------------- MEMBERS (ANGGOTA) ----------------
    @app.get("/members")
    @login_required
    def list_members():
        db = get_db(app)
        query = request.args.get("q", "").strip()
        if query:
            pattern = f"%{query}%"
            members = db.execute(
                """
                SELECT id, name, email, member_code, created_at
                FROM members
                WHERE name LIKE ? OR email LIKE ? OR member_code LIKE ?
                ORDER BY id DESC
                """,
                (pattern, pattern, pattern),
            ).fetchall()
        else:
            members = db.execute(
                "SELECT id, name, email, member_code, created_at FROM members ORDER BY id DESC"
            ).fetchall()
        return render_template("members.html", members=members, query=query, edit_member=None)

    @app.post("/members/create")
    @login_required
    @role_required("ADMIN")
    def create_member():
        parsed = _validate_member_form(request.form)
        if parsed is None:
            return redirect(url_for("list_members"))
        name, email, member_code = parsed

        db = get_db(app)
        try:
            db.execute(
                "INSERT INTO members (name, email, member_code) VALUES (?, ?, ?)",
                (name, email, member_code),
            )
            log_audit(
                db,
                session["username"],
                session["role"],
                "CRUD_CREATE",
                "/members/create",
                "SUCCESS",
                f"Created member code={member_code}",
            )
            flash("Anggota berhasil ditambahkan.", "success")
        except sqlite3.IntegrityError:
            db.rollback()
            flash("Email atau kode anggota sudah terdaftar.", "error")
        return redirect(url_for("list_members"))

    @app.route("/members/<int:member_id>/edit", methods=["GET", "POST"])
    @login_required
    @role_required("ADMIN")
    def edit_member(member_id: int):
        db = get_db(app)
        member = db.execute(
            "SELECT id, name, email, member_code FROM members WHERE id = ?",
            (member_id,),
        ).fetchone()
        if member is None:
            abort(404)

        if request.method == "POST":
            parsed = _validate_member_form(request.form)
            if parsed is None:
                return redirect(url_for("edit_member", member_id=member_id))
            name, email, member_code = parsed

            try:
                db.execute(
                    "UPDATE members SET name = ?, email = ?, member_code = ? WHERE id = ?",
                    (name, email, member_code, member_id),
                )
                log_audit(
                    db,
                    session["username"],
                    session["role"],
                    "CRUD_UPDATE",
                    f"/members/{member_id}/edit",
                    "SUCCESS",
                    f"Updated member id={member_id}",
                )
                flash("Data anggota berhasil diperbarui.", "success")
                return redirect(url_for("list_members"))
            except sqlite3.IntegrityError:
                db.rollback()
                flash("Email atau kode anggota sudah terdaftar.", "error")
                return redirect(url_for("edit_member", member_id=member_id))

        members = db.execute(
            "SELECT id, name, email, member_code, created_at FROM members ORDER BY id DESC"
        ).fetchall()
        return render_template("members.html", members=members, query="", edit_member=member)

    @app.post("/members/<int:member_id>/delete")
    @login_required
    @role_required("ADMIN")
    def delete_member(member_id: int):
        db = get_db(app)
        member = db.execute("SELECT id FROM members WHERE id = ?", (member_id,)).fetchone()
        if member is None:
            abort(404)

        try:
            db.execute("DELETE FROM members WHERE id = ?", (member_id,))
            log_audit(
                db,
                session["username"],
                session["role"],
                "CRUD_DELETE",
                f"/members/{member_id}/delete",
                "SUCCESS",
                f"Deleted member id={member_id}",
            )
            flash("Anggota berhasil dihapus.", "success")
        except sqlite3.IntegrityError:
            db.rollback()
            flash(
                "Anggota tidak dapat dihapus karena masih tercatat pada riwayat peminjaman.",
                "error",
            )
        return redirect(url_for("list_members"))

    # ---------------- LOANS (PEMINJAMAN) ----------------
    @app.get("/loans")
    @login_required
    def list_loans():
        db = get_db(app)
        loans = db.execute(
            """
            SELECT l.id, l.book_id, l.member_id, b.title AS book_title,
                   m.name AS member_name, m.member_code, l.borrow_date, l.return_date, l.status
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            ORDER BY l.id DESC
            """
        ).fetchall()

        books = []
        members = []
        if session.get("role") == "ADMIN":
            books = db.execute(
                "SELECT id, title, stock FROM books ORDER BY title ASC"
            ).fetchall()
            members = db.execute(
                "SELECT id, name, member_code FROM members ORDER BY name ASC"
            ).fetchall()

        return render_template(
            "loans.html",
            loans=loans,
            books=books,
            members=members,
            edit_loan=None,
            today=date.today().isoformat(),
        )

    @app.post("/loans/create")
    @login_required
    @role_required("ADMIN")
    def create_loan():
        raw_book_id = request.form.get("book_id", "").strip()
        raw_member_id = request.form.get("member_id", "").strip()
        borrow_date_str = request.form.get("borrow_date", "").strip()

        if not raw_book_id.isdigit() or not raw_member_id.isdigit():
            flash("Pilih buku dan anggota yang valid.", "error")
            return redirect(url_for("list_loans"))

        borrow_date = _parse_iso_date(borrow_date_str)
        if borrow_date is None:
            flash("Format tanggal pinjam harus YYYY-MM-DD.", "error")
            return redirect(url_for("list_loans"))

        book_id = int(raw_book_id)
        member_id = int(raw_member_id)
        db = get_db(app)

        book = db.execute("SELECT id, stock FROM books WHERE id = ?", (book_id,)).fetchone()
        member = db.execute("SELECT id FROM members WHERE id = ?", (member_id,)).fetchone()
        if book is None or member is None:
            flash("Buku atau anggota tidak ditemukan.", "error")
            return redirect(url_for("list_loans"))

        cursor = db.execute(
            "UPDATE books SET stock = stock - 1 WHERE id = ? AND stock > 0",
            (book_id,),
        )
        if cursor.rowcount == 0:
            db.rollback()
            flash("Stok buku habis, tidak dapat dipinjam.", "error")
            return redirect(url_for("list_loans"))

        db.execute(
            """
            INSERT INTO loans (book_id, member_id, borrow_date, status)
            VALUES (?, ?, ?, 'BORROWED')
            """,
            (book_id, member_id, borrow_date.isoformat()),
        )
        log_audit(
            db,
            session["username"],
            session["role"],
            "CRUD_CREATE",
            "/loans/create",
            "SUCCESS",
            f"Borrowed book_id={book_id} by member_id={member_id}",
        )
        flash("Peminjaman berhasil dicatat.", "success")
        return redirect(url_for("list_loans"))

    @app.post("/loans/<int:loan_id>/return")
    @login_required
    @role_required("ADMIN")
    def return_loan(loan_id: int):
        db = get_db(app)
        loan = db.execute(
            "SELECT id, book_id, status FROM loans WHERE id = ?",
            (loan_id,),
        ).fetchone()
        if loan is None:
            abort(404)

        if loan["status"] != "BORROWED":
            flash("Peminjaman ini sudah dikembalikan sebelumnya.", "error")
            return redirect(url_for("list_loans"))

        db.execute(
            "UPDATE loans SET status = 'RETURNED', return_date = ? WHERE id = ?",
            (date.today().isoformat(), loan_id),
        )
        db.execute("UPDATE books SET stock = stock + 1 WHERE id = ?", (loan["book_id"],))
        log_audit(
            db,
            session["username"],
            session["role"],
            "CRUD_UPDATE",
            f"/loans/{loan_id}/return",
            "SUCCESS",
            f"Returned loan id={loan_id}",
        )
        flash("Buku berhasil dikembalikan.", "success")
        return redirect(url_for("list_loans"))

    @app.route("/loans/<int:loan_id>/edit", methods=["GET", "POST"])
    @login_required
    @role_required("ADMIN")
    def edit_loan(loan_id: int):
        db = get_db(app)
        loan = db.execute(
            """
            SELECT l.id, l.book_id, l.member_id, b.title AS book_title,
                   m.name AS member_name, l.borrow_date, l.return_date, l.status
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            WHERE l.id = ?
            """,
            (loan_id,),
        ).fetchone()
        if loan is None:
            abort(404)

        if request.method == "POST":
            borrow_str = request.form.get("borrow_date", "").strip()
            return_str = request.form.get("return_date", "").strip()
            new_status = request.form.get("status", "").strip()

            borrow_dt = _parse_iso_date(borrow_str)
            if borrow_dt is None or new_status not in {"BORROWED", "RETURNED"}:
                flash("Tanggal pinjam atau status peminjaman tidak valid.", "error")
                return redirect(url_for("edit_loan", loan_id=loan_id))

            return_dt: date | None = None
            if return_str:
                return_dt = _parse_iso_date(return_str)
                if return_dt is None or return_dt < borrow_dt:
                    flash("Tanggal kembali tidak valid atau lebih awal dari tanggal pinjam.", "error")
                    return redirect(url_for("edit_loan", loan_id=loan_id))

            if new_status == "RETURNED" and return_dt is None:
                return_dt = date.today()
            if new_status == "BORROWED":
                return_dt = None

            if loan["status"] == "BORROWED" and new_status == "RETURNED":
                db.execute("UPDATE books SET stock = stock + 1 WHERE id = ?", (loan["book_id"],))
            elif loan["status"] == "RETURNED" and new_status == "BORROWED":
                cursor = db.execute(
                    "UPDATE books SET stock = stock - 1 WHERE id = ? AND stock > 0",
                    (loan["book_id"],),
                )
                if cursor.rowcount == 0:
                    db.rollback()
                    flash("Stok buku habis, status tidak dapat diubah ke BORROWED.", "error")
                    return redirect(url_for("edit_loan", loan_id=loan_id))

            db.execute(
                "UPDATE loans SET borrow_date = ?, return_date = ?, status = ? WHERE id = ?",
                (
                    borrow_dt.isoformat(),
                    return_dt.isoformat() if return_dt else None,
                    new_status,
                    loan_id,
                ),
            )
            log_audit(
                db,
                session["username"],
                session["role"],
                "CRUD_UPDATE",
                f"/loans/{loan_id}/edit",
                "SUCCESS",
                f"Updated loan id={loan_id} status={new_status}",
            )
            flash("Data peminjaman berhasil diperbarui.", "success")
            return redirect(url_for("list_loans"))

        loans = db.execute(
            """
            SELECT l.id, l.book_id, l.member_id, b.title AS book_title,
                   m.name AS member_name, m.member_code, l.borrow_date, l.return_date, l.status
            FROM loans l
            JOIN books b ON b.id = l.book_id
            JOIN members m ON m.id = l.member_id
            ORDER BY l.id DESC
            """
        ).fetchall()
        books = db.execute("SELECT id, title, stock FROM books ORDER BY title ASC").fetchall()
        members = db.execute("SELECT id, name, member_code FROM members ORDER BY name ASC").fetchall()
        return render_template(
            "loans.html",
            loans=loans,
            books=books,
            members=members,
            edit_loan=loan,
            today=date.today().isoformat(),
        )

    @app.post("/loans/<int:loan_id>/delete")
    @login_required
    @role_required("ADMIN")
    def delete_loan(loan_id: int):
        db = get_db(app)
        loan = db.execute(
            "SELECT id, book_id, status FROM loans WHERE id = ?",
            (loan_id,),
        ).fetchone()
        if loan is None:
            abort(404)

        if loan["status"] == "BORROWED":
            db.execute("UPDATE books SET stock = stock + 1 WHERE id = ?", (loan["book_id"],))

        db.execute("DELETE FROM loans WHERE id = ?", (loan_id,))
        log_audit(
            db,
            session["username"],
            session["role"],
            "CRUD_DELETE",
            f"/loans/{loan_id}/delete",
            "SUCCESS",
            f"Deleted loan id={loan_id}",
        )
        flash("Peminjaman berhasil dihapus.", "success")
        return redirect(url_for("list_loans"))

    # ---------------- ADMIN & AUDIT VIEW ----------------
    @app.get("/admin")
    @login_required
    @role_required("ADMIN")
    def admin_panel():
        db = get_db(app)
        users = db.execute(
            "SELECT id, username, role, created_at FROM users ORDER BY id ASC"
        ).fetchall()
        audit_logs = db.execute(
            """
            SELECT id, event_time, username, role, action, target, outcome, ip_address, detail
            FROM audit_logs
            ORDER BY id DESC
            LIMIT 50
            """
        ).fetchall()
        posture = {
            "runtime_user": _get_runtime_identity(),
            "session_cookie_httponly": app.config["SESSION_COOKIE_HTTPONLY"],
            "session_cookie_samesite": app.config["SESSION_COOKIE_SAMESITE"],
            "session_cookie_secure": app.config["SESSION_COOKIE_SECURE"],
            "database_path": app.config["DATABASE_PATH"],
        }
        return render_template(
            "admin.html",
            users=users,
            audit_logs=audit_logs,
            posture=posture,
        )


def create_app(config_override: dict[str, Any] | None = None) -> Flask:
    """Create and configure the hardened Sistem Perpustakaan Flask application."""
    app = Flask(__name__)

    secret_key = (
        (config_override or {}).get("SECRET_KEY")
        or os.environ.get("SECRET_KEY", "").strip()
    )
    if not secret_key:
        raise RuntimeError("Missing required environment variable: SECRET_KEY")

    db_path = (
        (config_override or {}).get("DATABASE_PATH")
        or os.environ.get("DATABASE_PATH", "").strip()
        or str(BASE_DIR / "data" / "library.db")
    )

    app.config.update(
        SECRET_KEY=secret_key,
        DATABASE_PATH=db_path,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        SESSION_COOKIE_SECURE=_parse_bool(os.environ.get("SESSION_COOKIE_SECURE"), False),
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
    )
    if config_override:
        app.config.update(config_override)

    app.teardown_appcontext(close_db)
    init_db(app)
    _register_security_hooks(app)
    _register_error_handlers(app)
    _register_routes(app)
    return app


if __name__ == "__main__":
    load_dotenv()
    application = create_app()
    bind_host = os.environ.get("FLASK_HOST", "127.0.0.1")
    bind_port = int(os.environ.get("FLASK_PORT", "5000"))
    application.run(host=bind_host, port=bind_port, debug=False)
