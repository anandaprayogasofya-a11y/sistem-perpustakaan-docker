from tests.conftest import extract_csrf_token


def _create_book(admin_client, title="Cloud Security 101", author="A. Pratama", isbn="978-602-001", stock="3"):
    html = admin_client.get("/books").get_data(as_text=True)
    token = extract_csrf_token(html)
    return admin_client.post(
        "/books/create",
        data={
            "title": title,
            "author": author,
            "isbn": isbn,
            "stock": stock,
            "csrf_token": token,
        },
        follow_redirects=True,
    )


def _create_member(admin_client, name="Budi Santoso", email="budi@kampus.ac.id", member_code="ANG-001"):
    html = admin_client.get("/members").get_data(as_text=True)
    token = extract_csrf_token(html)
    return admin_client.post(
        "/members/create",
        data={
            "name": name,
            "email": email,
            "member_code": member_code,
            "csrf_token": token,
        },
        follow_redirects=True,
    )


def test_dashboard_and_logout(admin_client):
    """Dashboard renders metrics and logout clears authenticated session."""
    dash = admin_client.get("/")
    assert dash.status_code == 200
    html = dash.get_data(as_text=True)
    assert "Dashboard Perpustakaan" in html

    token = extract_csrf_token(html)
    logout_resp = admin_client.post("/logout", data={"csrf_token": token}, follow_redirects=False)
    assert logout_resp.status_code == 302
    assert "/login" in logout_resp.headers["Location"]

    after_logout = admin_client.get("/", follow_redirects=False)
    assert after_logout.status_code == 302
    assert "/login" in after_logout.headers["Location"]


def test_books_crud_and_validation(admin_client, user_client):
    """ADMIN can create, read, search, update, delete books; USER can only read."""
    res = _create_book(admin_client)
    assert res.status_code == 200
    assert "Cloud Security 101" in res.get_data(as_text=True)

    # USER can view and search books
    user_view = user_client.get("/books?q=Cloud")
    assert user_view.status_code == 200
    assert "Cloud Security 101" in user_view.get_data(as_text=True)
    assert "Tambah Buku" not in user_view.get_data(as_text=True)

    # Duplicate ISBN rejected cleanly
    dup = _create_book(admin_client, title="Duplicate Book", isbn="978-602-001", stock="2")
    assert dup.status_code == 200
    assert "ISBN sudah terdaftar" in dup.get_data(as_text=True)

    # Negative stock rejected cleanly
    neg = _create_book(admin_client, title="Bad Stock", isbn="978-602-002", stock="-1")
    assert neg.status_code == 200
    assert "Stok buku harus berupa angka 0 atau lebih" in neg.get_data(as_text=True)

    # Edit book
    edit_page = admin_client.get("/books/1/edit")
    assert edit_page.status_code == 200
    token = extract_csrf_token(edit_page.get_data(as_text=True))
    updated = admin_client.post(
        "/books/1/edit",
        data={
            "title": "Cloud Security Revised",
            "author": "A. Pratama",
            "isbn": "978-602-001",
            "stock": "5",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert updated.status_code == 200
    assert "Cloud Security Revised" in updated.get_data(as_text=True)

    # Delete unreferenced book
    token = extract_csrf_token(updated.get_data(as_text=True))
    deleted = admin_client.post("/books/1/delete", data={"csrf_token": token}, follow_redirects=True)
    assert deleted.status_code == 200
    assert "Cloud Security Revised" not in deleted.get_data(as_text=True)


def test_members_crud_and_validation(admin_client):
    """ADMIN can create, search, edit, and delete members with email/code validation."""
    res = _create_member(admin_client)
    assert res.status_code == 200
    assert "Budi Santoso" in res.get_data(as_text=True)

    bad_email = _create_member(admin_client, name="Invalid", email="not-an-email", member_code="ANG-002")
    assert "Format email tidak valid" in bad_email.get_data(as_text=True)

    dup_code = _create_member(admin_client, name="Dup", email="dup@kampus.ac.id", member_code="ANG-001")
    assert "Email atau kode anggota sudah terdaftar" in dup_code.get_data(as_text=True)

    edit_page = admin_client.get("/members/1/edit")
    assert edit_page.status_code == 200
    token = extract_csrf_token(edit_page.get_data(as_text=True))
    updated = admin_client.post(
        "/members/1/edit",
        data={
            "name": "Budi Santoso S.Kom",
            "email": "budi@kampus.ac.id",
            "member_code": "ANG-001",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert "Budi Santoso S.Kom" in updated.get_data(as_text=True)

    token = extract_csrf_token(updated.get_data(as_text=True))
    deleted = admin_client.post("/members/1/delete", data={"csrf_token": token}, follow_redirects=True)
    assert "Budi Santoso S.Kom" not in deleted.get_data(as_text=True)


def test_loans_lifecycle_and_stock_integrity(admin_client, user_client):
    """Loan creation/return/edit/delete keeps book stock accurate and protects FK references."""
    _create_book(admin_client, title="Docker Praktis", author="R. Wijaya", isbn="978-602-777", stock="1")
    _create_member(admin_client, name="Siti Aminah", email="siti@kampus.ac.id", member_code="ANG-007")

    loans_page = admin_client.get("/loans")
    token = extract_csrf_token(loans_page.get_data(as_text=True))

    # Borrow last copy (stock 1 -> 0)
    borrowed = admin_client.post(
        "/loans/create",
        data={
            "book_id": "1",
            "member_id": "1",
            "borrow_date": "2026-12-11",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert borrowed.status_code == 200
    assert "BORROWED" in borrowed.get_data(as_text=True)

    # Attempt second loan when stock is 0 -> rejected
    token = extract_csrf_token(borrowed.get_data(as_text=True))
    out_of_stock = admin_client.post(
        "/loans/create",
        data={
            "book_id": "1",
            "member_id": "1",
            "borrow_date": "2026-12-11",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert "Stok buku habis" in out_of_stock.get_data(as_text=True)

    # Attempting to delete referenced book or member fails cleanly
    book_token = extract_csrf_token(admin_client.get("/books").get_data(as_text=True))
    del_book = admin_client.post("/books/1/delete", data={"csrf_token": book_token}, follow_redirects=True)
    assert "masih tercatat pada riwayat peminjaman" in del_book.get_data(as_text=True)

    # USER can read /loans without action buttons
    user_loans = user_client.get("/loans")
    assert user_loans.status_code == 200
    assert "Docker Praktis" in user_loans.get_data(as_text=True)
    assert "Catat Peminjaman" not in user_loans.get_data(as_text=True)

    # Return loan -> stock becomes 1 again
    token = extract_csrf_token(admin_client.get("/loans").get_data(as_text=True))
    returned = admin_client.post("/loans/1/return", data={"csrf_token": token}, follow_redirects=True)
    assert "RETURNED" in returned.get_data(as_text=True)

    # Delete returned loan
    token = extract_csrf_token(returned.get_data(as_text=True))
    deleted_loan = admin_client.post("/loans/1/delete", data={"csrf_token": token}, follow_redirects=True)
    assert "Peminjaman berhasil dihapus" in deleted_loan.get_data(as_text=True)


def test_admin_page_shows_audit_logs_and_hides_hashes(admin_client):
    """ADMIN /admin view renders users and audit logs without exposing password hashes."""
    res = admin_client.get("/admin")
    assert res.status_code == 200
    html = res.get_data(as_text=True)
    assert "Security Audit" in html
    assert "LOGIN_SUCCESS" in html
    assert "scrypt:" not in html
    assert "pbkdf2:" not in html


def test_edit_loan_and_not_found_error_pages(admin_client):
    """ADMIN can edit loan status/dates with validation and 404 renders cleanly."""
    _create_book(admin_client, title="Zero Trust Guide", author="N. Sari", isbn="978-602-888", stock="1")
    _create_member(admin_client, name="Rina Putri", email="rina@kampus.ac.id", member_code="ANG-088")

    token = extract_csrf_token(admin_client.get("/loans").get_data(as_text=True))
    admin_client.post(
        "/loans/create",
        data={"book_id": "1", "member_id": "1", "borrow_date": "2026-12-10", "csrf_token": token},
        follow_redirects=True,
    )

    edit_page = admin_client.get("/loans/1/edit")
    assert edit_page.status_code == 200
    token = extract_csrf_token(edit_page.get_data(as_text=True))

    bad_dates = admin_client.post(
        "/loans/1/edit",
        data={
            "borrow_date": "2026-12-10",
            "return_date": "2026-12-01",
            "status": "RETURNED",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert "lebih awal dari tanggal pinjam" in bad_dates.get_data(as_text=True)

    valid_edit = admin_client.post(
        "/loans/1/edit",
        data={
            "borrow_date": "2026-12-10",
            "return_date": "2026-12-11",
            "status": "RETURNED",
            "csrf_token": token,
        },
        follow_redirects=True,
    )
    assert valid_edit.status_code == 200
    assert "RETURNED" in valid_edit.get_data(as_text=True)

    missing_book = admin_client.get("/books/999/edit")
    assert missing_book.status_code == 404
    assert "404" in missing_book.get_data(as_text=True)
