import io
import os
import re
import shutil
import tempfile
import unittest

from app import create_app, crypto
from app.cli import seed_database
from app.db import connect


class CryptoTests(unittest.TestCase):
    def roundtrip(self, data, chunk=crypto.DEFAULT_CHUNK):
        out = io.BytesIO()
        crypto.encrypt_stream(io.BytesIO(data), out, "pw-12345", {"name": "a.bin"}, n_log2=10, chunk_size=chunk)
        return out.getvalue()

    def decrypt(self, blob, pw="pw-12345"):
        out = io.BytesIO()
        meta = crypto.decrypt_stream(io.BytesIO(blob), out, pw)
        return meta, out.getvalue()

    def test_roundtrip_sizes(self):
        for size in (0, 1, 99, 100, 101, 1000):
            data = os.urandom(size)
            meta, plain = self.decrypt(self.roundtrip(data, chunk=100))
            self.assertEqual(plain, data, size)
            self.assertEqual(meta["name"], "a.bin")

    def test_wrong_password(self):
        with self.assertRaises(crypto.DecryptionError):
            self.decrypt(self.roundtrip(b"secret"), pw="nope")

    def test_tamper_detected(self):
        blob = bytearray(self.roundtrip(b"x" * 500, chunk=100))
        blob[-5] ^= 1
        with self.assertRaises(crypto.CryptoError):
            self.decrypt(bytes(blob))

    def test_truncation_detected(self):
        blob = self.roundtrip(os.urandom(500), chunk=100)
        for cut in (len(blob) - 10, 20, 0):
            with self.assertRaises(crypto.CryptoError):
                self.decrypt(blob[:cut])

    def test_dropping_whole_chunk_detected(self):
        blob = self.roundtrip(os.urandom(300), chunk=100)
        # remove the last record entirely (4-byte length + 116 bytes of ciphertext)
        with self.assertRaises(crypto.CryptoError):
            self.decrypt(blob[:-(4 + 100 + 16)])

    def test_not_a_vault_file(self):
        with self.assertRaises(crypto.InvalidFormatError):
            self.decrypt(b"hello world" * 10)

    def test_unique_output(self):
        self.assertNotEqual(self.roundtrip(b"same"), self.roundtrip(b"same"))


class AppTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.app = create_app({
            "TESTING": True, "SECRET_KEY": "test-secret",
            "DATABASE_PATH": os.path.join(self.tmp, "t.db"),
            "STORAGE_DIR": os.path.join(self.tmp, "vault"),
            "SCRYPT_N_LOG2": 14, "SESSION_COOKIE_SECURE": False,
            "MAX_UPLOAD_MB": 1, "MAX_LOGIN_ATTEMPTS": 3,
        })
        os.makedirs(self.app.config["STORAGE_DIR"], exist_ok=True)
        self.client = self.app.test_client()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def token(self, client=None, path="/login"):
        html = (client or self.client).get(path).get_data(as_text=True)
        return re.search(r'name="csrf-token" content="([^"]+)"', html).group(1)

    def register(self, client, email="a@example.com", pw="Passw0rd-long", name="Alice"):
        t = self.token(client, "/register")
        return client.post("/register", data={"name": name, "email": email, "password": pw,
                                              "confirm_password": pw, "csrf_token": t})

    def login(self, client, email="a@example.com", pw="Passw0rd-long"):
        t = self.token(client)
        return client.post("/login", data={"email": email, "password": pw, "csrf_token": t})

    def signed_in(self, email="a@example.com", name="Alice"):
        c = self.app.test_client()
        self.register(c, email=email, name=name)
        self.login(c, email=email)
        return c

    def encrypt(self, c, data=b"hello vault", name="note.txt", pw="file-pass-123"):
        t = self.token(c, "/encrypt")
        return c.post("/api/encrypt", data={"file": (io.BytesIO(data), name), "password": pw,
                                             "confirm_password": pw, "label": "demo"},
                      headers={"X-CSRF-Token": t}, content_type="multipart/form-data")


class AuthTests(AppTestCase):
    def test_public_pages(self):
        for path in ("/", "/login", "/register", "/health"):
            self.assertEqual(self.client.get(path).status_code, 200, path)

    def test_protected_redirect_and_api_401(self):
        r = self.client.get("/dashboard")
        self.assertEqual(r.status_code, 302)
        self.assertIn("/login", r.headers["Location"])
        self.assertEqual(self.client.get("/api/files").status_code, 401)

    def test_register_validation(self):
        r = self.register(self.client, pw="short")
        self.assertIn(b"at least 10", r.get_data())
        self.assertEqual(self.register(self.client).status_code, 302)
        self.assertIn(b"already exists", self.register(self.client).get_data())

    def test_login_logout_flow(self):
        self.register(self.client)
        self.assertEqual(self.login(self.client).status_code, 302)
        self.assertEqual(self.client.get("/dashboard").status_code, 200)
        t = self.token(self.client, "/dashboard")
        self.client.post("/logout", data={"csrf_token": t})
        self.assertEqual(self.client.get("/dashboard").status_code, 302)

    def test_csrf_required(self):
        self.assertEqual(self.client.post("/login", data={"email": "a", "password": "b"}).status_code, 400)

    def test_wrong_password_and_lockout(self):
        self.register(self.client)
        for _ in range(3):
            self.assertEqual(self.login(self.client, pw="wrong-pass-1").status_code, 401)
        r = self.login(self.client)  # correct password but locked
        self.assertEqual(r.status_code, 429)

    def test_open_redirect_blocked(self):
        self.register(self.client)
        t = self.token(self.client)
        r = self.client.post("/login?next=//evil.example", data={"email": "a@example.com",
                             "password": "Passw0rd-long", "csrf_token": t})
        self.assertTrue(r.headers["Location"].endswith("/dashboard"))

    def test_security_headers(self):
        h = self.client.get("/").headers
        self.assertIn("default-src 'self'", h["Content-Security-Policy"])
        self.assertEqual(h["X-Frame-Options"], "DENY")

    def test_404_pages(self):
        self.assertEqual(self.client.get("/nope").status_code, 404)
        c = self.signed_in()
        r = c.get("/api/files/999")
        self.assertEqual(r.status_code, 404)
        self.assertIn("error", r.get_json())


class VaultTests(AppTestCase):
    def test_all_app_pages_render(self):
        c = self.signed_in()
        for path in ("/dashboard", "/encrypt", "/decrypt", "/vault", "/activity", "/profile"):
            self.assertEqual(c.get(path).status_code, 200, path)
        self.assertEqual(c.get("/admin").status_code, 403)

    def test_encrypt_list_download_decrypt_verify_delete(self):
        c = self.signed_in()
        r = self.encrypt(c, b"top secret contents", "plan.txt")
        self.assertEqual(r.status_code, 201, r.get_data())
        f = r.get_json()["file"]
        self.assertEqual(f["name"], "plan.txt")

        lst = c.get("/api/files?q=plan").get_json()
        self.assertEqual(lst["total"], 1)
        self.assertEqual(c.get("/api/files?q=zzz").get_json()["total"], 0)

        enc = c.get(f"/api/files/{f['id']}/download")
        self.assertEqual(enc.status_code, 200)
        self.assertTrue(enc.data.startswith(b"CVLT"))
        self.assertNotIn(b"top secret", enc.data)

        t = self.token(c, "/vault")
        H = {"X-CSRF-Token": t}
        bad = c.post(f"/api/files/{f['id']}/decrypt", json={"password": "wrong-one"}, headers=H)
        self.assertEqual(bad.status_code, 400)
        good = c.post(f"/api/files/{f['id']}/decrypt", json={"password": "file-pass-123"}, headers=H)
        self.assertEqual(good.status_code, 200)
        self.assertEqual(good.data, b"top secret contents")
        self.assertIn("plan.txt", good.headers["Content-Disposition"])

        self.assertTrue(c.post(f"/api/files/{f['id']}/verify", headers=H).get_json()["ok"])
        up = c.patch(f"/api/files/{f['id']}", json={"label": "Renamed"}, headers=H)
        self.assertEqual(up.get_json()["file"]["label"], "Renamed")
        self.assertEqual(c.delete(f"/api/files/{f['id']}", headers=H).status_code, 200)
        self.assertEqual(c.get("/api/files").get_json()["total"], 0)

    def test_decrypt_uploaded_file(self):
        c = self.signed_in()
        f = self.encrypt(c, b"payload", "doc.bin").get_json()["file"]
        blob = c.get(f"/api/files/{f['id']}/download").data
        t = self.token(c, "/decrypt")
        r = c.post("/api/decrypt", data={"file": (io.BytesIO(blob), "doc.bin.cvault"), "password": "file-pass-123"},
                   headers={"X-CSRF-Token": t}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.data, b"payload")
        r = c.post("/api/decrypt", data={"file": (io.BytesIO(blob), "x.cvault"), "password": "bad-password"},
                   headers={"X-CSRF-Token": t}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)
        r = c.post("/api/decrypt", data={"file": (io.BytesIO(b"junk" * 20), "x.cvault"), "password": "x"},
                   headers={"X-CSRF-Token": t}, content_type="multipart/form-data")
        self.assertEqual(r.status_code, 400)

    def test_encrypt_validation(self):
        c = self.signed_in()
        t = self.token(c, "/encrypt")
        H = {"X-CSRF-Token": t}
        r = c.post("/api/encrypt", data={"password": "abcdefgh", "confirm_password": "abcdefgh"},
                   headers=H, content_type="multipart/form-data")
        self.assertEqual(r.get_json()["field"], "file")
        r = c.post("/api/encrypt", data={"file": (io.BytesIO(b"x"), "a.txt"), "password": "short", "confirm_password": "short"},
                   headers=H, content_type="multipart/form-data")
        self.assertEqual(r.get_json()["field"], "password")
        r = c.post("/api/encrypt", data={"file": (io.BytesIO(b"x"), "a.txt"), "password": "abcdefgh", "confirm_password": "abcdefgX"},
                   headers=H, content_type="multipart/form-data")
        self.assertEqual(r.get_json()["field"], "confirm_password")

    def test_upload_size_limit(self):
        c = self.signed_in()
        r = self.encrypt(c, os.urandom(2 * 1024 * 1024), "big.bin")
        self.assertEqual(r.status_code, 413)
        self.assertIn("error", r.get_json())

    def test_users_cannot_access_each_others_files(self):
        a = self.signed_in("a@example.com", "Alice")
        b = self.signed_in("b@example.com", "Bob")
        fid = self.encrypt(a).get_json()["file"]["id"]
        self.assertEqual(b.get(f"/api/files/{fid}").status_code, 404)
        self.assertEqual(b.get(f"/api/files/{fid}/download").status_code, 404)
        t = self.token(b, "/vault")
        self.assertEqual(b.delete(f"/api/files/{fid}", headers={"X-CSRF-Token": t}).status_code, 404)
        self.assertEqual(b.get("/api/files").get_json()["total"], 0)

    def test_profile_updates(self):
        c = self.signed_in()
        t = self.token(c, "/profile")
        H = {"X-CSRF-Token": t}
        self.assertEqual(c.patch("/api/profile", json={"name": "Alicia"}, headers=H).get_json()["name"], "Alicia")
        self.assertEqual(c.patch("/api/profile", json={"name": "A"}, headers=H).status_code, 400)
        bad = c.post("/api/profile/password", json={"current_password": "nope", "new_password": "NewPassw0rd!!", "confirm_password": "NewPassw0rd!!"}, headers=H)
        self.assertEqual(bad.status_code, 400)
        ok = c.post("/api/profile/password", json={"current_password": "Passw0rd-long", "new_password": "NewPassw0rd!!", "confirm_password": "NewPassw0rd!!"}, headers=H)
        self.assertEqual(ok.status_code, 200)
        fresh = self.app.test_client()
        self.assertEqual(self.login(fresh, pw="NewPassw0rd!!").status_code, 302)


class AdminTests(AppTestCase):
    def make_admin(self):
        c = self.signed_in("boss@example.com", "Boss")
        conn = connect(self.app.config["DATABASE_PATH"])
        conn.execute("UPDATE users SET role='admin' WHERE email='boss@example.com'")
        conn.commit(); conn.close()
        return c

    def test_admin_flow(self):
        admin = self.make_admin()
        user = self.signed_in("u@example.com", "User")
        self.encrypt(user)
        self.assertEqual(admin.get("/admin").status_code, 200)
        t = self.token(admin, "/admin"); H = {"X-CSRF-Token": t}
        conn = connect(self.app.config["DATABASE_PATH"])
        uid = conn.execute("SELECT id FROM users WHERE email='u@example.com'").fetchone()[0]
        conn.close()
        self.assertEqual(admin.patch(f"/api/admin/users/{uid}", json={"is_active": False}, headers=H).status_code, 200)
        self.assertEqual(self.login(self.app.test_client(), "u@example.com").status_code, 403)
        self.assertEqual(admin.delete(f"/api/admin/users/{uid}", headers=H).status_code, 200)
        self.assertFalse(os.path.exists(os.path.join(self.app.config["STORAGE_DIR"], str(uid))))

    def test_admin_cannot_self_modify_and_user_blocked(self):
        admin = self.make_admin()
        t = self.token(admin, "/admin"); H = {"X-CSRF-Token": t}
        conn = connect(self.app.config["DATABASE_PATH"])
        me = conn.execute("SELECT id FROM users WHERE email='boss@example.com'").fetchone()[0]
        conn.close()
        self.assertEqual(admin.delete(f"/api/admin/users/{me}", headers=H).status_code, 400)
        plain = self.signed_in("p@example.com", "Plain")
        tp = self.token(plain, "/profile")
        self.assertEqual(plain.delete(f"/api/admin/users/{me}", headers={"X-CSRF-Token": tp}).status_code, 403)


class SeedTests(AppTestCase):
    def test_seed_and_demo_login(self):
        seed_database(self.app)
        c = self.app.test_client()
        self.assertEqual(self.login(c, "demo@ciphervault.local", "Demo@12345").status_code, 302)
        items = c.get("/api/files").get_json()["items"]
        self.assertEqual(len(items), 3)
        t = self.token(c, "/vault")
        r = c.post(f"/api/files/{items[0]['id']}/decrypt", json={"password": "Vault@Demo1"}, headers={"X-CSRF-Token": t})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(self.login(self.app.test_client(), "admin@ciphervault.local", "Admin@12345").status_code, 302)


if __name__ == "__main__":
    unittest.main()
