"""Pengujian autentikasi: hashing bcrypt, sesi login, dan CRUD pengguna.

Jalankan dari folder proyek:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

_TMP = tempfile.TemporaryDirectory()
os.environ.setdefault("BERKELANA_DB", str(Path(_TMP.name) / "berkelana_auth_test.db"))

import auth  # noqa: E402  (environment harus diset sebelum import)
import database as db  # noqa: E402


class BasisUji(unittest.TestCase):
    def setUp(self) -> None:
        self._env_asli = os.environ.get("BERKELANA_DB")
        os.environ["BERKELANA_DB"] = str(Path(_TMP.name) / f"auth_{self.id()}.db")
        path = Path(os.environ["BERKELANA_DB"])
        for suffix in ("", "-wal", "-shm"):
            berkas = Path(str(path) + suffix)
            if berkas.exists():
                berkas.unlink()
        db.init_db(seed=False)

        self.session: dict = {}
        self._st_asli = auth.st
        auth.st = SimpleNamespace(session_state=self.session)

    def tearDown(self) -> None:
        db.set_pelaku(None)
        auth.st = self._st_asli
        if self._env_asli is None:
            os.environ.pop("BERKELANA_DB", None)
        else:
            os.environ["BERKELANA_DB"] = self._env_asli

    def akun(self, username: str = "athifah", password: str = "rahasia123") -> dict:
        return auth.buat_akun(username, password)


class UjiHashing(unittest.TestCase):
    def test_hash_tidak_sama_dengan_password(self) -> None:
        hash_pw = auth.hash_password("rahasia123")
        self.assertNotIn("rahasia123", hash_pw)
        self.assertTrue(hash_pw.startswith("$2b$"))

    def test_salt_acak_menghasilkan_hash_berbeda(self) -> None:
        self.assertNotEqual(
            auth.hash_password("rahasia123"),
            auth.hash_password("rahasia123"),
        )

    def test_verify_password(self) -> None:
        hash_pw = auth.hash_password("rahasia123")
        self.assertTrue(auth.verify_password("rahasia123", hash_pw))
        self.assertFalse(auth.verify_password("rahasiaSalah", hash_pw))

    def test_verify_password_hash_rusak_tidak_melempar(self) -> None:
        self.assertFalse(auth.verify_password("rahasia123", "bukan-hash"))

    def test_tolak_password_terlalu_pendek(self) -> None:
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.hash_password("pendek1")

    def test_tolak_password_lebih_dari_72_byte(self) -> None:
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.hash_password("a" * 73)


class UjiPengguna(BasisUji):
    def test_buat_akun_hash_password(self) -> None:
        pengguna = self.akun()
        tersimpan = db.cari_pengguna("athifah")
        self.assertIsNotNone(tersimpan)
        self.assertNotEqual(tersimpan["password_hash"], "rahasia123")
        self.assertTrue(auth.verify_password("rahasia123", tersimpan["password_hash"]))
        self.assertEqual(pengguna["username"], "athifah")

    def test_tolak_username_ganda_serta_huruf_besar(self) -> None:
        self.akun()
        with self.assertRaises(db.KesalahanBisnis):
            self.akun(username="ATHIFAH")

    def test_tolak_username_pola_terlarang(self) -> None:
        for username in ("ab", "spasi username", "nama@domai"):
            with self.assertRaises(db.KesalahanBisnis):
                self.akun(username=username)

    def test_ganti_password_mengubah_hash(self) -> None:
        pengguna = self.akun()
        auth.ganti_password(pengguna["id_user"], "rahasia123", "rahasia456")
        tersimpan = db.ambil_pengguna(pengguna["id_user"])
        self.assertTrue(auth.verify_password("rahasia456", tersimpan["password_hash"]))
        self.assertFalse(auth.verify_password("rahasia123", tersimpan["password_hash"]))

    def test_ganti_password_menolak_password_lama_salah(self) -> None:
        pengguna = self.akun()
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.ganti_password(pengguna["id_user"], "salahbanget", "rahasia456")

    def test_ganti_password_menolak_password_baru_sama_lama(self) -> None:
        pengguna = self.akun()
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.ganti_password(pengguna["id_user"], "rahasia123", "rahasia123")

    def _masuk_sebagai(self, pengguna: dict) -> None:
        self.session[auth.KUNCI_ID] = pengguna["id_user"]

    def test_reset_password_tanpa_sandi_lama(self) -> None:
        admin = auth.buat_akun("admin_uji", "rahasia123", peran="admin")
        pengguna = self.akun("budi")
        self._masuk_sebagai(admin)
        db.set_pelaku(admin["username"], auth.label_peran(admin["peran"]))

        auth.reset_password(pengguna["id_user"], "sandiBaru99")

        tersimpan = db.ambil_pengguna(pengguna["id_user"])
        self.assertTrue(auth.verify_password("sandiBaru99", tersimpan["password_hash"]))
        self.assertFalse(
            auth.verify_password("rahasia123", tersimpan["password_hash"])
        )
        self.assertEqual(db.daftar_log(batas=1)[0]["pelaku"], "admin_uji (Administrator)")

    def test_reset_password_hanya_untuk_administrator(self) -> None:
        target = self.akun("budi")
        for peran in ("petugas", "pimpinan"):
            with self.subTest(peran=peran):
                pelaku = auth.buat_akun(
                    f"akun_{peran}", "rahasia123", peran=peran
                )
                self._masuk_sebagai(pelaku)
                with self.assertRaises(auth.KesalahanAutentikasi):
                    auth.reset_password(target["id_user"], "sandiBaru99")

        hash_target = db.ambil_pengguna(target["id_user"])["password_hash"]
        self.assertTrue(auth.verify_password("rahasia123", hash_target))

    def test_reset_password_menolak_sesi_kosong(self) -> None:
        target = self.akun("budi")
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.reset_password(target["id_user"], "sandiBaru99")

    def test_reset_password_menolak_sandi_pendek(self) -> None:
        admin = auth.buat_akun("admin_uji", "rahasia123", peran="admin")
        pengguna = self.akun("budi")
        self._masuk_sebagai(admin)
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.reset_password(pengguna["id_user"], "pendek")

    def test_reset_password_menolak_akun_tidak_dikenal(self) -> None:
        admin = auth.buat_akun("admin_uji", "rahasia123", peran="admin")
        self._masuk_sebagai(admin)
        with self.assertRaises(db.KesalahanBisnis):
            auth.reset_password(99999, "rahasia456")

    def test_akun_terakhir_tidak_bisa_dinonaktifkan(self) -> None:
        pengguna = self.akun()
        with self.assertRaises(db.KesalahanBisnis):
            db.atur_status_pengguna(pengguna["id_user"], False)

    def test_akun_terakhir_tidak_bisa_dihapus(self) -> None:
        pengguna = self.akun()
        with self.assertRaises(db.KesalahanBisnis):
            db.hapus_pengguna(pengguna["id_user"])

    def test_nonaktifkan_akun_lain_berhasil(self) -> None:
        pertama = self.akun("athifah")
        kedua = self.akun("diza", "rahasia456")
        db.atur_status_pengguna(kedua["id_user"], False)
        self.assertEqual(db.jumlah_pengguna_aktif(), 1)
        self.assertFalse(db.ambil_pengguna(kedua["id_user"])["aktif"])
        self.assertTrue(db.ambil_pengguna(pertama["id_user"])["aktif"])

    def test_hapus_pengguna(self) -> None:
        self.akun("athifah")
        kedua = self.akun("diza", "rahasia456")
        db.hapus_pengguna(kedua["id_user"])
        self.assertIsNone(db.cari_pengguna("diza"))
        self.assertEqual(len(db.daftar_pengguna()), 1)

    def test_login_terakhir_tercatat(self) -> None:
        pengguna = self.akun()
        auth.login("athifah", "rahasia123")
        tersimpan = db.ambil_pengguna(pengguna["id_user"])
        self.assertIsNotNone(tersimpan["login_terakhir"])


class UjiSesi(BasisUji):
    def test_login_berhasil_membuka_sesi(self) -> None:
        self.akun()
        pengguna = auth.login("athifah", "rahasia123")
        self.assertEqual(auth.pengguna_sekarang(), "athifah")
        self.assertTrue(auth.sudah_login())
        self.assertEqual(self.session[auth.KUNCI_ID], pengguna["id_user"])

    def test_login_gagal_tidak_membuka_sesi(self) -> None:
        self.akun()
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.login("athifah", "salahbanget")
        self.assertFalse(auth.sudah_login())

    def test_login_gagal_username_tidak_dikenal(self) -> None:
        self.akun()
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.login("entah", "rahasia123")
        self.assertFalse(auth.sudah_login())

    def test_login_akun_nonaktif_ditolak(self) -> None:
        pengguna = self.akun("athifah")
        self.akun("diza", "rahasia456")
        db.atur_status_pengguna(pengguna["id_user"], False)
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.login("athifah", "rahasia123")
        self.assertFalse(auth.sudah_login())

    def test_logout_menutup_sesi(self) -> None:
        self.akun()
        auth.login("athifah", "rahasia123")
        auth.logout()
        self.assertFalse(auth.sudah_login())
        self.assertNotIn(auth.KUNCI_ID, self.session)


class UjiPeran(BasisUji):
    def test_akun_default_berperan_petugas(self) -> None:
        pengguna = self.akun()
        self.assertEqual(pengguna["peran"], "petugas")
        self.assertEqual(db.ambil_pengguna(pengguna["id_user"])["peran"], "petugas")

    def test_buat_akun_dengan_peran_admin(self) -> None:
        pengguna = auth.buat_akun("diza", "rahasia456", peran="admin")
        self.assertEqual(pengguna["peran"], "admin")

    def test_peran_tidak_dikenal_ditolak(self) -> None:
        with self.assertRaises(db.KesalahanBisnis):
            auth.buat_akun("diza", "rahasia456", peran="raja")

    def test_ubah_peran_pengguna(self) -> None:
        pengguna = self.akun("diza", "rahasia456")
        auth.buat_akun("athifah", "rahasia789", peran="admin")
        diubah = db.ubah_peran_pengguna(pengguna["id_user"], "pimpinan")
        self.assertEqual(diubah["peran"], "pimpinan")
        self.assertEqual(
            db.ambil_pengguna(pengguna["id_user"])["peran"], "pimpinan"
        )

    def test_admin_aktif_terakhir_tidak_bisa_diturunkan(self) -> None:
        admin = auth.buat_akun("athifah", "rahasia123", peran="admin")
        self.akun("diza", "rahasia456")
        with self.assertRaises(db.KesalahanBisnis):
            db.ubah_peran_pengguna(admin["id_user"], "petugas")

    def test_admin_aktif_terakhir_tidak_bisa_dinonaktifkan(self) -> None:
        admin = auth.buat_akun("athifah", "rahasia123", peran="admin")
        self.akun("diza", "rahasia456")
        with self.assertRaises(db.KesalahanBisnis):
            db.atur_status_pengguna(admin["id_user"], False)

    def test_admin_aktif_terakhir_tidak_bisa_dihapus(self) -> None:
        admin = auth.buat_akun("athifah", "rahasia123", peran="admin")
        self.akun("diza", "rahasia456")
        with self.assertRaises(db.KesalahanBisnis):
            db.hapus_pengguna(admin["id_user"])

    def test_sesi_menyimpan_peran(self) -> None:
        auth.buat_akun("diza", "rahasia456", peran="pimpinan")
        auth.login("diza", "rahasia456")
        self.assertEqual(auth.peran_sekarang(), "pimpinan")
        self.assertEqual(auth.label_peran(auth.peran_sekarang()), "Pimpinan")

    def test_logout_menutup_sesi(self) -> None:
        auth.buat_akun("diza", "rahasia456", peran="pimpinan")
        auth.login("diza", "rahasia456")
        auth.logout()
        self.assertEqual(auth.peran_sekarang(), "")
        self.assertFalse(auth.sudah_login())
        self.assertNotIn(auth.KUNCI_ID, self.session)

    def test_perubahan_peran_langsung_berlaku(self) -> None:
        petugas = auth.buat_akun("diza", "rahasia456", peran="petugas")
        auth.buat_akun("athifah", "rahasia789", peran="admin")
        auth.login("diza", "rahasia456")
        self.assertTrue(auth.boleh("kelola_data"))
        db.ubah_peran_pengguna(petugas["id_user"], "pimpinan")
        self.assertEqual(auth.peran_sekarang(), "pimpinan")
        self.assertFalse(auth.boleh("kelola_data"))
        self.assertTrue(auth.boleh("lihat_log"))

    def test_akun_dinonaktifkan_menutup_sesi(self) -> None:
        pengguna = auth.buat_akun("diza", "rahasia456", peran="petugas")
        auth.buat_akun("athifah", "rahasia789", peran="admin")
        auth.login("diza", "rahasia456")
        db.atur_status_pengguna(pengguna["id_user"], False)
        self.assertFalse(auth.sudah_login())
        self.assertEqual(auth.peran_sekarang(), "")
        self.assertNotIn(auth.KUNCI_ID, self.session)

    def test_akun_dihapus_menutup_sesi(self) -> None:
        pengguna = auth.buat_akun("diza", "rahasia456", peran="petugas")
        auth.buat_akun("athifah", "rahasia789", peran="admin")
        auth.login("diza", "rahasia456")
        db.hapus_pengguna(pengguna["id_user"])
        self.assertFalse(auth.sudah_login())
        self.assertEqual(auth.peran_sekarang(), "")

    def test_izin_per_aksi(self) -> None:
        harapan = {
            "admin": {
                "lihat_dashboard": True,
                "lihat_log": True,
                "kelola_data": True,
                "batal_pemesanan": True,
                "kelola_pengguna": True,
            },
            "petugas": {
                "lihat_dashboard": True,
                "lihat_log": True,
                "kelola_data": True,
                "batal_pemesanan": False,
                "kelola_pengguna": False,
            },
            "pimpinan": {
                "lihat_dashboard": True,
                "lihat_log": True,
                "kelola_data": False,
                "batal_pemesanan": False,
                "kelola_pengguna": False,
            },
        }
        for peran, aksi in harapan.items():
            auth.buat_akun(f"user_{peran}", "rahasia456", peran=peran)
            auth.login(f"user_{peran}", "rahasia456")
            for nama_aksi, diizinkan in aksi.items():
                self.assertEqual(
                    auth.boleh(nama_aksi),
                    diizinkan,
                    f"{peran} / {nama_aksi}",
                )
            auth.logout()


def _hash_pbkdf2_lama(password: str) -> str:
    salt = "00112233445566778899aabbccddeeff"
    hasil = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt), 200000
    ).hex()
    return f"pbkdf2_sha256$200000${salt}${hasil}"


class UjiPelakuLog(BasisUji):
    def test_log_mencatat_pelaku_dan_peran(self) -> None:
        self.akun("diza", "rahasia456")
        auth.login("diza", "rahasia456")
        self.assertEqual(
            db.daftar_log(batas=1)[0]["pelaku"], "diza (Petugas Loket)"
        )
        db.tambah_pelanggan("Pelaku Uji", "081377700001")
        self.assertEqual(
            db.daftar_log(batas=1)[0]["pelaku"], "diza (Petugas Loket)"
        )

    def test_log_tanpa_sesi_memakai_sistem(self) -> None:
        db.set_pelaku(None)
        db.tambah_pelanggan("Pelaku Sistem", "081377700002")
        self.assertEqual(db.daftar_log(batas=1)[0]["pelaku"], "sistem")


class UjiPendaftaran(BasisUji):
    def test_akun_pertama_menjadi_admin(self) -> None:
        self.assertTrue(auth.pendaftaran_terbuka())
        pengguna = auth.daftar_akun_awal("athifah", "rahasia123")
        self.assertEqual(pengguna["peran"], "admin")

    def test_pendaftaran_tertutup_setelah_ada_akun(self) -> None:
        auth.daftar_akun_awal("athifah", "rahasia123")
        self.assertFalse(auth.pendaftaran_terbuka())
        with self.assertRaises(auth.KesalahanAutentikasi):
            auth.daftar_akun_awal("diza", "rahasia456")
        self.assertIsNone(db.cari_pengguna("diza"))

    def test_admin_tetap_bisa_menambah_akun(self) -> None:
        auth.daftar_akun_awal("athifah", "rahasia123")
        baru = auth.buat_akun("diza", "rahasia456", peran="petugas")
        self.assertEqual(baru["peran"], "petugas")


class UjiHashLama(BasisUji):
    def test_verifikasi_hash_pbkdf2_lama(self) -> None:
        hash_lama = _hash_pbkdf2_lama("rahasia123")
        self.assertTrue(auth.verify_password("rahasia123", hash_lama))
        self.assertFalse(auth.verify_password("rahasiaSalah", hash_lama))

    def test_login_hash_lama_dinaikkan_ke_bcrypt(self) -> None:
        pengguna = self.akun()
        db.ubah_password_pengguna(
            pengguna["id_user"], _hash_pbkdf2_lama("rahasia123"), catat_log=False
        )
        auth.login("athifah", "rahasia123")
        tersimpan = db.ambil_pengguna(pengguna["id_user"])
        self.assertTrue(tersimpan["password_hash"].startswith("$2b$"))
        self.assertTrue(auth.sudah_login())


class UjiMigrasiPenggunaLama(unittest.TestCase):
    def test_tabel_pengguna_versi_lama_diselaraskan(self) -> None:
        tmp = tempfile.mkdtemp()
        path = Path(tmp) / "lama.db"
        env_asli = os.environ.get("BERKELANA_DB")
        os.environ["BERKELANA_DB"] = str(path)
        try:
            conn = sqlite3.connect(path)
            conn.executescript(
                """
                CREATE TABLE pengguna (
                    id_pengguna  INTEGER PRIMARY KEY AUTOINCREMENT,
                    username     TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    nama_lengkap TEXT NOT NULL,
                    peran        TEXT NOT NULL,
                    kata_sandi   TEXT NOT NULL,
                    aktif        INTEGER NOT NULL DEFAULT 1,
                    dibuat_pada  TEXT NOT NULL
                                 DEFAULT (datetime('now', 'localtime')),
                    terakhir_masuk TEXT
                );
                """
            )
            conn.execute(
                "INSERT INTO pengguna (username, nama_lengkap, peran, "
                "kata_sandi) VALUES (?, ?, ?, ?)",
                ("admin", "Administrator", "admin", _hash_pbkdf2_lama("admin123")),
            )
            conn.commit()
            conn.close()

            db.init_db(seed=False)

            pengguna = db.cari_pengguna("admin")
            self.assertIsNotNone(pengguna)
            self.assertIn("id_user", pengguna)
            self.assertIn("password_hash", pengguna)
            self.assertEqual(pengguna["peran"], "admin")
            self.assertTrue(auth.verify_password("admin123", pengguna["password_hash"]))
        finally:
            if env_asli is None:
                os.environ.pop("BERKELANA_DB", None)
            else:
                os.environ["BERKELANA_DB"] = env_asli


if __name__ == "__main__":
    unittest.main()
