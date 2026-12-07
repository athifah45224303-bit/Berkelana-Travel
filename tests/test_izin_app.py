"""Pengujian izin antarmuka Streamlit dengan AppTest.

Memastikan setiap peran hanya melihat menunya sendiri dan aksi tulis
(pembatalan pemesanan, kelola akun) tertutup bagi peran yang tidak berizin.

Jalankan dari folder proyek:
    python -m unittest discover -s tests -v
"""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault(
    "BERKELANA_DB", str(Path(tempfile.mkdtemp()) / "berkelana_app_test.db")
)

from streamlit.testing.v1 import AppTest  # noqa: E402

import auth  # noqa: E402
import database as db  # noqa: E402

ROOT = Path(__file__).resolve().parent.parent
SKRIP_APP = ROOT / "app.py"
SKRIP_HARNESS = ROOT / "tests" / "_harness_render.py"

MENU = {
    "admin": [
        "Dashboard",
        "Pelanggan",
        "Rute & Tarif",
        "Data Kursi",
        "Pemesanan Tiket",
        "Riwayat Pemesanan",
        "Log Aktivitas",
        "Kelola Pengguna",
        "Kreator",
    ],
    "petugas": [
        "Dashboard",
        "Pelanggan",
        "Rute & Tarif",
        "Data Kursi",
        "Pemesanan Tiket",
        "Riwayat Pemesanan",
        "Log Aktivitas",
        "Kreator",
    ],
    "pimpinan": [
        "Dashboard",
        "Riwayat Pemesanan",
        "Log Aktivitas",
        "Kreator",
    ],
}


class UjiIzinAplikasi(unittest.TestCase):
    def setUp(self) -> None:
        self._env_asli = os.environ.get("BERKELANA_DB")
        folder = Path(tempfile.mkdtemp())
        os.environ["BERKELANA_DB"] = str(folder / "aplikasi.db")
        db.init_db(seed=True)
        self.pengguna = {
            "admin": auth.buat_akun("admin_uji", "rahasia123", peran="admin"),
            "petugas": auth.buat_akun("petugas_uji", "rahasia456", peran="petugas"),
            "pimpinan": auth.buat_akun("pimpinan_uji", "rahasia789", peran="pimpinan"),
        }

    def tearDown(self) -> None:
        db.set_pelaku(None)
        for kunci in ("UJI_ID_USER", "UJI_USERNAME", "UJI_HALAMAN"):
            os.environ.pop(kunci, None)
        if self._env_asli is None:
            os.environ.pop("BERKELANA_DB", None)
        else:
            os.environ["BERKELANA_DB"] = self._env_asli

    def _jalankan_app(self, peran: str) -> AppTest:
        akun = self.pengguna[peran]
        at = AppTest.from_file(str(SKRIP_APP), default_timeout=60)
        at.session_state[auth.KUNCI_ID] = akun["id_user"]
        at.session_state[auth.KUNCI_USERNAME] = akun["username"]
        at.session_state[auth.KUNCI_LOGIN_AT] = "2026-01-01 08:00:00"
        at.run()
        self.assertFalse(at.exception, f"app.py gagal untuk peran {peran}")
        return at

    def _render_halaman(self, peran: str, halaman: str) -> AppTest:
        akun = self.pengguna[peran]
        os.environ["UJI_ID_USER"] = str(akun["id_user"])
        os.environ["UJI_USERNAME"] = akun["username"]
        os.environ["UJI_HALAMAN"] = halaman
        at = AppTest.from_file(str(SKRIP_HARNESS), default_timeout=60)
        at.run()
        self.assertFalse(
            at.exception, f"{halaman} gagal dirender untuk peran {peran}"
        )
        return at

    def test_menu_sesuai_peran(self) -> None:
        for peran, menu in MENU.items():
            with self.subTest(peran=peran):
                at = self._jalankan_app(peran)
                self.assertEqual(
                    list(at.radio(key="navigasi_utama").options), menu
                )

    def test_kelola_pengguna_tertutup_untuk_petugas_dan_pimpinan(self) -> None:
        for peran in ("petugas", "pimpinan"):
            with self.subTest(peran=peran):
                at = self._render_halaman(peran, "pengguna")
                pesan = " ".join(w.value for w in at.warning)
                self.assertIn("tidak memiliki izin", pesan)
                label_tombol = [b.label for b in at.button]
                self.assertNotIn("Tambah pengguna", label_tombol)
                self.assertNotIn("Reset kata sandi", label_tombol)
                self.assertEqual(at.text_input, [])

    def test_kelola_pengguna_terbuka_untuk_admin(self) -> None:
        at = self._render_halaman("admin", "pengguna")
        self.assertIn("Tambah pengguna", [b.label for b in at.button])
        self.assertEqual(at.warning, [])

    def test_admin_bisa_reset_sandi_pengguna_lain(self) -> None:
        petugas = self.pengguna["petugas"]
        at = self._render_halaman("admin", "pengguna")
        at.selectbox(key="pilih_pengguna").set_value(petugas["id_user"]).run()
        at.text_input(key=f"reset_sandi_{petugas['id_user']}").input("sandiBaru789")
        at.text_input(key=f"reset_ulangi_{petugas['id_user']}").input("sandiBaru789")
        next(b for b in at.button if b.label == "Reset kata sandi").click().run()

        self.assertFalse(at.exception)
        hash_baru = db.ambil_pengguna(petugas["id_user"])["password_hash"]
        self.assertTrue(auth.verify_password("sandiBaru789", hash_baru))
        self.assertFalse(auth.verify_password("rahasia456", hash_baru))

    def test_admin_tidak_melihat_reset_untuk_akun_sendiri(self) -> None:
        at = self._render_halaman("admin", "pengguna")
        self.assertNotIn("Reset kata sandi", [b.label for b in at.button])
        self.assertIn("sidebar", " ".join(i.value for i in at.info))

    def test_pembatalan_pemesanan_tertutup_untuk_petugas_dan_pimpinan(self) -> None:
        for peran in ("petugas", "pimpinan"):
            with self.subTest(peran=peran):
                at = self._render_halaman(peran, "riwayat")
                label_tombol = [b.label for b in at.button]
                self.assertNotIn("Batalkan pemesanan ini", label_tombol)
                self.assertNotIn("Ya, batalkan pemesanan", label_tombol)
                pesan = " ".join(i.value for i in at.info)
                self.assertIn("Administrator", pesan)

    def test_pembatalan_pemesanan_terbuka_untuk_admin(self) -> None:
        at = self._render_halaman("admin", "riwayat")
        self.assertIn("Batalkan pemesanan ini", [b.label for b in at.button])

    def test_dasbor_menampilkan_laporan_periode(self) -> None:
        at = self._jalankan_app("petugas")
        teks = " ".join(str(getattr(m, "value", "")) for m in at.markdown)
        self.assertIn("Laporan periode", teks)
        unduhan = [
            getattr(b, "label", "") for b in at.get("download_button")
        ]
        self.assertIn("Unduh laporan periode (.csv)", unduhan)

    def test_setiap_peran_bisa_mengganti_sandi_sendiri(self) -> None:
        for peran in MENU:
            with self.subTest(peran=peran):
                at = self._jalankan_app(peran)
                self.assertIn(
                    "Perbarui kata sandi", [b.label for b in at.button]
                )

    def test_petugas_bisa_memeriksa_log_pelaku(self) -> None:
        db.set_pelaku("admin_uji", "Administrator")
        db.tambah_pelanggan("Pelaku Uji", "081299990001")
        db.set_pelaku(None)

        at = self._render_halaman("petugas", "log")
        tabel = at.dataframe[0].value
        self.assertIn("Pelaku", tabel.columns)
        self.assertTrue((tabel["Pelaku"] == "admin_uji (Administrator)").any())


if __name__ == "__main__":
    unittest.main()
