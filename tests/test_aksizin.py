"""Tes keamanan aksi pada lapisan data.

Satu aplikasi bisa dipakai lebih dari satu peran sekaligus (mis. log Peran
diberikan per sesi), sehingga tes menyiapkan basis data bersih per tes.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import date, time, timedelta
from pathlib import Path

import auth  # noqa: E402
import database as db  # noqa: E402

NAMA_ADMIN = "admin_aksizin"
NAMA_PETUGAS = "petugas_aksizin"
NAMA_PIMPINAN = "pimpinan_aksizin"
SANDI_ADMIN = "rahasia123"
SANDI_PETUGAS = "rahasia456"
SANDI_PIMPINAN = "rahasia789"


class UjiMatriksAksi(unittest.TestCase):
    def setUp(self) -> None:
        folder = tempfile.mkdtemp()
        os.environ["BERKELANA_DB"] = str(Path(folder) / "aksizin.db")
        db.init_db(seed=True)
        self.pengguna = {
            "admin": auth.buat_akun(NAMA_ADMIN, SANDI_ADMIN, peran="admin"),
            "petugas": auth.buat_akun(NAMA_PETUGAS, SANDI_PETUGAS, peran="petugas"),
            "pimpinan": auth.buat_akun(
                NAMA_PIMPINAN, SANDI_PIMPINAN, peran="pimpinan"
            ),
        }

    def tearDown(self) -> None:
        db.set_pelaku(None)

    def _masuk(self, peran: str) -> dict:
        akun = self.pengguna[peran]
        kata_sandi = {
            "admin": SANDI_ADMIN,
            "petugas": SANDI_PETUGAS,
            "pimpinan": SANDI_PIMPINAN,
        }[peran]
        auth.login(akun["username"], kata_sandi)
        return akun

    def test_matriks_izin_aksi(self) -> None:
        harapan = {
            "admin": {"batal_pemesanan": True, "kelola_pengguna": True},
            "petugas": {"batal_pemesanan": False, "kelola_pengguna": False},
            "pimpinan": {"batal_pemesanan": False, "kelola_pengguna": False},
        }
        for peran in harapan:
            with self.subTest(peran=peran):
                self._masuk(peran)
                for aksi, diizinkan in harapan[peran].items():
                    self.assertEqual(auth.boleh(aksi), diizinkan, f"{peran}/{aksi}")

    def test_batalkan_pemesanan_berhasil_bagi_admin(self) -> None:
        self._masuk("admin")
        pelanggan = db.tambah_pelanggan("Budi Hak Akses", "081200000001")
        rute = db.tambah_rute("Semarang", "Cilacap", 60_000)
        kursi = db.daftar_kursi(hanya_aktif=True)[0]["id_kursi"]
        detail = db.buat_pemesanan(
            pelanggan["id_pelanggan"],
            rute["id_rute"],
            date.today() + timedelta(days=5),
            time(7, 0),
            [kursi],
        )
        self.assertEqual(len(db.daftar_pemesanan()), 15)  # 14 data contoh + 1

        db.batalkan_pemesanan(detail["id_pemesanan"])
        self.assertEqual(len(db.daftar_pemesanan()), 14)
        log = db.daftar_log(batas=1)[0]
        self.assertEqual(log["pelaku"], "admin_aksizin (Administrator)")
        self.assertEqual(log["aksi"], "BATAL")
        self.assertEqual(log["referensi"], detail["kode_pemesanan"])

        db.hapus_pelanggan(pelanggan["id_pelanggan"])
        self.assertIsNone(db.ambil_pelanggan(pelanggan["id_pelanggan"]))

    def test_petugas_tidak_membatalkan_dan_hapus_langsung_menolak(self) -> None:
        self._masuk("petugas")
        pelanggan = db.tambah_pelanggan("Petugas Jangan Hapus", "081200000002")
        rute = db.tambah_rute("Semarang", "Tegal", 60_000)
        kursi = db.daftar_kursi(hanya_aktif=True)[1]["id_kursi"]
        detail = db.buat_pemesanan(
            pelanggan["id_pelanggan"],
            rute["id_rute"],
            date.today() + timedelta(days=6),
            time(12, 0),
            [kursi],
        )
        self.assertFalse(auth.boleh("batal_pemesanan"))
        self.assertEqual(len(db.daftar_pemesanan()), 15)
        self.assertFalse(auth.boleh("kelola_pengguna"))

    def test_pimpinan_hanya_melihat(self) -> None:
        self._masuk("pimpinan")
        self.assertTrue(auth.boleh("lihat_riwayat"))
        self.assertTrue(auth.boleh("lihat_log"))
        self.assertFalse(auth.boleh("kelola_data"))
        self.assertFalse(auth.boleh("buat_pemesanan"))
        self.assertFalse(auth.boleh("batal_pemesanan"))
        self.assertFalse(auth.boleh("kelola_pengguna"))

        pelanggan = db.tambah_pelanggan("Pimpinan Jangan Hapus", "081200000003")
        rute = db.tambah_rute("Semarang", "Kendal", 50_000)
        kursi = db.daftar_kursi(hanya_aktif=True)[2]["id_kursi"]
        db.buat_pemesanan(
            pelanggan["id_pelanggan"],
            rute["id_rute"],
            date.today() + timedelta(days=7),
            time(17, 0),
            [kursi],
        )
        self.assertEqual(len(db.daftar_pemesanan()), 15)
        # Peran pimpinan hanya menulis catatan log, tidak mengubah transaksi.

    def test_admin_bisa_reset_sandi_pengguna_lain_lalu_hapus_akun(self) -> None:
        self._masuk("admin")
        auth.reset_password(self.pengguna["petugas"]["id_user"], "sandiBaru99")
        petugas = db.ambil_pengguna(self.pengguna["petugas"]["id_user"])
        self.assertTrue(auth.verify_password("sandiBaru99", petugas["password_hash"]))
        db.hapus_pengguna(petugas["id_user"])
        self.assertIsNone(db.cari_pengguna("petugas_aksizin"))


if __name__ == "__main__":
    unittest.main()
