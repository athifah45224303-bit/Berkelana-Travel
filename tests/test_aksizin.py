"""Tes penolakan aksi tanpa izin pada lapisan data & kebijakan aksi.

Aksi yang menyusul (batalkan pemesanan, hapus pelanggan) hanya boleh
dilakukan oleh Administrator. Fungsi-fungsi database itu sendiri tanpa
menyimpan peran; pintunya adalah `auth.boleh(...)` yang ditanyakan oleh
`tampilan/riwayat.py`, `tampilan/pelanggan.py`, `tampilan/kursi.py`, dan
`tampilan/rute.py` sebelum memanggilnya.

Tes ini memastikan matriks izin dan bahwa akun yang tidak berizin tidak
tetap dianggap boleh menyusul aksi aksi tersebut.
"""

from __future__ import annotations

import os
import tempfile
import unittest
from datetime import date, time, timedelta
from pathlib import Path

os.environ.setdefault(
    "BERKELANA_DB", str(Path(tempfile.mkdtemp()) / "aksizin.db")
)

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
        path = Path(os.environ["BERKELANA_DB"])
        for suffix in ("", "-wal", "-shm"):
            berkas = Path(str(path) + suffix)
            if berkas.exists():
                berkas.unlink()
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

    def _masuk(self, peran: str) -> None:
        akun = self.pengguna[peran]
        kata_sandi = {
            "admin": SANDI_ADMIN,
            "petugas": SANDI_PETUGAS,
            "pimpinan": SANDI_PIMPINAN,
        }[peran]
        auth.login(akun["username"], kata_sandi)

    def test_batal_pemesanan_hanya_admin(self) -> None:
        for peran, diizinkan in (
            ("admin", True),
            ("petugas", False),
            ("pimpinan", False),
        ):
            with self.subTest(peran=peran):
                self._masuk(peran)
                self.assertEqual(auth.boleh("batal_pemesanan"), diizinkan)

    def test_kelola_pengguna_hanya_admin(self) -> None:
        for peran, diizinkan in (
            ("admin", True),
            ("petugas", False),
            ("pimpinan", False),
        ):
            with self.subTest(peran=peran):
                self._masuk(peran)
                self.assertEqual(auth.boleh("kelola_pengguna"), diizinkan)

    def test_kelola_data_tanpa_batal_pemesanan_untuk_pimpinan(self) -> None:
        self._masuk("pimpinan")
        self.assertTrue(auth.boleh("lihat_riwayat"))
        self.assertFalse(auth.boleh("kelola_data"))
        self.assertFalse(auth.boleh("buat_pemesanan"))

    def test_aksi_dengan_izin_admin_jalan_beneran(self) -> None:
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
        self.assertIn(
            "PSN015",
            [log["referensi"] for log in db.daftar_log(entitas="PEMESANAN")],
        )

        db.hapus_pelanggan(pelanggan["id_pelanggan"])
        self.assertIsNone(db.ambil_pelanggan(pelanggan["id_pelanggan"]))


if __name__ == "__main__":
    unittest.main()