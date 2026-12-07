"""Autentikasi pengguna: hashing password bcrypt dan pengelolaan sesi login.

Password tidak pernah disimpan apa adanya. Modul ini mengubahnya menjadi hash
bcrypt (salt acak + cost factor tersimpan di dalam string hash) lalu memeriksa
kecocokan saat pengguna login.
"""

from __future__ import annotations

import hashlib
import hmac
from datetime import datetime
from typing import Any

import bcrypt
import streamlit as st

import database as db

# Cost factor bcrypt. Higher = more secure but slower to compute.
COST_BCRYPT = 12

PANJANG_MIN_PASSWORD = 8
# bcrypt hanya memproses 72 byte pertama password.
PANJANG_MAKS_BYTE_PASSWORD = 72

KUNCI_ID = "auth_id_pengguna"
KUNCI_USERNAME = "auth_username"
KUNCI_LOGIN_AT = "auth_login_at"

PERAN: dict[str, str] = {
    "admin": "Administrator",
    "petugas": "Petugas Loket",
    "pimpinan": "Pimpinan",
}

# Izin per aksi. Hanya peran yang tercantum di sini yang boleh melakukannya.
IZIN: dict[str, frozenset[str]] = {
    "lihat_dashboard": frozenset(PERAN),
    "lihat_riwayat": frozenset(PERAN),
    "lihat_kreator": frozenset(PERAN),
    "lihat_log": frozenset(PERAN),
    "kelola_data": frozenset({"admin", "petugas"}),
    "buat_pemesanan": frozenset({"admin", "petugas"}),
    "batal_pemesanan": frozenset({"admin"}),
    "kelola_pengguna": frozenset({"admin"}),
}


class KesalahanAutentikasi(Exception):
    """Kesalahan autentikasi yang aman ditampilkan ke pengguna."""


def validasi_password(password: str) -> None:
    """Memastikan password memenuhi aturan panjang."""
    if len(password) < PANJANG_MIN_PASSWORD:
        raise KesalahanAutentikasi(
            f"Password minimal {PANJANG_MIN_PASSWORD} karakter."
        )
    if len(password.encode("utf-8")) > PANJANG_MAKS_BYTE_PASSWORD:
        raise KesalahanAutentikasi(
            f"Password maksimal {PANJANG_MAKS_BYTE_PASSWORD} byte."
        )


def hash_password(password: str) -> str:
    """Mengubah password menjadi hash bcrypt."""
    validasi_password(password)
    return bcrypt.hashpw(
        password.encode("utf-8"), bcrypt.gensalt(rounds=COST_BCRYPT)
    ).decode("ascii")


def _hash_lama(password_hash: str) -> bool:
    """True bila hash berasal dari format PBKDF2 versi lama aplikasi."""
    return password_hash.startswith("pbkdf2_sha256$")


def _verifikasi_pbkdf2(password: str, password_hash: str) -> bool:
    """Memeriksa hash PBKDF2-SHA256 format lama agar akun lama tetap bisa masuk."""
    try:
        algoritma, iterasi, salt, hash_harapan = password_hash.split("$")
        if algoritma != "pbkdf2_sha256":
            return False
        hasil = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            bytes.fromhex(salt),
            int(iterasi),
        )
        return hmac.compare_digest(hasil.hex(), hash_harapan)
    except (ValueError, TypeError):
        return False


def verify_password(password: str, password_hash: str) -> bool:
    """Memeriksa password terhadap hash yang tersimpan (bcrypt atau PBKDF2 lama)."""
    if _hash_lama(password_hash):
        return _verifikasi_pbkdf2(password, password_hash)
    try:
        return bcrypt.checkpw(password.encode("utf-8"), password_hash.encode("ascii"))
    except (ValueError, TypeError):
        return False


def label_peran(peran: str | None) -> str:
    """Nama peran yang ditampilkan ke pengguna."""
    return PERAN.get(str(peran or ""), "Tanpa peran")


def buat_akun(
    username: str,
    password: str,
    peran: str = "petugas",
) -> dict[str, Any]:
    """Membuat akun pengguna baru dari password mentah."""
    return db.buat_pengguna(username, hash_password(password), peran=peran)


def pendaftaran_terbuka() -> bool:
    """Pendaftaran mandiri hanya dibuka saat belum ada akun sama sekali."""
    return db.jumlah_pengguna() == 0


def daftar_akun_awal(username: str, password: str) -> dict[str, Any]:
    """Membuat akun pertama sebagai Administrator.

    Setelah ada akun, pendaftaran mandiri ditutup; akun baru hanya boleh
    dibuat Administrator lewat menu Kelola Pengguna.
    """
    if not pendaftaran_terbuka():
        raise KesalahanAutentikasi(
            "Pendaftaran akun sudah ditutup. Minta Administrator menambahkan "
            "akun Anda melalui menu Kelola Pengguna."
        )
    return buat_akun(username, password, peran="admin")


def ganti_password(id_user: int, password_lama: str, password_baru: str) -> None:
    """Mengganti password setelah password lama diverifikasi."""
    pengguna = db.ambil_pengguna(id_user)
    if pengguna is None:
        raise KesalahanAutentikasi("Pengguna tidak ditemukan.")
    if not verify_password(password_lama, pengguna["password_hash"]):
        raise KesalahanAutentikasi("Password lama salah.")
    if password_lama == password_baru:
        raise KesalahanAutentikasi("Password baru harus berbeda dari password lama.")
    db.ubah_password_pengguna(id_user, hash_password(password_baru))


def reset_password(id_user: int, password_baru: str) -> None:
    """Mereset password akun tanpa meminta password lama (khusus Administrator).

    Dipakai halaman Kelola Pengguna ketika pengguna lupa sandi. Izin diperiksa
    di sini juga, sehingga jalur selain antarmuka tidak dapat melewatinya.
    """
    if not boleh("kelola_pengguna"):
        raise KesalahanAutentikasi(
            "Hanya Administrator yang dapat mereset kata sandi pengguna lain."
        )
    db.ubah_password_pengguna(id_user, hash_password(password_baru))


def buka_sesi(pengguna: dict[str, Any]) -> dict[str, Any]:
    """Membuka sesi login untuk pengguna yang sudah terautentikasi."""
    db.set_pelaku(pengguna["username"], label_peran(pengguna.get("peran")))
    db.catat_login_pengguna(pengguna["id_user"])
    st.session_state[KUNCI_ID] = pengguna["id_user"]
    st.session_state[KUNCI_USERNAME] = pengguna["username"]
    st.session_state[KUNCI_LOGIN_AT] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return pengguna


def login(username: str, password: str) -> dict[str, Any]:
    """Memeriksa kredensial lalu membuka sesi login."""
    pengguna = db.cari_pengguna(username)
    if pengguna is None or not verify_password(password, pengguna["password_hash"]):
        raise KesalahanAutentikasi("Username atau password salah.")
    if not pengguna["aktif"]:
        raise KesalahanAutentikasi(
            "Akun ini sedang dinonaktifkan. Hubungi administrator sistem."
        )
    if _hash_lama(pengguna["password_hash"]):
        try:
            db.ubah_password_pengguna(
                pengguna["id_user"], hash_password(password), catat_log=False
            )
        except KesalahanAutentikasi:
            pass
    return buka_sesi(pengguna)


def logout() -> None:
    """Menutup sesi login yang sedang aktif."""
    for kunci in (KUNCI_ID, KUNCI_USERNAME, KUNCI_LOGIN_AT):
        st.session_state.pop(kunci, None)


def pengguna_aktif() -> dict[str, Any] | None:
    """Akun pemilik sesi, atau None bila sesi kosong, akun dihapus, atau nonaktif.

    Peran selalu dibaca dari database sehingga perubahan peran dan
    penonaktifan akun langsung berlaku pada sesi yang sedang berjalan.
    """
    id_user = st.session_state.get(KUNCI_ID)
    if not id_user:
        return None
    pengguna = db.ambil_pengguna(int(id_user))
    if pengguna is None or not pengguna["aktif"]:
        logout()
        return None
    st.session_state[KUNCI_USERNAME] = pengguna["username"]
    return pengguna


def sudah_login() -> bool:
    """True bila ada sesi login aktif dan akunnya masih boleh memakai sistem."""
    return pengguna_aktif() is not None


def pengguna_sekarang() -> str:
    """Username pengguna yang sedang login."""
    return str(st.session_state.get(KUNCI_USERNAME, "-"))


def peran_sekarang() -> str:
    """Peran terbaru pengguna yang sedang login ("" bila tidak ada sesi)."""
    pengguna = pengguna_aktif()
    return str(pengguna["peran"]) if pengguna else ""


def boleh(aksi: str) -> bool:
    """True bila peran pengguna aktif diizinkan melakukan aksi ini."""
    return peran_sekarang() in IZIN.get(aksi, frozenset())
