"""Aplikasi utama Sistem Administrasi Travel Berkelana.

Jalankan dari folder proyek:
    streamlit run app.py
"""

from __future__ import annotations

from datetime import date
from pathlib import Path

import streamlit as st

LOGO_FAVICON = Path(__file__).resolve().parent / "assets" / "favicon.png"

st.set_page_config(
    page_title="Berkelana Travel — Sistem Administrasi",
    page_icon=str(LOGO_FAVICON),
    layout="wide",
    initial_sidebar_state="expanded",
)

import auth
import components as ui
import database as db
from tampilan import (
    dashboard,
    kreator,
    kursi,
    log,
    login,
    pelanggan,
    pemesanan,
    pengguna,
    riwayat,
    rute,
)
from utils import rupiah, tanggal_indo


@st.cache_resource(show_spinner="Menyiapkan database Berkelana Travel...")
def _siapkan_aplikasi() -> bool:
    db.init_db()
    return True


_siapkan_aplikasi()

ui.terapkan_css()

# Diagnostik sementara untuk deploy
try:
    with st.sidebar:
        st.caption(f"DB: {db.lokasi_database()}")
        st.caption(f"rute={len(db.daftar_rute())} pelanggan={len(db.daftar_pelanggan())} pemesanan={len(db.daftar_pemesanan())}")
except Exception as exc:
    st.sidebar.caption(f"diag error: {exc}")

HALAMAN = {
    "Dashboard": ("lihat_dashboard", dashboard.render),
    "Pelanggan": ("kelola_data", pelanggan.render),
    "Rute & Tarif": ("kelola_data", rute.render),
    "Data Kursi": ("kelola_data", kursi.render),
    "Pemesanan Tiket": ("buat_pemesanan", pemesanan.render),
    "Riwayat Pemesanan": ("lihat_riwayat", riwayat.render),
    "Log Aktivitas": ("lihat_log", log.render),
    "Kelola Pengguna": ("kelola_pengguna", pengguna.render),
    "Kreator": ("lihat_kreator", kreator.render),
}

with st.sidebar:
    ui.sidebar_brand()

if not auth.sudah_login():
    login.render()
    st.stop()

db.set_pelaku(
    auth.pengguna_sekarang(),
    auth.label_peran(auth.peran_sekarang()),
)

HALAMAN_TERSEDIA = [
    nama for nama, (izin, _) in HALAMAN.items() if auth.boleh(izin)
]

with st.sidebar:
    if st.session_state.get("navigasi_utama") not in HALAMAN_TERSEDIA:
        st.session_state.pop("navigasi_utama", None)
    halaman = st.radio(
        "Navigasi",
        options=HALAMAN_TERSEDIA,
        label_visibility="collapsed",
        key="navigasi_utama",
    )

    try:
        ringkas = db.ringkasan_dashboard()
        ringkasan_sidebar = (
            f"<b>{ringkas['total_pemesanan']} pemesanan aktif</b><br>"
            f"{ringkas['total_tiket']} tiket · {ringkas['rute_aktif']} rute aktif<br>"
            f"Pendapatan {rupiah(ringkas['total_pendapatan'])}"
        )
    except Exception:
        ringkasan_sidebar = "Database sedang disiapkan."

    st.divider()
    ui.sidebar_note(
        f"<b>{tanggal_indo(date.today())}</b><br><br>{ringkasan_sidebar}"
    )
    st.caption("Database lokal: berkelana.db")
    st.caption(
        f"Masuk sebagai **{auth.pengguna_sekarang()}** · "
        f"{auth.label_peran(auth.peran_sekarang())}"
    )

    with st.expander("Ganti kata sandi"):
        with st.form("form_ganti_sandi_sendiri"):
            sandi_lama = st.text_input(
                "Kata sandi lama", type="password", key="sandi_lama"
            )
            sandi_baru = st.text_input(
                "Kata sandi baru", type="password", key="sandi_baru"
            )
            sandi_ulang = st.text_input(
                "Ulangi kata sandi baru",
                type="password",
                key="sandi_ulangi",
            )
            simpan_sandi = st.form_submit_button(
                "Perbarui kata sandi", width="stretch"
            )
        if simpan_sandi:
            if sandi_baru != sandi_ulang:
                st.error("Konfirmasi kata sandi baru tidak sama.")
            else:
                try:
                    auth.ganti_password(
                        int(st.session_state[auth.KUNCI_ID]),
                        sandi_lama,
                        sandi_baru,
                    )
                except auth.KesalahanAutentikasi as exc:
                    st.error(str(exc))
                else:
                    ui.set_flash("success", "Kata sandi berhasil diperbarui.")
                    st.rerun()

    if st.button("Keluar", width="stretch", key="tombol_keluar"):
        db.catat_logout_pengguna(int(st.session_state[auth.KUNCI_ID]))
        auth.logout()
        db.set_pelaku(None)
        st.rerun()

ui.tampilkan_flash()
izin, render_halaman = HALAMAN[halaman]
if not auth.boleh(izin):
    st.error("Peran Anda tidak memiliki akses ke halaman ini.")
    st.stop()
render_halaman()
