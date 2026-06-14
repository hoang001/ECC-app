from __future__ import annotations

import html
import json
import re
import time
from pathlib import Path
from typing import Any

import streamlit as st

from ecc.custom_curve import curve_discriminant, generate_custom_curve_from_saved_prime, is_on_curve
from ecc.custom_ecies_demo import (
    CustomDemoCurve,
    custom_ecies_decrypt_demo,
    custom_ecies_encrypt_demo,
    custom_keygen_demo,
)
from ecc.presets import brainpool_p512r1, teaching_curve
from ecc.prime_utils import generate_largest_prime_with_time_limit, generate_prime_with_trace, is_probable_prime
from ecc.trace import TraceLogger
from storage.json_store import JsonStore
from storage.prime_storage import PrimeStorage

DATA_DIR = Path("data")


def _state_init() -> None:
    if "curve" not in st.session_state:
        st.session_state.curve = brainpool_p512r1()
        st.session_state.curve.validate()
    if "trace" not in st.session_state:
        st.session_state.trace = TraceLogger(max_entries=500)
    if "json_store" not in st.session_state:
        st.session_state.json_store = JsonStore(DATA_DIR)
    if "prime_storage" not in st.session_state:
        st.session_state.prime_storage = PrimeStorage(DATA_DIR)
    app_state = st.session_state.json_store.load_app_state()
    st.session_state.setdefault("current_user_id", app_state.get("current_user_id"))
    st.session_state.setdefault("workspace_id", app_state.get("current_workspace_id"))
    st.session_state.setdefault("tampered_note", None)
    st.session_state.setdefault("public_page", "home")
    st.session_state.setdefault("current_page", "dashboard")


def _store() -> JsonStore:
    return st.session_state.json_store


def _prime_store() -> PrimeStorage:
    return st.session_state.prime_storage


def _log() -> TraceLogger:
    return st.session_state.trace


def _users() -> list[dict[str, Any]]:
    return _store().load_users()


def _current_user() -> dict[str, Any] | None:
    user_id = st.session_state.get("current_user_id")
    return _store().get_user(str(user_id)) if user_id else None


def _current_workspace() -> dict[str, Any] | None:
    workspace_id = st.session_state.get("workspace_id")
    return _store().get_workspace(str(workspace_id)) if workspace_id else None


def _display_user(user: dict[str, Any] | None) -> str:
    if not user:
        return "Chưa đăng nhập"
    return f"{user.get('display_name', user.get('user_id'))} ({user.get('user_id')})"


def _user_name(user_id: str) -> str:
    user = _store().get_user(user_id)
    return str(user.get("display_name", user_id)) if user else user_id


def _require_login() -> dict[str, Any] | None:
    user = _current_user()
    if user is None:
        st.warning("Vui lòng đăng nhập để sử dụng chức năng này.")
    return user


def _require_workspace() -> dict[str, Any] | None:
    workspace = _current_workspace()
    if workspace is None:
        st.warning("Bạn chưa chọn workspace. Hãy tạo hoặc chọn workspace trước.")
    return workspace


def _short(value: str | int | None, keep: int = 16) -> str:
    if value is None:
        return ""
    text = hex(value) if isinstance(value, int) else str(value)
    return text if len(text) <= keep * 2 + 3 else f"{text[:keep]}...{text[-keep:]}"


def format_long_hex(value: str, head: int = 18, tail: int = 18) -> str:
    text = str(value)
    return text if len(text) <= head + tail + 3 else f"{text[:head]}...{text[-tail:]}"


def _reason_vi(reason: str | None) -> str:
    return {
        "time_limit_reached": "Hết thời gian giới hạn",
        "time_limit": "Hết thời gian giới hạn",
        "max_bits_reached": "Đã đạt giới hạn bit tối đa",
        "no_prime_found_before_timeout": "Chưa tìm được prime trước khi hết thời gian",
        "error": "Lỗi",
    }.get(str(reason or ""), str(reason or "Không rõ"))


def _ms_to_seconds_text(ms: int | float | None) -> str:
    try:
        return f"{float(ms or 0) / 1000:.2f} giây"
    except (TypeError, ValueError):
        return "0.00 giây"


def render_copyable_big_number(label: str, value: str, key: str, help_text: str = "", expandable: bool = True) -> None:
    st.markdown(f"**{label}**")
    if help_text:
        st.caption(help_text)
    st.caption("Bấm biểu tượng copy ở góc phải ô bên dưới để copy toàn bộ giá trị.")
    st.code(str(value), language="text")
    if expandable:
        with st.expander(f"Xem/copy đầy đủ {label}"):
            st.text_area(f"Copy {label}", value=str(value), height=120, key=key)


def _success_rows(successes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "STT": idx,
            "Mã prime": item.get("prime_id", ""),
            "Số bit": item.get("bits", ""),
            "Ứng viên đã thử": item.get("candidate_count", ""),
            "Thời gian sinh": _ms_to_seconds_text(item.get("generation_time_ms")),
            "Preview p": format_long_hex(str(item.get("p", "")), 14, 14),
        }
        for idx, item in enumerate(successes, 1)
    ]


def _prime_rows(primes: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "STT": idx,
            "Mã prime": item.get("prime_id", ""),
            "Số bit": item.get("bits", ""),
            "Số vòng": item.get("rounds", ""),
            "Thời gian sinh": _ms_to_seconds_text(item.get("generation_time_ms")),
            "Ngày tạo": item.get("created_at", ""),
            "Preview p": format_long_hex(str(item.get("p", "")), 14, 14),
        }
        for idx, item in enumerate(primes, 1)
    ]


def _curve_rows(curves: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows = []
    for idx, item in enumerate(curves, 1):
        try:
            p_bits = int(str(item.get("p", "0")), 0).bit_length()
        except ValueError:
            p_bits = ""
        rows.append({"STT": idx, "Mã curve": item.get("curve_id", ""), "p bits": p_bits, "Ngày tạo": item.get("created_at", "")})
    return rows


def _inject_css() -> None:
    st.markdown(
        """
        <style>
        .stApp { background: #F8FAFC; color: #0F172A; }
        h1, h2, h3, h4, h5, h6, p, label, span { color: #0F172A; letter-spacing: 0; }
        [data-testid="stCaptionContainer"] p { color: #64748B !important; }
        [data-testid="stHeader"] { background: rgba(248,250,252,.94) !important; display:block !important; visibility:visible !important; }
        [data-testid="stSidebar"], [data-testid="stSidebar"] > div { background:#F8FAFC !important; color:#334155 !important; }
        [data-testid="stSidebar"] * { color:#334155 !important; }
        [data-testid="collapsedControl"] { display:flex !important; visibility:visible !important; opacity:1 !important; background:#FFFFFF !important; color:#0F172A !important; border:1px solid #CBD5E1 !important; border-radius:10px !important; }
        [data-testid="collapsedControl"] * { color:#0F172A !important; fill:#0F172A !important; stroke:#0F172A !important; }
        .section-header { background:#FFFFFF; border:1px solid #E2E8F0; border-radius:18px; padding:22px 24px; margin:8px 0 18px; box-shadow:0 10px 28px rgba(15,23,42,.05); }
        .section-kicker { color:#0F766E; font-size:.88rem; font-weight:750; text-transform:uppercase; margin-bottom:6px; }
        .section-goal { background:#F0FDFA; border:1px solid #CCFBF1; border-radius:12px; padding:12px 14px; color:#115E59; margin-top:12px; }
        .app-card { background:#FFFFFF; border:1px solid #E2E8F0; border-radius:14px; padding:18px 20px; margin:10px 0 16px; box-shadow:0 8px 22px rgba(15,23,42,.05); }
        .metric-card { background:#FFFFFF; border:1px solid #E2E8F0; border-radius:12px; padding:14px 16px; min-height:88px; }
        .metric-card strong { display:block; color:#0F766E; font-size:1.25rem; margin-top:4px; }
        [data-testid="stMetric"] { background:#FFFFFF !important; border:1px solid #E2E8F0 !important; border-radius:12px !important; padding:14px 16px !important; }
        [data-testid="stMetricValue"], [data-testid="stMetricValue"] div { color:#0F172A !important; background:transparent !important; }
        table, thead tr th, tbody tr td { color:#0F172A !important; background:#FFFFFF !important; }
        thead tr th { background:#F1F5F9 !important; color:#334155 !important; }
        .data-pill { display:inline-block; max-width:100%; background:#EEF2FF; color:#1E293B; border:1px solid #C7D2FE; border-radius:999px; padding:6px 10px; margin:4px 6px 4px 0; font-family:ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:.86rem; font-weight:650; overflow-wrap:anywhere; }
        .data-pill.teal { background:#CCFBF1; border-color:#99F6E4; color:#115E59; }
        .data-pill.gray { background:#F1F5F9; border-color:#CBD5E1; color:#334155; }
        .flow-strip { display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:10px 0 16px; }
        .flow-item { background:#FFFFFF; border:1px solid #D1FAE5; color:#115E59; border-radius:999px; padding:8px 12px; font-weight:700; }
        .flow-arrow { color:#64748B; font-weight:800; }
        div.stButton > button, div.stFormSubmitButton > button { border-radius:10px; border:1px solid #0F766E !important; color:#FFFFFF !important; background:#0F766E !important; font-weight:650; }
        [data-testid="stSidebar"] div.stButton > button { background:#FFFFFF !important; color:#334155 !important; border:1px solid #CBD5E1 !important; justify-content:flex-start; width:100%; }
        [data-testid="stSidebar"] div.stButton > button[kind="primary"] { background:#0F766E !important; color:#FFFFFF !important; border-color:#0F766E !important; }
        [data-testid="stSidebar"] div.stButton > button[kind="primary"] * { color:#FFFFFF !important; }
        [data-testid="stNumberInput"] input { color:#0F172A !important; background:#FFFFFF !important; border:1px solid #CBD5E1 !important; }
        [data-testid="stTextInput"] input { color:#0F172A !important; background:#FFFFFF !important; border:1px solid #CBD5E1 !important; }
        [data-testid="stTextArea"] textarea { color:#0F172A !important; background:#FFFFFF !important; border:1px solid #CBD5E1 !important; }
        [data-testid="stSelectbox"] [data-baseweb="select"] > div { color:#0F172A !important; background:#FFFFFF !important; border:1px solid #CBD5E1 !important; }
        [data-testid="stSelectbox"] [data-baseweb="select"] span { color:#0F172A !important; }
        </style>
        """,
        unsafe_allow_html=True,
    )


def _section(icon: str, title: str, subtitle: str, goal: str) -> None:
    st.markdown(
        f"<div class='section-header'><div class='section-kicker'>{html.escape(icon)} SecureNote-ECC</div><h2>{html.escape(title)}</h2><p>{html.escape(subtitle)}</p><div class='section-goal'><b>Mục tiêu:</b> {html.escape(goal)}</div></div>",
        unsafe_allow_html=True,
    )


def _card(title: str, body: str) -> None:
    st.markdown(f"<div class='app-card'><h3>{html.escape(title)}</h3><p>{html.escape(body)}</p></div>", unsafe_allow_html=True)


def _pill(label: str, value: str | int | None, tone: str = "gray", keep: int = 16) -> None:
    st.markdown(f"<div><span>{html.escape(label)}</span><br><span class='data-pill {tone}'>{html.escape(_short(value, keep))}</span></div>", unsafe_allow_html=True)


def _flow(items: list[str]) -> None:
    parts = []
    for idx, item in enumerate(items):
        parts.append(f"<span class='flow-item'>{html.escape(item)}</span>")
        if idx < len(items) - 1:
            parts.append("<span class='flow-arrow'>→</span>")
    st.markdown(f"<div class='flow-strip'>{''.join(parts)}</div>", unsafe_allow_html=True)


def _nav_button(label: str, target: str, *, public: bool = False) -> None:
    state_key = "public_page" if public else "current_page"
    active = st.session_state.get(state_key) == target
    button_label = f"▌ {label}" if active else label
    if st.sidebar.button(button_label, key=f"nav_{state_key}_{target}", use_container_width=True, type="primary" if active else "secondary"):
        st.session_state[state_key] = target
        st.rerun()


def _workspace_banner() -> None:
    workspace = _current_workspace()
    if workspace is None:
        st.warning("Chưa có workspace hiện tại. Hãy tạo hoặc chọn workspace trước.")
        return
    _card("Workspace hiện tại", f"{workspace.get('name')} | Curve: {workspace.get('curve_name')} | p: {workspace.get('p_bit_length')}-bit")


def _key_status(user: dict[str, Any]) -> str:
    return "Đã có khóa" if _store().user_has_key(user) else "Chưa có khóa"


def _show_user_key_card(user: dict[str, Any], *, current: bool = False) -> None:
    marker = " - tài khoản hiện tại" if current else ""
    _card(_display_user(user) + marker, f"Trạng thái khóa: {_key_status(user)}")
    if _store().user_has_key(user):
        _pill("Fingerprint", user.get("fingerprint"), "teal", keep=12)
        _pill("Public key Q.x", user.get("public_key_x"), "gray", keep=14)
        _pill("Public key Q.y", user.get("public_key_y"), "gray", keep=14)
        if current:
            with st.expander("Hiển thị private key demo"):
                st.warning("Chỉ phục vụ demo. Không dùng cách này cho hệ thống thật.")
                st.code(str(user.get("private_key_hex", "")))


def overview_tab() -> None:
    _section("Tổng quan", "Tổng quan", "Ứng dụng ghi chú bảo mật sử dụng BrainpoolP512r1 với p 512-bit.", "Đăng nhập, tạo workspace, sinh khóa, tạo note mã hóa, giải mã và demo phát hiện chỉnh sửa.")
    current_user = _current_user()
    if current_user is None:
        _card("Chế độ chưa đăng nhập", "Bạn đang ở màn giới thiệu công khai. Sau khi đăng nhập, app mới hiển thị dashboard và các chức năng chính.")
        _card("Cam kết dữ liệu", "App không lưu plaintext nội dung ghi chú. Chỉ người nhận có private key phù hợp mới giải mã được.")
        _flow(["Trang chủ", "Đăng nhập", "Dashboard", "Workspace", "Ghi chú mã hóa"])
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Đăng nhập", use_container_width=True):
                st.session_state.public_page = "login"
                st.rerun()
        with col2:
            if st.button("Đăng ký tài khoản demo", use_container_width=True):
                st.session_state.public_page = "register"
                st.rerun()
        return
    workspace = _current_workspace()
    user_id = str(current_user.get("user_id"))
    workspace_id = str(workspace.get("workspace_id")) if workspace else None
    has_key = _store().user_has_key(current_user)
    sent = _store().list_sent_notes(user_id, workspace_id) if workspace_id else []
    inbox = _store().list_notes_for_user(user_id, workspace_id) if workspace_id else []
    _card(f"Xin chào, {current_user.get('display_name')}", f"User ID: {user_id} | Workspace: {workspace.get('name') if workspace else 'Chưa chọn'}")
    if not has_key:
        st.warning("Bạn chưa có khóa ECC. Hãy vào Sinh khóa để tạo khóa trước khi tạo hoặc giải mã ghi chú.")
    if workspace is None:
        st.warning("Bạn chưa chọn workspace. Hãy tạo hoặc chọn workspace trước.")
    cols = st.columns(4)
    values = [("Tài khoản", "Đã đăng nhập"), ("Khóa ECC", "Đã có khóa" if has_key else "Chưa có khóa"), ("Workspace", "Đã chọn" if workspace else "Chưa chọn"), ("Ghi chú", f"{len(sent)} gửi / {len(inbox)} nhận")]
    for col, (title, value) in zip(cols, values):
        with col:
            st.markdown(f"<div class='metric-card'><span>{title}</span><strong>{value}</strong></div>", unsafe_allow_html=True)
    _flow(["Sinh khóa ECC", "Tạo hoặc chọn workspace", "Tạo ghi chú mã hóa", "Người nhận giải mã", "Demo chỉnh sửa dữ liệu"])
    for label, value in [("Curve", "BrainpoolP512r1"), ("p", "512-bit"), ("Encryption", "ECDH + HKDF-SHA512 + AES-256-GCM"), ("Signature", "ECDSA-SHA512")]:
        _pill(label, value, "teal", keep=28)


def account_tab() -> None:
    _section("Tài khoản", "Đăng nhập", "Chọn tài khoản demo local từ users.json.", "Login dùng để phân vai người dùng trong demo.")
    user = _current_user()
    if user:
        _card("Đang đăng nhập", _display_user(user))
        if st.button("Đăng xuất"):
            st.session_state.current_user_id = None
            st.session_state.tampered_note = None
            st.rerun()
        return
    users = _users()
    labels = {f"{u.get('display_name')} ({u.get('user_id')})": u for u in users}
    with st.form("login_form"):
        selected = st.selectbox("Người dùng", list(labels.keys()))
        password = st.text_input("Mật khẩu", type="password")
        submitted = st.form_submit_button("Đăng nhập")
    if submitted:
        selected_user = labels[selected]
        if _store().authenticate(str(selected_user["user_id"]), password):
            st.session_state.current_user_id = selected_user["user_id"]
            st.success(f"Đã đăng nhập với tài khoản {selected_user['display_name']}.")
            st.rerun()
        else:
            st.error("Sai mật khẩu hoặc người dùng không hợp lệ.")
    demo_accounts = ", ".join(f"{u.get('user_id')} / {u.get('password')}" for u in users)
    _card("Tài khoản demo", demo_accounts)


def register_tab() -> None:
    _section("Đăng ký", "Đăng ký", "Tạo tài khoản local demo mới.", "Sau khi đăng ký, app chuyển sang trang đăng nhập.")
    with st.form("register_form"):
        user_id = st.text_input("User ID", placeholder="vi_du: huy")
        display_name = st.text_input("Tên hiển thị", placeholder="Huy")
        description = st.text_area("Mô tả tùy chọn", placeholder="Người dùng demo mới")
        password = st.text_input("Mật khẩu demo", type="password")
        confirm = st.text_input("Nhập lại mật khẩu", type="password")
        submitted = st.form_submit_button("Tạo tài khoản")
    if not submitted:
        return
    cleaned_user_id = user_id.strip().lower()
    if not re.fullmatch(r"[a-z0-9_-]{3,32}", cleaned_user_id):
        st.error("User ID phải dài 3-32 ký tự và chỉ gồm a-z, 0-9, dấu gạch dưới hoặc gạch ngang.")
        return
    if _store().get_user(cleaned_user_id):
        st.error("User ID đã tồn tại trong users.json.")
        return
    if not display_name.strip() or not password:
        st.error("Tên hiển thị và mật khẩu không được để trống.")
        return
    if password != confirm:
        st.error("Mật khẩu nhập lại không khớp.")
        return
    users = _store().load_users()
    users.append({"user_id": cleaned_user_id, "display_name": display_name.strip(), "description": description.strip(), "password": password, "private_key_hex": "", "public_key_x": "", "public_key_y": "", "fingerprint": "", "created_at": _format_time(int(time.time()))})
    _store().save_users(users)
    st.session_state.public_page = "login"
    st.success("Đăng ký thành công. Vui lòng đăng nhập để tiếp tục.")
    st.rerun()


def workspace_tab() -> None:
    _section("Workspace", "Không gian ghi chú", "Workspace gom các ghi chú theo một ngữ cảnh demo.", "Mỗi workspace tự dùng BrainpoolP512r1 với p 512-bit trong luồng chính.")
    user = _require_login()
    if user is None:
        return
    with st.form("create_workspace"):
        name = st.text_input("Tên workspace", placeholder="Ghi chú môn mật mã")
        description = st.text_area("Mô tả tùy chọn", placeholder="Workspace demo")
        submitted = st.form_submit_button("Tạo workspace")
    if submitted:
        if not name.strip():
            st.error("Tên workspace không được để trống.")
        else:
            workspace = _store().create_workspace(name.strip(), description.strip(), str(user["user_id"]), st.session_state.curve)
            st.session_state.workspace_id = workspace["workspace_id"]
            st.success(f"Đã tạo workspace '{workspace['name']}' dùng BrainpoolP512r1 p 512-bit.")
    workspaces = _store().load_workspaces()
    labels = {f"{w.get('name')} - {w.get('curve_name')} - {w.get('p_bit_length')}-bit": w for w in workspaces}
    if labels:
        current_id = st.session_state.get("workspace_id")
        default_index = next((idx for idx, ws in enumerate(labels.values()) if ws.get("workspace_id") == current_id), 0)
        selected = st.selectbox("Chọn workspace hiện tại", list(labels.keys()), index=default_index)
        workspace = labels[selected]
        if workspace.get("workspace_id") != current_id:
            st.session_state.workspace_id = workspace["workspace_id"]
            _store().set_current_workspace(str(workspace["workspace_id"]))
            st.info("Đã đổi workspace.")
    _workspace_banner()


def prime_curve_tab() -> None:
    _section("Sinh p", "Sinh p & Curve custom", "Tự sinh số nguyên tố p 512-bit bằng Miller-Rabin và tạo curve giáo dục trên Fp.", "BrainpoolP512r1 vẫn là curve chuẩn cho workflow bảo mật chính.")
    if _require_login() is None:
        return
    st.warning("Custom curve tự sinh chỉ phục vụ học tập nếu chưa có bậc nhóm n/order đã kiểm chứng.")
    st.subheader("1. Sinh số nguyên tố p 512-bit")
    rounds = st.number_input("Số vòng Miller-Rabin", min_value=5, max_value=80, value=40, step=5)
    if st.button("Sinh p 512-bit"):
        result = generate_prime_with_trace(512, int(rounds))
        st.session_state.generated_prime_result = result
        st.success(f"Đã sinh probable prime 512-bit sau {result.attempts} ứng viên.")
    result = st.session_state.get("generated_prime_result")
    if result:
        cols = st.columns(3)
        cols[0].metric("Độ dài bit", result.p.bit_length())
        cols[1].metric("Số vòng kiểm tra", result.rounds)
        cols[2].metric("Số ứng viên", result.candidate_count)
        render_copyable_big_number("p 512-bit vừa sinh", hex(result.p), "copy_generated_512_prime")
        st.text_area("Nhật ký sinh prime", "\n".join(result.trace), height=150)
        if st.button("Lưu p vào generated_primes.json"):
            record = _prime_store().save_generated_prime({"prime_id": f"p{result.bits}_{time.strftime('%Y%m%d_%H%M%S')}_{time.time_ns() % 1000000:06d}", "source": "prime_generation", "run_id": None, "bits": result.bits, "bit_length": result.bit_length, "p": hex(result.p), "test": "Miller-Rabin", "rounds": result.rounds, "candidate_count": result.candidate_count, "generation_time_ms": result.generation_time_ms, "created_at": time.strftime("%Y-%m-%dT%H:%M:%S")})
            st.success(f"Đã lưu {record['prime_id']}.")

    st.subheader("1b. Thử sinh số nguyên tố lớn nhất")
    c = st.columns(5)
    start_bits = c[0].number_input("Bit bắt đầu", min_value=64, max_value=8192, value=512, step=64)
    max_bits = c[1].number_input("Bit tối đa", min_value=64, max_value=8192, value=4096, step=64)
    step_bits = c[2].number_input("Bước tăng bit", min_value=64, max_value=2048, value=512, step=64)
    largest_rounds = c[3].number_input("Số vòng kiểm tra lớn nhất", min_value=5, max_value=80, value=40, step=5)
    time_limit = c[4].number_input("Giới hạn thời gian (s)", min_value=1, max_value=300, value=60, step=5)
    if st.button("Thử sinh số nguyên tố lớn nhất"):
        st.session_state.largest_prime_attempt = generate_largest_prime_with_time_limit(int(start_bits), int(max_bits), int(step_bits), int(largest_rounds), int(time_limit))
    largest = st.session_state.get("largest_prime_attempt")
    if largest:
        successes = list(largest.get("successes", []))
        failures = list(largest.get("failures", []))
        cols = st.columns(4)
        cols[0].metric("Prime lớn nhất", f"{largest.get('best_bits') or 'N/A'} bit")
        cols[1].metric("Thời gian", _ms_to_seconds_text(largest.get("total_time_ms")))
        cols[2].metric("Thành công", len(successes))
        cols[3].metric("Lý do dừng", _reason_vi(str(largest.get("stopped_reason"))))
        if largest.get("best_prime"):
            render_copyable_big_number("Số nguyên tố lớn nhất tìm được", str(largest["best_prime"]), "copy_best_prime")
        if successes:
            st.table(_success_rows(successes))
            for item in successes:
                with st.expander(f"Chi tiết prime {item.get('bits')}-bit - {item.get('prime_id', '')}"):
                    render_copyable_big_number("p", str(item.get("p", "")), f"copy_success_prime_{item.get('prime_id', item.get('bits'))}", expandable=False)
        if failures:
            st.table([{"STT": i, "Số bit": f.get("bits"), "Lý do": _reason_vi(str(f.get("reason")))} for i, f in enumerate(failures, 1)])
        if largest.get("best_prime") and st.button("Lưu kết quả lần chạy"):
            _prime_store().save_largest_prime_result(largest)
            st.success("Đã lưu kết quả vào data/.")

    st.subheader("2. Kiểm tra số nguyên tố")
    prime_text = st.text_area("Nhập p cần kiểm tra", placeholder="Nhập số nguyên dạng thập phân hoặc hex bắt đầu bằng 0x")
    check_rounds = st.number_input("Số vòng kiểm tra", min_value=5, max_value=80, value=40, step=5)
    if st.button("Kiểm tra Miller-Rabin"):
        try:
            p = int(prime_text.strip(), 0)
            probable = is_probable_prime(p, int(check_rounds))
            st.success("Kết quả: Có khả năng là số nguyên tố.") if probable else st.error("Kết quả: Hợp số.")
            cols = st.columns(3)
            cols[0].metric("Kết quả", "Probable prime" if probable else "Composite")
            cols[1].metric("Độ dài bit", p.bit_length())
            cols[2].metric("Số vòng", int(check_rounds))
            render_copyable_big_number("p vừa kiểm tra", hex(p), "copy_checked_prime")
        except ValueError:
            st.error("p không hợp lệ. Hãy nhập decimal hoặc hex dạng 0x...")

    st.subheader("3. Tạo curve custom từ p đã lưu")
    primes = _prime_store().load_generated_primes()
    if primes:
        labels = {f"{r['prime_id']} - {r['bits']}-bit": r for r in primes}
        selected = st.selectbox("Chọn p", list(labels.keys()))
        if st.button("Tạo curve custom"):
            selected_prime = labels[selected]
            record = generate_custom_curve_from_saved_prime(selected_prime)
            record = _prime_store().save_custom_curve(record)
            st.success(f"Đã tạo và lưu {record['curve_id']}.")
            _pill("p", record["p"], "gray", keep=18)
            _pill("a", record["a"], "gray", keep=18)
            _pill("b", record["b"], "gray", keep=18)
            cols = st.columns(2)
            p = int(record["p"], 0)
            a = int(record["a"], 0)
            b = int(record["b"], 0)
            from ecc.point import Point
            g = Point(int(record["gx"], 0), int(record["gy"], 0))
            cols[0].metric("discriminant != 0", curve_discriminant(p, a, b) != 0)
            cols[1].metric("G nằm trên curve", is_on_curve(g, p, a, b))
    else:
        st.info("Chưa có p đã lưu.")
    st.subheader("4. Danh sách đã lưu")
    saved_primes = _prime_store().load_generated_primes()
    if saved_primes:
        st.table(_prime_rows(saved_primes))
    saved_curves = _prime_store().load_custom_curves()
    if saved_curves:
        st.table(_curve_rows(saved_curves))
    runs = _prime_store().get_prime_runs_summary()
    if runs:
        st.table(runs)
    _custom_curve_ecies_demo_section()


def _custom_curve_ecies_demo_section() -> None:
    st.subheader("5. Mã hóa ECC demo bằng p tự sinh")
    st.info(
        "Section này chỉ dùng minh họa ECIES/ECDH trên curve tạo từ p tự sinh. "
        "Nếu chưa biết bậc nhóm n, không dùng curve này cho ECDSA hoặc luồng ghi chú chính."
    )
    custom_curves = _prime_store().load_custom_curves()
    if not custom_curves:
        st.info("Chưa có curve custom. Hãy tạo curve từ p đã lưu trước.")
        return

    labels = {}
    for curve in custom_curves:
        try:
            p_bits = int(str(curve.get("p", "0")), 0).bit_length()
        except ValueError:
            p_bits = "?"
        labels[f"{curve.get('curve_id')} | p={p_bits} bit | has_order={bool(curve.get('has_order', False))}"] = curve

    selected_label = st.selectbox("Chọn curve custom", list(labels.keys()))
    record = labels[selected_label]
    curve = CustomDemoCurve.from_record(record)
    p_bits = curve.p.bit_length()
    discriminant_ok = curve_discriminant(curve.p, curve.a, curve.b) != 0
    g_ok = curve.is_on_curve(curve.g)

    if not curve.has_order:
        st.warning(
            "Curve này chưa có bậc nhóm n. Demo dưới đây chỉ minh họa ECDH/ECIES bằng p tự sinh, "
            "không dùng cho ECDSA hoặc luồng ghi chú chính."
        )

    cols = st.columns(6)
    cols[0].metric("p bit length", p_bits)
    cols[1].metric("Prime nguồn", curve.source_prime_id or "N/A")
    cols[2].metric("discriminant != 0", discriminant_ok)
    cols[3].metric("G trên curve", g_ok)
    cols[4].metric("Đã có bậc nhóm n?", curve.has_order)
    cols[5].metric("Dùng ECDSA?", bool(record.get("usable_for_ecdsa", False)))

    with st.expander("Xem/copy tham số curve"):
        render_copyable_big_number("p", record.get("p", ""), "copy_custom_curve_p", expandable=False)
        render_copyable_big_number("a", record.get("a", ""), "copy_custom_curve_a", expandable=False)
        render_copyable_big_number("b", record.get("b", ""), "copy_custom_curve_b", expandable=False)
        render_copyable_big_number("G.x", record.get("gx", ""), "copy_custom_curve_gx", expandable=False)
        render_copyable_big_number("G.y", record.get("gy", ""), "copy_custom_curve_gy", expandable=False)

    plaintext = st.text_area("Nội dung cần mã hóa", placeholder="Nhập nội dung demo...")

    if st.button("Sinh cặp khóa demo cho người nhận"):
        st.session_state.custom_demo_curve_id = curve.curve_id
        st.session_state.custom_demo_keypair = custom_keygen_demo(curve)
        st.session_state.custom_demo_payload = None
        st.success("Đã sinh cặp khóa demo cho người nhận.")

    keypair = st.session_state.get("custom_demo_keypair")
    if keypair and st.session_state.get("custom_demo_curve_id") == curve.curve_id:
        public_key = keypair["public_key"]
        _pill("Public key Q.x", hex(public_key.x or 0), "gray", keep=18)
        _pill("Public key Q.y", hex(public_key.y or 0), "gray", keep=18)
        with st.expander("Xem private key demo"):
            st.warning("Private key này chỉ dùng cho demo hiện tại.")
            st.code(hex(int(keypair["private_key"])))
    else:
        keypair = None

    if st.button("Mã hóa bằng custom curve"):
        if not keypair:
            st.error("Hãy sinh cặp khóa demo cho người nhận trước.")
        elif not plaintext:
            st.error("Nội dung cần mã hóa không được để trống.")
        else:
            payload = custom_ecies_encrypt_demo(curve, keypair["public_key"], plaintext.encode("utf-8"))
            st.session_state.custom_demo_payload = payload
            st.success("Đã mã hóa bằng curve custom.")

    payload = st.session_state.get("custom_demo_payload")
    if payload and payload.get("curve_id") == curve.curve_id:
        _pill("R.x", payload["rx"], "gray", keep=18)
        _pill("R.y", payload["ry"], "gray", keep=18)
        _pill("salt", payload["salt"], "gray", keep=18)
        _pill("nonce", payload["nonce"], "gray", keep=18)
        _pill("Bản mã", payload["ciphertext"], "teal", keep=18)
        _pill("Thẻ xác thực", payload["tag"], "teal", keep=18)
        with st.expander("Xem payload đầy đủ"):
            st.code(json.dumps(payload, indent=2, ensure_ascii=False), language="json")

        if st.button("Giải mã thử"):
            decrypt_success = False
            plaintext_bytes = b""
            try:
                if not keypair:
                    raise ValueError("Thiếu private key demo.")
                plaintext_bytes = custom_ecies_decrypt_demo(curve, int(keypair["private_key"]), payload)
                decrypt_success = True
                st.success("Giải mã thành công.")
                st.text_area("Plaintext sau giải mã", plaintext_bytes.decode("utf-8"))
            except Exception as exc:
                st.error(f"Giải mã thất bại: tag không hợp lệ hoặc khóa sai. Chi tiết: {exc}")
            finally:
                _prime_store().save_custom_curve_crypto_run(
                    {
                        "run_id": f"custom_ecies_run_{time.strftime('%Y%m%d_%H%M%S')}_{time.time_ns() % 1000000:06d}",
                        "curve_id": curve.curve_id,
                        "source_prime_id": curve.source_prime_id,
                        "p_bits": p_bits,
                        "mode": "educational_ecies_demo",
                        "has_order": curve.has_order,
                        "plaintext_length": len(plaintext.encode("utf-8")) if plaintext else len(plaintext_bytes),
                        "ciphertext_length": len(payload.get("ciphertext", "")),
                        "decrypt_success": decrypt_success,
                        "created_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                        "warning": curve.warning,
                    }
                )

    runs = _prime_store().load_custom_curve_crypto_runs()
    if runs:
        st.markdown("**Lịch sử demo mã hóa bằng curve custom**")
        st.table(
            [
                {
                    "STT": idx,
                    "Run ID": run.get("run_id"),
                    "Mã curve": run.get("curve_id"),
                    "p bits": run.get("p_bits"),
                    "Kết quả giải mã": "Thành công" if run.get("decrypt_success") else "Thất bại",
                    "Thời điểm": run.get("created_at"),
                }
                for idx, run in enumerate(runs, 1)
            ]
        )


def users_keys_tab() -> None:
    _section("Khóa", "Sinh khóa", "Quản lý user local và cặp khóa ECC lưu trong users.json.", "Sinh khóa cho tài khoản hiện tại; display_name lấy từ users.json.")
    current_user = _require_login()
    if current_user is None:
        return
    _flow(["private key d", "Q = dG", "public key", "fingerprint", "users.json"])
    _show_user_key_card(current_user, current=True)
    if not _store().user_has_key(current_user):
        if st.button("Sinh khóa cho tài khoản này"):
            updated = _store().generate_key_for_user(str(current_user["user_id"]), st.session_state.curve, _log())
            st.session_state.current_user_id = updated["user_id"]
            st.success("Đã sinh khóa và lưu vào users.json.")
            st.rerun()
    else:
        confirm = st.checkbox("Tôi hiểu tạo lại khóa sẽ khiến ghi chú cũ mã hóa cho khóa cũ không giải mã được.")
        if st.button("Tạo lại khóa cho tài khoản hiện tại"):
            if not confirm:
                st.warning("Hãy xác nhận rủi ro trước khi tạo lại khóa.")
            else:
                _store().generate_key_for_user(str(current_user["user_id"]), st.session_state.curve, _log())
                st.success("Đã tạo lại khóa và cập nhật users.json.")
                st.rerun()
    st.subheader("Danh sách users từ users.json")
    for user in _users():
        _show_user_key_card(user, current=user.get("user_id") == current_user.get("user_id"))


def create_note_tab() -> None:
    _section("Ghi chú", "Tạo ghi chú", "Tạo ghi chú cá nhân hoặc ghi chú chia sẻ đã mã hóa.", "Ghi chú cá nhân mã hóa cho chính bạn; ghi chú chia sẻ mã hóa cho cả người nhận và tác giả.")
    author = _require_login()
    workspace = _require_workspace()
    if author is None or workspace is None:
        return
    if not _store().user_has_key(author):
        st.warning("Bạn chưa có khóa ECC. Hãy vào Sinh khóa trước.")
        return
    _flow(["plaintext", "public key recipient", "ECDH", "HKDF-SHA512", "AES-256-GCM", "notes.json"])
    with st.form("create_note"):
        note_type_label = st.selectbox("Loại ghi chú", ["Ghi chú cá nhân", "Ghi chú chia sẻ"])
        note_type = "personal" if note_type_label == "Ghi chú cá nhân" else "shared"
        recipient = author
        if note_type == "shared":
            recipients = [u for u in _users() if u.get("user_id") != author.get("user_id") and _store().user_has_key(u)]
            labels = {f"{u.get('display_name')} ({u.get('user_id')})": u for u in recipients}
            recipient_label = st.selectbox("Người nhận", list(labels.keys()) if labels else ["Chưa có người nhận hợp lệ"])
            recipient = labels.get(recipient_label)
            st.info("Ghi chú chia sẻ được mã hóa 2 lần: một payload cho người nhận và một payload cho chính người gửi.")
        title = st.text_input("Tiêu đề", placeholder="Ghi chú môn mật mã")
        content = st.text_area("Nội dung ghi chú riêng tư", placeholder="Nội dung này sẽ được mã hóa trước khi lưu.")
        submitted = st.form_submit_button("Mã hóa, ký số và lưu")
    if submitted:
        try:
            if not title.strip() or not content.strip():
                raise ValueError("Tiêu đề và nội dung không được để trống.")
            if recipient is None:
                raise ValueError("Cần chọn người nhận hợp lệ.")
            note = _store().create_secure_note(title.strip(), content, str(author["user_id"]), str(recipient["user_id"]), str(workspace["workspace_id"]), note_type, st.session_state.curve, _log())
            st.success(f"Đã mã hóa và ký ghi chú {note['note_id']}.")
            st.metric("Access payloads", len(note.get("access", [])))
            for entry in note.get("access", []):
                st.markdown(f"**Payload cho {_user_name(str(entry.get('user_id')))} ({entry.get('role')})**")
                payload = entry["payload"]
                _pill("Ciphertext", payload.get("ciphertext"), "gray", keep=18)
                _pill("AES-GCM tag", payload.get("tag"), "teal", keep=18)
        except Exception as exc:
            st.error(str(exc))


def _note_label(note: dict[str, Any]) -> str:
    note_type = "cá nhân" if note.get("note_type") == "personal" else "chia sẻ"
    return f"{note.get('note_id')} - {note.get('title')} - {_user_name(str(note.get('author_user_id')))} → {_user_name(str(note.get('recipient_user_id')))} - {note_type} - {note.get('created_at')}"


def _note_access_entry(note: dict[str, Any], user_id: str) -> dict[str, Any] | None:
    normalized = _store().normalize_note(note)
    return next((entry for entry in normalized.get("access", []) if entry.get("user_id") == user_id), None)


def _first_note_payload(note: dict[str, Any]) -> dict[str, Any] | None:
    normalized = _store().normalize_note(note)
    access = normalized.get("access", [])
    return access[0].get("payload") if access else normalized.get("payload")


def inbox_tab() -> None:
    _section("Hộp thư", "Hộp thư / Giải mã", "Xem hộp thư đến, note đã gửi và giải mã khi bạn có quyền đọc.", "App xác minh ECDSA trước, sau đó AES-GCM mới trả plaintext.")
    user = _require_login()
    workspace = _require_workspace()
    if user is None or workspace is None:
        return
    workspace_id = str(workspace["workspace_id"])
    view = st.selectbox("Chế độ xem", ["Hộp thư đến", "Đã gửi", "Có quyền đọc"])
    if view == "Hộp thư đến":
        notes = _store().list_notes_for_user(str(user["user_id"]), workspace_id)
    elif view == "Đã gửi":
        notes = _store().list_sent_notes(str(user["user_id"]), workspace_id)
    else:
        notes = _store().list_accessible_notes(str(user["user_id"]), workspace_id)
    if not notes:
        st.warning("Chưa có ghi chú phù hợp trong workspace này.")
        return
    labels = {_note_label(note): note for note in notes}
    note = _store().normalize_note(labels[st.selectbox("Chọn ghi chú", list(labels.keys()))])
    access_entry = _note_access_entry(note, str(user["user_id"]))
    payload = access_entry.get("payload") if access_entry else _first_note_payload(note)
    cols = st.columns(4)
    cols[0].metric("Tác giả", _user_name(str(note.get("author_user_id"))))
    cols[1].metric("Người nhận", _user_name(str(note.get("recipient_user_id"))))
    cols[2].metric("Algorithm", payload.get("algorithm", "N/A") if payload else "N/A")
    cols[3].metric("Created", note.get("created_at"))
    if access_entry:
        st.info(f"Bạn có quyền đọc ghi chú này với vai trò: {access_entry.get('role', 'reader')}.")
    else:
        st.warning("Bạn không nằm trong access list của ghi chú này nên không thể giải mã nội dung.")
    signature_ok = _store().verify_note_signature(note, st.session_state.curve, _log())
    st.write(f"Trạng thái chữ ký ECDSA: **{'Hợp lệ' if signature_ok else 'Không hợp lệ'}**")
    if st.button("Xác minh & Giải mã"):
        try:
            plaintext = _store().decrypt_note_for_user(note, str(user["user_id"]), st.session_state.curve, _log())
            st.success("Xác minh và giải mã thành công.")
            st.text_area("Bản rõ (plaintext)", plaintext)
        except Exception as exc:
            st.error(str(exc))


def share_tab() -> None:
    _section("ECDH", "Mô phỏng ECDH", "Minh họa shared secret giữa sender và recipient, không tạo note thật.", "Sender tính S = kQ_recipient; recipient tính S = d_recipientR.")
    if _require_login() is None:
        return
    keyed_users = [u for u in _users() if _store().user_has_key(u)]
    if len(keyed_users) < 2:
        st.warning("Cần ít nhất hai user đã có key pair để mô phỏng ECDH.")
        return
    labels = {f"{u.get('display_name')} ({u.get('user_id')})": u for u in keyed_users}
    sender_label = st.selectbox("Sender", list(labels.keys()))
    sender = labels[sender_label]
    recipient_labels = [label for label, item in labels.items() if item.get("user_id") != sender.get("user_id")]
    recipient_label = st.selectbox("Recipient", recipient_labels)
    recipient = labels[recipient_label]
    _flow(["Sender: k", "R = kG", "S_sender = kQ_recipient", "Recipient: d_recipient + R", "S_recipient = d_recipientR"])
    st.info("Đây là cơ sở toán học giúp người gửi và người nhận tạo cùng khóa AES mà không truyền private key.")
    if st.button("Chạy mô phỏng ECDH"):
        try:
            result = _store().simulate_ecdh(str(sender["user_id"]), str(recipient["user_id"]), st.session_state.curve, _log())
            st.success(f"Hai shared secret trùng nhau: {'Có' if result['matches'] else 'Không'}")
            _pill("ephemeral k", hex(result["k"]), "gray", keep=18)
            _pill("R.x", hex(result["r"].x or 0), "teal", keep=18)
            _pill("S_sender.x", hex(result["s_sender"].x or 0), "gray", keep=18)
            _pill("S_recipient.x", hex(result["s_recipient"].x or 0), "gray", keep=18)
        except Exception as exc:
            st.error(str(exc))


def tamper_tab() -> None:
    _section("Tamper", "Demo chỉnh sửa", "Tạo bản tampered trong memory để chứng minh dữ liệu bị can thiệp sẽ bị phát hiện.", "Không phá note gốc trong notes.json khi chạy demo chỉnh sửa.")
    user = _require_login()
    workspace = _require_workspace()
    if user is None or workspace is None:
        return
    notes = _store().list_workspace_notes(str(workspace["workspace_id"]))
    if not notes:
        st.warning("Chưa có ghi chú nào trong workspace này.")
        return
    labels = {_note_label(note): note for note in notes}
    note = labels[st.selectbox("Chọn note để tạo bản tampered", list(labels.keys()))]
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Sửa ciphertext"):
            st.session_state.tampered_note = _store().tampered_copy(note, "ciphertext")
            st.warning("Đã tạo bản tampered trong memory: ciphertext bị sửa.")
    with col2:
        if st.button("Sửa AES-GCM tag"):
            st.session_state.tampered_note = _store().tampered_copy(note, "tag")
            st.warning("Đã tạo bản tampered trong memory: AES-GCM tag bị sửa.")
    if st.button("Thử xác minh & giải mã bản tampered"):
        try:
            tampered = st.session_state.tampered_note
            if not tampered:
                raise ValueError("Chưa có bản tampered. Hãy bấm sửa ciphertext hoặc tag trước.")
            plaintext = _store().decrypt_note_for_user(tampered, str(user["user_id"]), st.session_state.curve, _log())
            st.text_area("Bản rõ (plaintext)", plaintext)
        except Exception as exc:
            st.error(f"Giải mã thất bại: {exc}")
            st.info("Điều này chứng minh dữ liệu bị can thiệp sẽ bị phát hiện.")


def logs_tab() -> None:
    _section("Log", "Nhật ký tính toán", "Xem các bước ECC, ECDH/ECIES, ECDSA và AES-GCM metadata.", "Dùng cho học tập: công thức và bước tính được ghi lại trong quá trình demo.")
    st.warning("Teaching-17 chỉ dùng để minh họa công thức, không đáp ứng yêu cầu p 512-bit.")
    col1, col2 = st.columns(2)
    with col1:
        if st.button("Tạo log mẫu Teaching-17"):
            _log().clear()
            demo_curve = teaching_curve()
            demo_curve.scalar_mult(7, demo_curve.g, _log())
    with col2:
        if st.button("Xóa nhật ký"):
            _log().clear()
    category = st.selectbox("Lọc nhật ký", ["Tất cả", "ECC math", "ECDH/ECIES", "ECDSA", "AES-GCM"])
    lines = _log().entries
    if category == "ECC math":
        patterns = ["lambda", "Euclid", "cộng", "nhân đôi", "scalar"]
        lines = [line for line in lines if any(pattern in line for pattern in patterns)]
    elif category == "ECDH/ECIES":
        patterns = ["ECIES", "ECDH", "R=kG", "S=kQ", "S=dR", "HKDF"]
        lines = [line for line in lines if any(pattern in line for pattern in patterns)]
    elif category == "ECDSA":
        lines = [line for line in lines if "ECDSA" in line or "u1=" in line or "u2=" in line or "r=R.x" in line]
    elif category == "AES-GCM":
        lines = [line for line in lines if "AES-GCM" in line or "AAD=" in line or "tag" in line or "nonce" in line]
    st.text_area("Nhật ký chi tiết", "\n".join(lines), height=520)


def render_public_app() -> None:
    st.sidebar.title("SecureNote-ECC")
    st.sidebar.info("Chưa đăng nhập")
    pages = {"home": overview_tab, "login": account_tab, "register": register_tab}
    if st.session_state.get("public_page") not in pages:
        st.session_state.public_page = "home"
    st.sidebar.markdown("### Điều hướng")
    _nav_button("Trang chủ", "home", public=True)
    _nav_button("Đăng nhập", "login", public=True)
    _nav_button("Đăng ký", "register", public=True)
    pages[st.session_state.public_page]()


def render_authenticated_app(current_user: dict[str, Any]) -> None:
    st.sidebar.title("SecureNote-ECC")
    st.sidebar.success(f"Xin chào, {current_user.get('display_name')}")
    pages = {"dashboard": overview_tab, "prime_curve": prime_curve_tab, "workspace": workspace_tab, "keys": users_keys_tab, "create_note": create_note_tab, "inbox": inbox_tab, "share": share_tab, "tamper": tamper_tab, "logs": logs_tab}
    if st.session_state.get("current_page") not in pages:
        st.session_state.current_page = "dashboard"
    st.sidebar.markdown("### Dashboard")
    _nav_button("Tổng quan", "dashboard")
    _nav_button("Sinh p & Curve custom", "prime_curve")
    _nav_button("Không gian ghi chú", "workspace")
    _nav_button("Sinh khóa", "keys")
    _nav_button("Tạo ghi chú", "create_note")
    _nav_button("Hộp thư / Giải mã", "inbox")
    _nav_button("Mô phỏng ECDH", "share")
    _nav_button("Demo chỉnh sửa", "tamper")
    _nav_button("Nhật ký tính toán", "logs")
    st.sidebar.divider()
    if st.sidebar.button("Đăng xuất", use_container_width=True):
        st.session_state.current_user_id = None
        _store().set_current_user(None)
        st.session_state.tampered_note = None
        st.session_state.current_page = "dashboard"
        st.rerun()
    pages[st.session_state.current_page]()


def main() -> None:
    st.set_page_config(page_title="SecureNote-ECC", layout="wide", initial_sidebar_state="expanded")
    _inject_css()
    _state_init()
    current_user = _current_user()
    if current_user is None:
        render_public_app()
    else:
        render_authenticated_app(current_user)
