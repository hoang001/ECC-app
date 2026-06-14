from __future__ import annotations

from ui.streamlit_ui import format_long_hex


def test_format_long_hex_short_value():
    assert format_long_hex("0x1234", head=4, tail=4) == "0x1234"


def test_format_long_hex_long_value():
    value = "0x" + "a" * 40 + "b" * 40
    formatted = format_long_hex(value, head=10, tail=10)

    assert formatted.startswith("0xaaaaaaaa")
    assert formatted.endswith("bbbbbbbbbb")
    assert "..." in formatted
