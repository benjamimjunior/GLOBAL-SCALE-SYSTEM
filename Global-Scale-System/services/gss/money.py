"""Montantes em centavos e conversão cambial determinística (Decimal, sem float)."""

from __future__ import annotations

import re
from decimal import ROUND_HALF_EVEN, Decimal, InvalidOperation


def parse_amount_to_cents(value) -> int:
    if isinstance(value, bool) or isinstance(value, int):
        raise ValueError("indique o montante como texto com duas casas, por exemplo 25.00")
    text = str(value).strip()
    if not re.fullmatch(r"\d+\.\d{2}", text):
        raise ValueError("montante inválido: use o formato 25.00")
    try:
        amount = Decimal(text)
    except InvalidOperation as exc:
        raise ValueError("montante inválido") from exc
    cents = int(amount * 100)
    if cents <= 0:
        raise ValueError("o montante tem de ser positivo")
    return cents


SYMBOLS = {"USD": "$", "EUR": "€", "MZN": "MT ", "CNY": "¥"}


def format_money(cents: int, currency: str = "USD") -> str:
    sign = "-" if int(cents) < 0 else ""
    value = abs(int(cents))
    sym = SYMBOLS.get(currency, currency + " ")
    return f"{sign}{sym}{value // 100:,}.{value % 100:02d}"


def format_usd(cents: int) -> str:
    return format_money(cents, "USD")


def convert_cents(cents: int, src: str, dst: str, per_usd: dict) -> tuple[int, str]:
    """Converte centavos src→dst. `per_usd[c]` = unidades de c por 1 USD.
    Devolve (centavos_destino, taxa_cruzada como texto)."""
    if src == dst:
        return int(cents), "1"
    try:
        rate = Decimal(str(per_usd[dst])) / Decimal(str(per_usd[src]))
    except (KeyError, InvalidOperation, ZeroDivisionError) as exc:
        raise ValueError(f"sem taxa de câmbio para {src}→{dst}") from exc
    out = (Decimal(int(cents)) * rate).quantize(Decimal("1"), rounding=ROUND_HALF_EVEN)
    return int(out), format(rate.quantize(Decimal("0.00000001")), "f")
