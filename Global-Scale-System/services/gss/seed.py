"""Dados iniciais do laboratório. Fonte única para nós, SQL e reinício."""

from __future__ import annotations

# Cada região tem dois nós (réplica primária e secundária) com base de dados própria.
REGIONS = {
    "EU": {"name": "Europa", "currency": "EUR", "nodes": ["node-eu-1", "node-eu-2"], "port": 8101},
    "AM": {"name": "Américas", "currency": "USD", "nodes": ["node-am-1", "node-am-2"], "port": 8103},
    "AF": {"name": "África", "currency": "MZN", "nodes": ["node-af-1", "node-af-2"], "port": 8105},
    "AS": {"name": "Ásia", "currency": "CNY", "nodes": ["node-as-1", "node-as-2"], "port": 8107},
}
REGION_ORDER = ["EU", "AM", "AF", "AS"]
NODE_IDS = [n for r in REGION_ORDER for n in REGIONS[r]["nodes"]]

# Taxas indicativas: unidades da moeda por 1 USD (editáveis pelo administrador).
DEFAULT_RATES = {"USD": "1", "EUR": "0.92", "MZN": "63.90", "CNY": "7.20"}
CURRENCIES = ["USD", "EUR", "MZN", "CNY"]

ACCOUNTS = [
    {"id": "EU-1001", "holder": "Lenna Mulungo", "region": "EU", "city": "Lisboa", "balance_cents": 1_500_000},
    {"id": "EU-1002", "holder": "Beyna Pereira", "region": "EU", "city": "Madrid", "balance_cents": 820_050},
    {"id": "EU-1003", "holder": "Antonio Melinna", "region": "EU", "city": "Paris", "balance_cents": 4_300_000},
    {"id": "EU-9001", "holder": "Loja Europa Comércio", "region": "EU", "city": "Lisboa", "balance_cents": 0, "kind": "merchant"},
    {"id": "AM-2001", "holder": "Shell Matavela", "region": "AM", "city": "Nova Iorque", "balance_cents": 1_200_000},
    {"id": "AM-2002", "holder": "Machava Kauet", "region": "AM", "city": "São Paulo", "balance_cents": 760_000},
    {"id": "AM-2003", "holder": "Melton Gil", "region": "AM", "city": "Toronto", "balance_cents": 2_500_000},
    {"id": "AM-9001", "holder": "Loja Américas Comércio", "region": "AM", "city": "Miami", "balance_cents": 0, "kind": "merchant"},
    {"id": "AF-3001", "holder": "Amélia Cossa", "region": "AF", "city": "Maputo", "balance_cents": 95_000_000},
    {"id": "AF-3002", "holder": "Tomás Sitoe", "region": "AF", "city": "Joanesburgo", "balance_cents": 48_000_000},
    {"id": "AF-3003", "holder": "Nádia Bila", "region": "AF", "city": "Nairobi", "balance_cents": 120_000_000},
    {"id": "AF-9001", "holder": "Loja África Comércio", "region": "AF", "city": "Maputo", "balance_cents": 0, "kind": "merchant"},
    {"id": "AS-4001", "holder": "Wei Zhang", "region": "AS", "city": "Xangai", "balance_cents": 8_500_000},
    {"id": "AS-4002", "holder": "Mei Lin", "region": "AS", "city": "Shenzhen", "balance_cents": 3_200_000},
    {"id": "AS-4003", "holder": "Hiro Tanaka", "region": "AS", "city": "Hong Kong", "balance_cents": 12_000_000},
    {"id": "AS-9001", "holder": "Loja Ásia Comércio", "region": "AS", "city": "Xangai", "balance_cents": 0, "kind": "merchant"},
]
for _a in ACCOUNTS:
    _a.setdefault("kind", "customer")
    _a["currency"] = REGIONS[_a["region"]]["currency"]

USERS = [
    {"username": "admin", "password": "Admin#2026", "full_name": "Administrador", "role": "admin"},
    {"username": "operador", "password": "Operador#2026", "full_name": "Operador de Mesa", "role": "operator"},
    {"username": "auditor", "password": "Auditor#2026", "full_name": "Auditor Interno", "role": "auditor"},
]


def accounts_for(region: str) -> list[dict]:
    return [a for a in ACCOUNTS if a["region"] == region]


def region_of(account_id: str) -> str:
    prefix = account_id.split("-", 1)[0]
    if prefix in REGIONS:
        return prefix
    raise ValueError(f"conta sem fragmento conhecido: {account_id}")


def region_of_node(node_id: str) -> str:
    for region, cfg in REGIONS.items():
        if node_id in cfg["nodes"]:
            return region
    raise ValueError(f"nó desconhecido: {node_id}")


def peer_of(node_id: str) -> str:
    cfg = REGIONS[region_of_node(node_id)]
    a, b = cfg["nodes"]
    return b if node_id == a else a
