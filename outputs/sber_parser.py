#!/usr/bin/env python3
"""Deprecated shim. The parser now lives in :mod:`sber_unofficial.models` and
the offline HAR CLI in :mod:`sber_unofficial.har`.

No in-repo consumer remains; kept only for out-of-tree scripts and no longer
shipped in the wheel. Run the offline CLI as ``python -m sber_unofficial.har``;
running this file by path no longer works.
"""

from __future__ import annotations

from sber_unofficial._http import OPERATIONS_PATH, PRODUCTS_PATH
from sber_unofficial.har import _is_sber_url, _ledger, main, parse_har, self_test
from sber_unofficial.models import (
    MOSCOW,
    PAN_CANDIDATE,
    Account,
    Card,
    CardLedgerEntry,
    Money,
    Operation,
    ParseError,
    Resource,
    _jsonable,
    _write_private_json,
    parse_operations,
    parse_products,
)

__all__ = [
    "MOSCOW",
    "OPERATIONS_PATH",
    "PAN_CANDIDATE",
    "PRODUCTS_PATH",
    "Account",
    "Card",
    "CardLedgerEntry",
    "Money",
    "Operation",
    "ParseError",
    "Resource",
    "_is_sber_url",
    "_jsonable",
    "_ledger",
    "_write_private_json",
    "main",
    "parse_har",
    "parse_operations",
    "parse_products",
    "self_test",
]

if __name__ == "__main__":
    main()
