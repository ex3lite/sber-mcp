def test_parser_self_test() -> None:
    # The parser's in-module self_test is the only coverage for parse_har,
    # _ledger, _jsonable and the write-private-json symlink/0600 guarantees.
    from sber_unofficial.har import self_test

    self_test()
