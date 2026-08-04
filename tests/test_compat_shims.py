"""Backward-compat shims re-export the canonical objects (nothing else gates them)."""

import sber_client
import sber_unofficial._http as _http
import sber_unofficial.errors as errors
import sber_unofficial.har as har
import sber_unofficial.models as models
import outputs.sber_parser as sber_parser


def test_sber_client_shim_reexports_canonical_objects():
    assert sber_client.SberClient.__name__ == "SberClient"
    # A4: the legacy exception names are aliases of the package hierarchy.
    assert sber_client.MissingSession is errors.MissingSession
    assert sber_client.SberClientError is errors.SberError
    assert issubclass(errors.MissingSession, sber_client.SberClientError)
    # Primitives and parser come from their new homes, not a private copy.
    assert sber_client._default_from is _http._default_from
    assert sber_client.parse_products is models.parse_products
    assert sber_client._write_private_json is models._write_private_json


def test_outputs_shim_reexports_canonical_objects():
    assert sber_parser.parse_har is har.parse_har
    assert sber_parser.self_test is har.self_test
    assert sber_parser.parse_products is models.parse_products
    assert sber_parser.parse_operations is models.parse_operations
    assert sber_parser._write_private_json is models._write_private_json
    assert sber_parser.PRODUCTS_PATH == _http.PRODUCTS_PATH
