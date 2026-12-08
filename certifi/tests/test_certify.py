import hashlib
import os
import re
import ssl
import unittest

import certifi

# CVE-2023-37920: the E-Tugra root certificates must not be part of the bundle.
# See https://github.com/certifi/python-certifi/security/advisories/GHSA-xqr8-7jwr-rhp7
E_TUGRA_SHA256_FINGERPRINTS = {
    # E-Tugra Certification Authority
    "b0bfd52bb0d7d9bd92bf5d4dc13da255c02c542f378365ea893911f55e55f23c",
    # E-Tugra Global Root CA RSA v3
    "ef66b0b10a3cdb9f2e3648c76bd2af18ead2bfe6f117655e28c4060da1a3f4c2",
    # E-Tugra Global Root CA ECC v3
    "873f4685fa7f563625252e6d36bcd7f16fc24951f264e47e1b954f4908cdca13",
}

# CVE-2024-39689: the GLOBALTRUST root certificates must not be part of the bundle.
# See https://github.com/certifi/python-certifi/security/advisories/GHSA-248v-346w-9cwc
GLOBALTRUST_SHA256_FINGERPRINTS = {
    # GLOBALTRUST 2020
    "9a296a5182d1d451a2e37f439b74daafa267523329f90f9a0d2007c334e23c9a",
}

# CVE-2026-144304: the emSign ECC Root CA - G3 certificate must not be part of
# the bundle.
# See https://github.com/certifi/python-certifi/commit/5cb238caeeb6c30ec1a7309ad3e16a5aa7b10ce8
EMSIGN_G3_SHA256_FINGERPRINTS = {
    # emSign ECC Root CA - G3
    "86a1ecba089c4a8d3bbe2734c612ba341d813e043cf9e8a862cd5c57a36bbe6b",
}


class TestCertifi(unittest.TestCase):
    def test_cabundle_exists(self) -> None:
        assert os.path.exists(certifi.where())

    def test_read_contents(self) -> None:
        content = certifi.contents()
        assert "-----BEGIN CERTIFICATE-----" in content

    def test_py_typed_exists(self) -> None:
        assert os.path.exists(
            os.path.join(os.path.dirname(certifi.__file__), 'py.typed')
        )

    def test_e_tugra_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        pem_certs = re.findall(
            r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
            content,
            re.DOTALL,
        )
        assert pem_certs
        fingerprints = {
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            for pem in pem_certs
        }
        assert not fingerprints & E_TUGRA_SHA256_FINGERPRINTS
        assert "E-Tugra" not in content

    def test_e_tugra_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        assert trusted
        assert not trusted & E_TUGRA_SHA256_FINGERPRINTS

    def test_globaltrust_roots_not_in_bundle(self) -> None:
        content = certifi.contents()
        pem_certs = re.findall(
            r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
            content,
            re.DOTALL,
        )
        assert pem_certs
        fingerprints = {
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            for pem in pem_certs
        }
        assert not fingerprints & GLOBALTRUST_SHA256_FINGERPRINTS
        assert "GLOBALTRUST" not in content
        assert "e-commerce monitoring GmbH" not in content

    def test_globaltrust_roots_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        assert trusted
        assert not trusted & GLOBALTRUST_SHA256_FINGERPRINTS

    def test_emsign_ecc_g3_root_not_in_bundle(self) -> None:
        content = certifi.contents()
        pem_certs = re.findall(
            r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----",
            content,
            re.DOTALL,
        )
        assert pem_certs
        fingerprints = {
            hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem)).hexdigest()
            for pem in pem_certs
        }
        assert not fingerprints & EMSIGN_G3_SHA256_FINGERPRINTS
        assert "emSign ECC Root CA - G3" not in content

    def test_emsign_ecc_g3_root_not_trusted_by_ssl_context(self) -> None:
        context = ssl.create_default_context(cafile=certifi.where())
        trusted = {
            hashlib.sha256(der).hexdigest()
            for der in context.get_ca_certs(binary_form=True)
        }
        assert trusted
        assert not trusted & EMSIGN_G3_SHA256_FINGERPRINTS
