import pytest

from cert_chain_resolver.exceptions import ImproperlyFormattedCert
from .fixtures import TEST_CERTS_IN_VARIOUS_FORMATS
from cert_chain_resolver.utils import load_bytes_to_x509, load_bytes_to_x509_all
from cryptography.x509 import Certificate


@pytest.mark.parametrize("file_type,source_file", TEST_CERTS_IN_VARIOUS_FORMATS.items())
def test_load_bytes_to_x509(file_type, source_file):
    with open(source_file, "rb") as f:
        content = f.read()
        res = load_bytes_to_x509(content)
        assert isinstance(res, Certificate)


def test_load_other_text_raises():
    with pytest.raises(ImproperlyFormattedCert):
        load_bytes_to_x509(b"just text")


@pytest.mark.parametrize("file_type,source_file", TEST_CERTS_IN_VARIOUS_FORMATS.items())
def test_load_bytes_to_x509_all_returns_one_for_a_single_cert(file_type, source_file):
    with open(source_file, "rb") as f:
        certs = load_bytes_to_x509_all(f.read())
    assert len(certs) == 1
    assert isinstance(certs[0], Certificate)


@pytest.mark.filterwarnings(
    "ignore:PKCS#7 certificates could not be parsed as DER:UserWarning"
)
def test_load_bytes_to_x509_all_returns_every_cert_in_a_p7c():
    # The Sectigo R46 file holds the self-signed root and two cross-signs.
    with open("tests/certs/ca/sectigo_r46.p7c", "rb") as f:
        certs = load_bytes_to_x509_all(f.read())
    assert len({c.subject.rfc4514_string() for c in certs}) == 1
    assert len({c.issuer.rfc4514_string() for c in certs}) == 3


def test_load_bytes_to_x509_all_raises_on_junk():
    with pytest.raises(ImproperlyFormattedCert):
        load_bytes_to_x509_all(b"just text")
