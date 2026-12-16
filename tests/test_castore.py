import pytest
from cert_chain_resolver.castore.base_store import CAStore
from cert_chain_resolver.exceptions import RootCertificateNotFound
from cert_chain_resolver.models import Cert
from cryptography.hazmat.primitives.asymmetric import ed25519

from ._certgen import ListStore, make_cert, make_key, text
from ._utils import CRYPTOGRAPHY_MAJOR


def test_find_issuer_candidates_needs_impl(mocker):
    m = mocker.Mock(spec=Cert)
    with pytest.raises(NotImplementedError):
        CAStore().find_issuer_candidates(m)


def test_find_issuer_checks_signatures_it_cannot_verify_without_crashing():
    k = ed25519.Ed25519PrivateKey.generate()
    root = make_cert("R", k, algorithm=None)
    leaf = Cert(make_cert("leaf", make_key(), issuer="R", issuer_key=k, algorithm=None))
    if CRYPTOGRAPHY_MAJOR >= 40:
        assert ListStore(root).find_issuer(leaf) == Cert(root)
    else:
        with pytest.raises(RootCertificateNotFound):
            ListStore(root).find_issuer(leaf)


def test_find_issuer_ignores_how_the_names_are_encoded():
    from cryptography import x509
    from cryptography.x509.name import _ASN1Type
    from cryptography.x509.oid import NameOID

    def cn(t):
        return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text("R"), _type=t)])

    k = make_key()
    root = make_cert(cn(_ASN1Type.UTF8String), k)
    leaf = make_cert(
        "leaf", make_key(), issuer=cn(_ASN1Type.PrintableString), issuer_key=k
    )
    assert ListStore(root).find_issuer(Cert(leaf)) == Cert(root)
