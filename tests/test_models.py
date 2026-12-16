from cert_chain_resolver.exceptions import MissingCertProperty
from .fixtures import BUNDLE_FIXTURES, CERT_FIXTURES, certfixture_to_id
from cryptography import x509
from cert_chain_resolver.models import Cert, CertificateChain
from cryptography.x509.oid import ExtensionOID, AuthorityInformationAccessOID, NameOID
import pytest
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.hazmat.primitives.asymmetric.ec import ECDSA, EllipticCurvePublicKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15
from cryptography.exceptions import InvalidSignature
from ._utils import make_utc_aware_if_cryptography_above_42
from ._certgen import fps, make_cert, make_key, text
from ._utils import CRYPTOGRAPHY_MAJOR
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cert_chain_resolver.exceptions import CrossSignSelectionError



try:
    from contextlib import nullcontext as does_not_raise
except ImportError:
    from contextlib import contextmanager

    @contextmanager  # type: ignore[no-redef]
    def does_not_raise():
        yield


try:
    unicode  # type: ignore
except NameError:
    unicode = str


@pytest.fixture
def mock_x509(mocker):
    return mocker.Mock(spec=x509.Certificate)


@pytest.fixture
def mock_cert(mocker, mock_x509):
    cert = mocker.Mock(spec=Cert)
    cert._x509 = mock_x509
    return cert


@pytest.mark.parametrize("cert", CERT_FIXTURES, ids=certfixture_to_id)
def test_certcontainer_x509_helper_props(cert):
    c = Cert(cert["cert_x509"])

    fixture = cert["meta"]
    assert fixture["issuer"] == c.issuer
    assert fixture["subject"] == c.subject
    assert fixture["common_name"] == c.common_name
    assert fixture["san"] == c.subject_alternative_names
    assert fixture["ca"] == c.is_ca
    assert fixture["serial"] == c.serial
    assert fixture["signature_algorithm"] == c.signature_hash_algorithm
    assert make_utc_aware_if_cryptography_above_42(fixture["not_before"]) == c.not_valid_before
    assert make_utc_aware_if_cryptography_above_42(fixture["not_after"]) == c.not_valid_after
    assert fixture["fingerprint_sha256"] == c.fingerprint
    assert fixture["ca_issuer_access_location"] == c.ca_issuer_access_location


def test_cert_constructor_requires_x509():
    with pytest.raises(TypeError, match="Argument must be a x509"):
        Cert("not a x509 obj")


def test_cert__eq__not_impl(mocker):
    assert (
        Cert(mocker.Mock(spec=x509.Certificate)).__eq__("Not a Cert") == NotImplemented
    )


@pytest.mark.parametrize(
    "_subject",
    ["CA - XD 9001", pytest.param("CN=github.com,O=GitHub", marks=[pytest.mark.xfail])],
)
def test_certcontainer_x509_is_root(_subject):
    class CertOverride(Cert):
        subject = _subject
        issuer = "CA - XD 9001"
        __init__ = lambda *_: None

    c = CertOverride(None)
    assert c.is_root == True


@pytest.mark.parametrize("cert", CERT_FIXTURES, ids=certfixture_to_id)
def test_certcontainer_x509_exports(cert):
    c = Cert(cert["cert_x509"])
    a = unicode(cert["cert_pem"], "ascii")
    b = c.export()

    assert a == b


def test_chaincontainer_props(mocker):
    leaf = mocker.MagicMock()
    leaf.is_ca = False
    intermediate1 = mocker.MagicMock()
    intermediate1.is_ca = True
    intermediate1.is_root = False
    intermediate2 = mocker.MagicMock()
    intermediate2.is_ca = True
    intermediate2.is_root = False
    root = mocker.MagicMock()
    root.is_ca = True
    root.is_root = True

    c = CertificateChain()
    for cert in [leaf, intermediate1, intermediate2, root]:
        c += cert

    assert leaf == c.leaf
    assert root == c.root
    assert [intermediate1, intermediate2] == list(c.intermediates)
    assert [leaf, intermediate1, intermediate2, root] == [x for x in c]
    assert [leaf, intermediate1, intermediate2, root] == list(c)
    assert 4 == len(c)


@pytest.mark.parametrize("bundle", BUNDLE_FIXTURES, ids=certfixture_to_id)
def test_certificatechain_can_construct_from_pem(bundle):
    pem_bundle = b"".join([x["cert_pem"] for x in bundle])

    chain = CertificateChain.load_from_pem(pem_bundle)
    assert list(chain) == [Cert(x["cert_x509"]) for x in bundle]


@pytest.mark.parametrize("bundle", BUNDLE_FIXTURES, ids=certfixture_to_id)
def test_certificatechain_constructs_from_pem_in_order(bundle):
    pem_bundle = b"".join([x["cert_pem"] for x in reversed(bundle)])

    chain = CertificateChain.load_from_pem(pem_bundle)
    assert list(chain) == [Cert(x["cert_x509"]) for x in bundle]


@pytest.mark.parametrize(
    "prop,extension_oid,expected",
    [
        ("ca_issuer_access_location", ExtensionOID.AUTHORITY_INFORMATION_ACCESS, None),
        ("subject_alternative_names", ExtensionOID.SUBJECT_ALTERNATIVE_NAME, []),
        ("is_ca", ExtensionOID.BASIC_CONSTRAINTS, False),
    ],
)
def test_missing_cert_extensions_return_defaults_when_missing(
    mocker, prop, extension_oid, expected
):
    m = mocker.Mock(spec=x509.Certificate)
    mock_extensions = mocker.Mock()
    mock_extensions.get_extension_for_oid.side_effect = (
        x509.extensions.ExtensionNotFound("Extension not found", extension_oid)
    )
    m.extensions = mock_extensions
    c = Cert(m)
    assert getattr(c, prop) == expected


@pytest.mark.parametrize(
    "prop,cert_prop, cert_value",
    [
        ("signature_hash_algorithm", "signature_hash_algorithm", None),
        (
            "common_name",
            "subject",
            lambda m: m.Mock(get_attributes_for_oid=m.Mock(return_value=[])),
        ),
    ],
)
def test_missing_cert_properties_raise(mocker, prop, cert_prop, cert_value):
    m = mocker.Mock(spec=x509.Certificate)
    if callable(cert_value):
        setattr(m, cert_prop, cert_value(mocker))
    else:
        setattr(m, cert_prop, cert_value)
    c = Cert(m)

    with pytest.raises(MissingCertProperty):
        getattr(c, prop)


@pytest.mark.parametrize(
    "value,expectation",
    [
        (b"Common name", does_not_raise()),
        (unicode("Common name"), does_not_raise()),
        (["unexpected type"], pytest.raises(ValueError)),
    ],
)
def test_common_name_handles_unicode_or_bytes(mocker, value, expectation):
    m = mocker.Mock(
        spec=x509.Certificate,
        subject=mocker.Mock(
            get_attributes_for_oid=mocker.Mock(
                return_value=[mocker.Mock(spec=type(value), value=value)]
            )
        ),
    )
    with expectation:
        c = Cert(m)
        assert c.common_name == "Common name"


def test_repr():
    class CertOverride(Cert):
        subject = "Subject"
        issuer = "Issuer"
        common_name = "CN"
        __init__ = lambda *_: None

    c = CertOverride()

    assert repr(c) == '<Cert common_name="CN" subject="Subject" issuer="Issuer">'


@pytest.mark.parametrize(
    "key_type,expected",
    [
        (RSAPublicKey, True),
        (RSAPublicKey, False),
        (EllipticCurvePublicKey, True),
        (EllipticCurvePublicKey, False),
        (object, False),  # Unexpected key type FIXME: Maybe this should raise??
    ],
)
def test_is_issued_by_handles_different_keys(
    mocker, mock_x509, mock_cert, key_type, expected
):
    mock_public_key = mocker.Mock(spec=key_type)
    mock_x509.public_key.return_value = mock_public_key
    mock_x509.signature_hash_algorithm = mocker.Mock(spec=hashes.SHA256)

    subject = Cert(mock_x509)

    if not expected and hasattr(key_type, "verify"):
        mock_public_key.verify.side_effect = InvalidSignature()

    assert subject.is_issued_by(mock_cert) is expected


def test_is_issued_raises_when_no_signature_hash_algo(mock_x509, mock_cert):
    mock_x509.signature_hash_algorithm = None
    mock_x509.public_key = lambda: None
    with pytest.raises(MissingCertProperty):
        Cert(mock_x509).is_issued_by(mock_cert)


def _org_only(name):
    return x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, text(name))])


@pytest.fixture
def pki():
    """leaf <- I <- R (self-signed), plus R cross-signed by Alpha Root and by Beta Root."""
    k, ki, ka = make_key(), make_key(), make_key()
    root = Cert(make_cert("R", k))
    inter = Cert(make_cert("I", ki, issuer="R", issuer_key=k))
    leaf = Cert(make_cert("leaf", make_key(), issuer="I", issuer_key=ki, ca=False))
    alpha_root = Cert(make_cert("Alpha Root", ka))
    x_a = Cert(make_cert("R", k, issuer="Alpha Root", issuer_key=ka))
    x_b = Cert(make_cert("R", k, issuer="Beta Root", issuer_key=make_key()))
    chain = CertificateChain([leaf, inter, root])
    chain.add_cross_sign(x_a)
    chain.add_cross_sign(x_b)
    return dict(
        k=k,
        ki=ki,
        root=root,
        inter=inter,
        leaf=leaf,
        alpha_root=alpha_root,
        x_a=x_a,
        x_b=x_b,
        chain=chain,
    )


def test_is_cross_sign_of(pki):
    assert pki["x_a"].is_cross_sign_of(pki["root"])
    assert pki["x_a"].is_cross_sign_of(pki["x_b"])
    assert not pki["root"].is_cross_sign_of(pki["x_a"])  # self-signed: the root itself
    assert not pki["x_a"].is_cross_sign_of(pki["x_a"])
    assert not pki["inter"].is_cross_sign_of(pki["root"])
    other_key = Cert(
        make_cert("R", make_key(), issuer="Alpha Root", issuer_key=make_key())
    )
    assert not other_key.is_cross_sign_of(pki["root"])


def test_is_directly_issued_by_checks_name_and_signature(pki):
    assert pki["inter"].is_directly_issued_by(pki["root"])
    assert pki["inter"].is_directly_issued_by(pki["x_a"])
    assert not pki["leaf"].is_directly_issued_by(pki["root"])
    same_key_other_name = Cert(make_cert("Other", pki["k"]))
    assert pki["inter"].is_issued_by(same_key_other_name)
    assert not pki["inter"].is_directly_issued_by(same_key_other_name)


def test_repr_of_cert_without_common_name():
    assert 'common_name=""' in repr(Cert(make_cert(_org_only("Org"), make_key())))


def test_matches_a_fingerprint(pki):
    fp = pki["x_b"].fingerprint
    colons = ":".join(fp.upper()[i : i + 2] for i in range(0, 64, 2))
    assert pki["x_b"].matches(fp)
    assert pki["x_b"].matches(colons)
    assert not pki["x_a"].matches(fp)


def test_matches_part_of_the_issuer_name(pki):
    assert pki["x_a"].matches("alpha")
    assert pki["x_a"].matches("CN=Alpha Root")
    assert not pki["x_a"].matches("beta")
    assert pki["inter"].matches("CN=R")
    assert not pki["inter"].matches("CN=I")  # its subject, not its issuer
    no_cn = Cert(
        make_cert("R", make_key(), issuer=_org_only("NoCN Org"), issuer_key=make_key())
    )
    assert no_cn.matches("nocn org")


def test_add_cross_sign_ignores_duplicates(pki):
    pki["chain"].add_cross_sign(Cert(pki["x_a"]._x509))
    assert fps(pki["chain"].cross_signs) == fps([pki["x_a"], pki["x_b"]])


def test_select_cross_sign_by_part_of_issuer_name(pki):
    assert pki["chain"].select_cross_sign("alpha") == pki["x_a"]


def test_select_cross_sign_by_fingerprint(pki):
    assert pki["chain"].select_cross_sign(pki["x_b"].fingerprint) == pki["x_b"]


@pytest.mark.parametrize("match", ["Root", "Gamma"])
def test_select_cross_sign_needs_exactly_one_match(pki, match):
    with pytest.raises(CrossSignSelectionError) as e:
        pki["chain"].select_cross_sign(match)
    assert e.value.match == match
    assert fps(e.value.candidates) == fps([pki["x_a"], pki["x_b"]])


@pytest.mark.parametrize("match", ["", "   "])
def test_select_cross_sign_rejects_blank_match(pki, match):
    with pytest.raises(ValueError):
        pki["chain"].select_cross_sign(match)


@pytest.mark.skipif(CRYPTOGRAPHY_MAJOR < 41, reason="RSA-PSS needs cryptography 41+")
def test_is_directly_issued_by_accepts_rsa_pss():
    k = rsa.generate_private_key(65537, 2048)
    root = Cert(make_cert("R", k))
    pss = padding.PSS(padding.MGF1(hashes.SHA256()), 32)
    child = Cert(make_cert("C", make_key(), issuer="R", issuer_key=k, rsa_padding=pss))
    assert child.is_directly_issued_by(root)
    assert not child.is_directly_issued_by(Cert(make_cert("R", make_key())))


@pytest.mark.skipif(CRYPTOGRAPHY_MAJOR < 40, reason="Ed25519 needs cryptography 40+")
def test_is_directly_issued_by_accepts_ed25519():
    k = ed25519.Ed25519PrivateKey.generate()
    root = Cert(make_cert("R", k, algorithm=None))
    child = Cert(make_cert("C", make_key(), issuer="R", issuer_key=k, algorithm=None))
    assert child.is_directly_issued_by(root)


def _cn_encoded_as(value, asn1_type_name):
    from cryptography.x509.name import _ASN1Type

    asn1_type = getattr(_ASN1Type, asn1_type_name)
    return x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, text(value), _type=asn1_type)]
    )


def test_is_directly_issued_by_accepts_equal_names_encoded_differently():
    """RFC 5280 says to encode them identically; not every CA does."""
    k = make_key()
    root = Cert(make_cert(_cn_encoded_as("R", "UTF8String"), k))
    child = Cert(
        make_cert(
            "C", make_key(), issuer=_cn_encoded_as("R", "PrintableString"), issuer_key=k
        )
    )
    assert child.is_directly_issued_by(root)
