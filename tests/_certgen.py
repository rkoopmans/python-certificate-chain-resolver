"""Synthetic certificates for offline tests.

Real CA files can't produce every edge case (no self-signed version, shared
issuer names, reused keys, issuer links on cross-signs), so tests build
small PKIs here with ``cryptography``.
"""

import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding
from cryptography.x509.oid import AuthorityInformationAccessOID, NameOID

from cert_chain_resolver.castore.base_store import CAStore
from cert_chain_resolver.models import Cert

try:
    _TEXT = unicode  # type: ignore  # py2: x509 names and URIs need unicode
except NameError:
    _TEXT = str


def text(value):
    """Return ``value`` as text on both py2 and py3 (black strips ``u""`` prefixes)."""
    return value if isinstance(value, _TEXT) else value.decode("ascii")


def _name(value):
    if isinstance(value, x509.Name):
        return value
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text(value))])


def make_key():
    return ec.generate_private_key(ec.SECP256R1())


def make_cert(
    subject,
    key,
    issuer=None,
    issuer_key=None,
    ca=True,
    aia_url=None,
    not_before=datetime.datetime(2020, 1, 1),
    not_after=datetime.datetime(2040, 1, 1),
    algorithm=hashes.SHA256(),
    rsa_padding=None,
):
    """Build a certificate for ``subject`` holding ``key``.

    ``issuer=None`` makes it self-signed. ``subject``/``issuer`` are a CN
    string or an ``x509.Name``. Dates are naive UTC. ``algorithm`` must be None
    for Ed25519 keys; ``rsa_padding`` needs cryptography 41 or later.
    """
    if issuer is None:
        issuer, issuer_key = subject, key
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(subject))
        .issuer_name(_name(issuer))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if aia_url:
        url = text(aia_url)
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS,
                        x509.UniformResourceIdentifier(url),
                    )
                ]
            ),
            critical=False,
        )
    if rsa_padding is not None:
        return builder.sign(issuer_key, algorithm, rsa_padding=rsa_padding)
    return builder.sign(issuer_key, algorithm)


def pem(cert):
    return cert.public_bytes(Encoding.PEM)


def fps(certs):
    return [(c if isinstance(c, Cert) else Cert(c)).fingerprint for c in certs]


class ListStore(CAStore):
    """A trust store holding exactly ``certs`` (x509 or ``Cert``)."""

    def __init__(self, *certs):
        self.certs = [c if isinstance(c, Cert) else Cert(c) for c in certs]

    def find_issuer_candidates(self, cert):
        return [c for c in self.certs if c.subject == cert.issuer]


def serve_downloads(monkeypatch, mapping):
    """Answer the resolver's issuer-URL downloads from ``mapping`` ({url: [x509, ...]}).

    Unknown URLs download as ``None`` (no parent). Returns the ``_download`` mock.
    """
    try:
        from unittest import mock
    except ImportError:  # py2: the backport pytest-mock depends on
        import mock  # type: ignore

    def _download(url):
        return url.encode("ascii") if url in mapping else None

    download = mock.Mock(side_effect=_download)
    monkeypatch.setattr("cert_chain_resolver.resolver._download", download)
    monkeypatch.setattr(
        "cert_chain_resolver.resolver.load_bytes_to_x509_all",
        lambda data: list(mapping[data.decode("ascii")]),
    )
    return download
