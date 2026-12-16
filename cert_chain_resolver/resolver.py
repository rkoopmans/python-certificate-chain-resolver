from contextlib import closing

from cert_chain_resolver.models import CertificateChain, Cert
from cert_chain_resolver.utils import load_bytes_to_x509_all

try:
    from urllib.request import urlopen, Request
except ImportError:
    from urllib2 import urlopen, Request  # type: ignore

try:
    unicode  # type: ignore
except NameError:
    unicode = str

try:
    from typing import Any, List, Optional
    from cert_chain_resolver.castore.base_store import CAStore
except ImportError:  # pragma: no cover
    pass


def _download(url):
    # type: (str) -> Any
    req = Request(url, headers={"User-Agent": "Cert/fixer"})

    with closing(urlopen(req)) as resp:
        return resp.read()


def _choose_parent(child, downloaded):
    # type: (Cert, List[Cert]) -> Cert
    """Pick ``child``'s issuer from the certs its issuer URL returned.

    A CA may publish its root next to cross-signed versions of it, in any order. Prefer
    the self-signed one whose name and signature match (the latest expiring if there
    are several), then any match, then the first cert in the file.
    """
    issuers = [c for c in downloaded if child.is_directly_issued_by(c)]
    self_signed = sorted((c for c in issuers if c.is_root), key=lambda c: c.fingerprint)
    if self_signed:
        return max(self_signed, key=lambda c: c.not_valid_after)
    return (issuers or downloaded)[0]


def resolve(bytes_cert, _chain=None, root_ca_store=None):
    # type: (bytes, Optional[CertificateChain], Optional[CAStore]) -> CertificateChain
    """A recursive function that follows the CA issuer chain

    Args:
        bytes_cert: A DER/PKCS7/PEM certificate
        _chain: Chain to complete. Defaults to None.
        root_ca_store: A CAStore to use for completing the chain with a root certificate in case
            the intermediates do not provide a location

    Returns:
        All resolved certificates in chain
    """
    cert = Cert.load(bytes_cert)

    if not _chain:
        _chain = CertificateChain()

    if cert in _chain:
        # Prevent recursion in case the cert is self-referential
        return _chain

    _chain += cert

    parent_cert = None
    if cert.ca_issuer_access_location:
        parent_cert = _download(cert.ca_issuer_access_location)

    if parent_cert:
        downloaded = [Cert(x) for x in load_bytes_to_x509_all(parent_cert)]
        parent = _choose_parent(cert, downloaded)
        versions = [c for c in downloaded if c.is_cross_sign_of(parent)]
        if versions and not parent.is_root:
            # The chosen parent is a cross-sign itself; keep it selectable.
            _chain.add_cross_sign(parent)
        for other in versions:
            _chain.add_cross_sign(other)
        parent_pem = parent.export().encode("ascii")
        return resolve(parent_pem, _chain=_chain, root_ca_store=root_ca_store)
    elif not _chain.root and root_ca_store:
        _chain += root_ca_store.find_issuer(cert)

    return _chain


def resolve_via_cross_sign(chain, cross_sign, root_ca_store=None):
    # type: (CertificateChain, Cert, Optional[CAStore]) -> CertificateChain
    """A new chain that goes through ``cross_sign``, one of ``chain.cross_signs``

    The certificates below the one ``cross_sign`` is a version of are kept, and
    resolving continues from ``cross_sign`` like :py:func:`resolve` does. The new
    chain's ``cross_signs`` are only those found from ``cross_sign`` upward.

    Raises:
        ValueError: ``cross_sign`` is not one of ``chain.cross_signs``
        RootCertificateNotFound: ``root_ca_store`` has no issuer for the new chain's top
    """
    if cross_sign not in chain.cross_signs:
        raise ValueError(
            "{0!r} is not one of the chain's cross-signs".format(cross_sign)
        )
    below = CertificateChain()
    for cert in chain:
        if cert == cross_sign or cross_sign.is_cross_sign_of(cert):
            break
        below += cert
    cross_sign_pem = cross_sign.export().encode("ascii")
    return resolve(cross_sign_pem, _chain=below, root_ca_store=root_ca_store)
