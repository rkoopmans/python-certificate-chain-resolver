import datetime
import itertools

import pytest

from cert_chain_resolver.exceptions import RootCertificateNotFound
from cert_chain_resolver.models import Cert
from cert_chain_resolver.resolver import resolve, resolve_via_cross_sign

from ._certgen import ListStore, fps, make_cert, make_key, pem, serve_downloads
from cryptography.hazmat.primitives import hashes

R36_URL = "http://ca/r36.crt"
R46_URL = "http://ca/r46.p7c"


def _pki():
    """leaf <- R36 <- R46, plus R46 cross-signed by USERTrust and by AAA."""
    k46, k36, ut_key = make_key(), make_key(), make_key()
    ut_name = "USERTrust RSA Certification Authority"
    return dict(
        k46=k46,
        k36=k36,
        r46=make_cert("R46", k46),
        ut_root=make_cert(ut_name, ut_key),
        x_ut=make_cert("R46", k46, issuer=ut_name, issuer_key=ut_key),
        x_aaa=make_cert(
            "R46", k46, issuer="AAA Certificate Services", issuer_key=make_key()
        ),
        r36=make_cert("R36", k36, issuer="R46", issuer_key=k46, aia_url=R46_URL),
        leaf=make_cert(
            "leaf", make_key(), issuer="R36", issuer_key=k36, ca=False, aia_url=R36_URL
        ),
    )


def _serve(monkeypatch, p, r46_bundle):
    return serve_downloads(monkeypatch, {R36_URL: [p["r36"]], R46_URL: r46_bundle})


def test_resolve_follows_issuer_urls(monkeypatch):
    p = _pki()
    _serve(monkeypatch, p, [p["r46"]])
    chain = resolve(pem(p["leaf"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], p["r46"]])
    assert chain.cross_signs == []


@pytest.mark.parametrize(
    "order", list(itertools.permutations(["r46", "x_ut", "x_aaa"]))
)
def test_resolve_picks_the_self_signed_parent_in_any_file_order(monkeypatch, order):
    p = _pki()
    _serve(monkeypatch, p, [p[n] for n in order])
    chain = resolve(pem(p["leaf"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], p["r46"]])
    assert sorted(fps(chain.cross_signs)) == sorted(fps([p["x_ut"], p["x_aaa"]]))


def test_resolve_skips_certs_that_did_not_issue_the_child(monkeypatch):
    p = _pki()
    impostor = make_cert("Impostor", p["k46"])  # self-signed, reuses R46's key
    _serve(monkeypatch, p, [p["ut_root"], impostor, p["x_ut"]])
    chain = resolve(pem(p["leaf"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], p["x_ut"]])
    assert chain.cross_signs == []


@pytest.mark.parametrize("reverse", [False, True])
def test_resolve_prefers_the_latest_expiring_self_signed_copy(monkeypatch, reverse):
    p = _pki()
    r46_b = make_cert("R46", p["k46"], not_after=datetime.datetime(2045, 1, 1))
    copies = [p["r46"], r46_b]
    _serve(monkeypatch, p, copies[::-1] if reverse else copies)
    chain = resolve(pem(p["leaf"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], r46_b])


@pytest.mark.parametrize("reverse", [False, True])
def test_resolve_without_self_signed_version_takes_the_first_one(monkeypatch, reverse):
    p = _pki()
    versions = [p["x_ut"], p["x_aaa"]][:: -1 if reverse else 1]
    _serve(monkeypatch, p, versions)
    chain = resolve(pem(p["leaf"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], versions[0]])
    # The version in use is listed too, so a script can pin it.
    assert fps(chain.cross_signs) == fps(versions)


def test_resolve_keeps_cross_signs_when_the_store_adds_a_root(monkeypatch):
    p = _pki()
    _serve(monkeypatch, p, [p["x_ut"], p["x_aaa"]])
    chain = resolve(pem(p["leaf"]), root_ca_store=ListStore(p["ut_root"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], p["x_ut"], p["ut_root"]])
    assert fps(chain.cross_signs) == fps([p["x_ut"], p["x_aaa"]])


def test_resolve_adds_the_root_from_the_store(monkeypatch):
    p = _pki()
    _serve(monkeypatch, p, [p["x_ut"]])
    with_store = resolve(pem(p["leaf"]), root_ca_store=ListStore(p["ut_root"]))
    assert fps(with_store) == fps([p["leaf"], p["r36"], p["x_ut"], p["ut_root"]])
    without_store = resolve(pem(p["leaf"]))
    assert fps(without_store) == fps([p["leaf"], p["r36"], p["x_ut"]])


def test_resolve_falls_back_to_the_first_cert_when_nothing_verifies(monkeypatch):
    p = _pki()
    a, b = make_cert("A", make_key()), make_cert("B", make_key())
    _serve(monkeypatch, p, [a, b])
    assert fps(resolve(pem(p["leaf"]))) == fps([p["leaf"], p["r36"], a])


def test_resolve_empty_download_means_no_parent(monkeypatch):
    p = _pki()
    serve_downloads(monkeypatch, {})
    assert fps(resolve(pem(p["leaf"]))) == fps([p["leaf"]])


def test_resolve_self_referencing_issuer_url_terminates(monkeypatch):
    loop = make_cert(
        "Loop", make_key(), issuer="Other", issuer_key=make_key(), aia_url="http://loop"
    )
    serve_downloads(monkeypatch, {"http://loop": [loop]})
    assert fps(resolve(pem(loop))) == fps([loop])


def test_resolve_ignores_duplicate_certs_in_a_download(monkeypatch):
    p = _pki()
    _serve(monkeypatch, p, [p["x_ut"], p["x_ut"]])
    chain = resolve(pem(p["leaf"]))
    assert fps(chain) == fps([p["leaf"], p["r36"], p["x_ut"]])
    assert chain.cross_signs == []


@pytest.mark.filterwarnings(
    "ignore:PKCS#7 certificates could not be parsed as DER:UserWarning"
)
def test_resolve_sectigo_fixture_offline(monkeypatch):
    with open("tests/certs/ca/sectigo_r46.p7c", "rb") as f:
        p7c = f.read()
    with open(
        "tests/certs/ca/Sectigo_Public_Server_Authentication_CA_DV_R36.pem", "rb"
    ) as f:
        r36_pem = f.read()
    monkeypatch.setattr("cert_chain_resolver.resolver._download", lambda url: p7c)

    chain = resolve(r36_pem)

    assert [c.common_name for c in chain] == [
        "Sectigo Public Server Authentication CA DV R36",
        "Sectigo Public Server Authentication Root R46",
    ]
    assert sorted(c.issuer.split(",")[0] for c in chain.cross_signs) == [
        "CN=AAA Certificate Services",
        "CN=USERTrust RSA Certification Authority",
    ]


@pytest.mark.filterwarnings("ignore:DSA is deprecated")
def test_resolve_survives_signatures_it_cannot_check(monkeypatch):
    dsa = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.dsa")
    k = dsa.generate_private_key(2048)
    try:
        root = make_cert("R", k, algorithm=hashes.SHA384())
    except ValueError:  # older OpenSSL can't sign DSA with SHA-384
        pytest.skip("this OpenSSL can't create the certificate")
    leaf = make_cert(
        "leaf",
        make_key(),
        issuer="R",
        issuer_key=k,
        ca=False,
        aia_url=R36_URL,
        algorithm=hashes.SHA384(),
    )
    serve_downloads(monkeypatch, {R36_URL: [root]})
    assert fps(resolve(pem(leaf))) == fps([leaf, root])


def _resolved(monkeypatch, p, r46_bundle):
    _serve(monkeypatch, p, r46_bundle)
    return resolve(pem(p["leaf"]))


def test_resolve_via_cross_sign_replaces_the_root(monkeypatch):
    p = _pki()
    chain = _resolved(monkeypatch, p, [p["r46"], p["x_ut"], p["x_aaa"]])
    via = resolve_via_cross_sign(chain, Cert(p["x_ut"]))
    assert fps(via) == fps([p["leaf"], p["r36"], p["x_ut"]])
    store = ListStore(p["ut_root"])
    via = resolve_via_cross_sign(chain, Cert(p["x_ut"]), root_ca_store=store)
    assert fps(via) == fps([p["leaf"], p["r36"], p["x_ut"], p["ut_root"]])
    assert fps(chain) == fps([p["leaf"], p["r36"], p["r46"]])  # left as it was


def test_resolve_via_cross_sign_raises_when_the_store_has_no_root(monkeypatch):
    p = _pki()
    chain = _resolved(monkeypatch, p, [p["r46"], p["x_ut"], p["x_aaa"]])
    with pytest.raises(RootCertificateNotFound):
        resolve_via_cross_sign(
            chain, Cert(p["x_aaa"]), root_ca_store=ListStore(p["ut_root"])
        )


def test_resolve_via_cross_sign_follows_its_issuer_url(monkeypatch):
    p = _pki()
    ut_key = make_key()
    ut_root = make_cert("USERTrust", ut_key)
    x_ut = make_cert(
        "R46", p["k46"], issuer="USERTrust", issuer_key=ut_key, aia_url="http://ut"
    )
    serve_downloads(
        monkeypatch,
        {R36_URL: [p["r36"]], R46_URL: [p["r46"], x_ut], "http://ut": [ut_root]},
    )
    chain = resolve(pem(p["leaf"]))
    via = resolve_via_cross_sign(chain, Cert(x_ut))
    assert fps(via) == fps([p["leaf"], p["r36"], x_ut, ut_root])


def test_resolve_via_cross_sign_of_an_intermediate_drops_what_was_above_it(
    monkeypatch,
):
    p = _pki()
    gamma_key = make_key()
    gamma = make_cert("Gamma", gamma_key)
    x_r36 = make_cert("R36", p["k36"], issuer="Gamma", issuer_key=gamma_key)
    serve_downloads(
        monkeypatch, {R36_URL: [p["r36"], x_r36], R46_URL: [p["r46"], p["x_ut"]]}
    )
    chain = resolve(pem(p["leaf"]))
    # R36 in use is listed too: it isn't self-signed, so it can be pinned.
    assert fps(chain.cross_signs) == fps([p["r36"], x_r36, p["x_ut"]])
    via = resolve_via_cross_sign(chain, Cert(x_r36), root_ca_store=ListStore(gamma))
    assert fps(via) == fps([p["leaf"], x_r36, gamma])


def test_resolve_via_cross_sign_in_use_gives_the_same_chain(monkeypatch):
    p = _pki()
    chain = _resolved(monkeypatch, p, [p["x_ut"], p["x_aaa"]])
    assert fps(resolve_via_cross_sign(chain, Cert(p["x_ut"]))) == fps(chain)
    via = resolve_via_cross_sign(chain, Cert(p["x_aaa"]))
    assert fps(via) == fps([p["leaf"], p["r36"], p["x_aaa"]])


def test_resolve_via_cross_sign_rejects_other_certs(monkeypatch):
    p = _pki()
    chain = _resolved(monkeypatch, p, [p["r46"], p["x_ut"]])
    with pytest.raises(ValueError):
        resolve_via_cross_sign(chain, Cert(p["r36"]))
    with pytest.raises(ValueError):
        resolve_via_cross_sign(chain, Cert(p["x_aaa"]))  # not in this chain's file
