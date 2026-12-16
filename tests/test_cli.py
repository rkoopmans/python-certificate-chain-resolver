import importlib
import sys
from tempfile import NamedTemporaryFile
import pytest
from cert_chain_resolver import __is_py3__

from cert_chain_resolver.cli import cli, main, parse_args
from cert_chain_resolver.castore.file_system import FileSystemStore
from tests._utils import CRYPTOGRAPHY_MAJOR
from .fixtures import BUNDLE_FIXTURES, certfixture_to_id
from ._certgen import ListStore, make_cert, make_key, pem, serve_downloads, text
from cert_chain_resolver.exceptions import CertificateChainResolverError
from cert_chain_resolver.models import Cert
from cert_chain_resolver.utils import load_bytes_to_x509_all
from cryptography import x509
from cryptography.x509.oid import NameOID

try:
    unicode  # type: ignore
except NameError:
    unicode = str


@pytest.mark.parametrize(
    "cli_args, expected",
    [
        (
            [],
            {
                "file_name": "-",
                "info": False,
                "include_root": False,
                "cross_sign_issuer": None,
                "ca_bundle_path": None,
            },
        ),
        (
            ["test.crt"],
            {
                "file_name": "test.crt",
                "info": False,
                "include_root": False,
                "cross_sign_issuer": None,
                "ca_bundle_path": None,
            },
        ),
        (
            ["-i"],
            {
                "file_name": "-",
                "info": True,
                "include_root": False,
                "cross_sign_issuer": None,
                "ca_bundle_path": None,
            },
        ),
        (
            ["--include-root"],
            {
                "file_name": "-",
                "info": False,
                "include_root": True,
                "cross_sign_issuer": None,
                "ca_bundle_path": None,
            },
        ),
        (
            ["--ca-bundle-path", "/path/to/ca/bundle"],
            {
                "file_name": "-",
                "info": False,
                "include_root": False,
                "cross_sign_issuer": None,
                "ca_bundle_path": "/path/to/ca/bundle",
            },
        ),
        (
            [
                "test.crt",
                "-i",
                "--include-root",
                "--ca-bundle-path",
                "/path/to/ca/bundle",
            ],
            {
                "file_name": "test.crt",
                "info": True,
                "include_root": True,
                "cross_sign_issuer": None,
                "ca_bundle_path": "/path/to/ca/bundle",
            },
        ),
        (
            ["--cross-sign-issuer", "USERTrust", "cert.pem"],
            {
                "file_name": "cert.pem",
                "info": False,
                "include_root": False,
                "cross_sign_issuer": "USERTrust",
                "ca_bundle_path": None,
            },
        ),
    ],
)
def test_parse_args(cli_args, expected, monkeypatch):
    monkeypatch.setattr("sys.argv", ["script_name"] + cli_args)

    args = parse_args()

    assert args.file_name == expected["file_name"]
    assert args.info == expected["info"]
    assert args.include_root == expected["include_root"]
    assert args.cross_sign_issuer == expected["cross_sign_issuer"]
    assert args.ca_bundle_path == expected["ca_bundle_path"]


@pytest.mark.parametrize("value", ["", "   "])
def test_parse_args_rejects_blank_cross_sign_issuer(value, monkeypatch, capsys):
    monkeypatch.setattr(
        "sys.argv", ["script_name", "--cross-sign-issuer", value, "cert.pem"]
    )
    with pytest.raises(SystemExit) as e:
        parse_args()
    assert e.value.code == 2
    assert "argument --cross-sign-issuer: must not be empty" in capsys.readouterr().err


@pytest.mark.parametrize("bundle", BUNDLE_FIXTURES, ids=certfixture_to_id)
def test_cert_returns_completed_chain(capsys, bundle):
    cli(file_bytes=bundle[0]["cert_pem"])

    out, err = capsys.readouterr()
    stdout, stderr = unicode(out), unicode(err)
    expected = "".join(
        [unicode(x["cert_pem"], "ascii") for x in bundle if x["type"] != "root"]
    )
    assert stdout == expected


@pytest.mark.parametrize("bundle", BUNDLE_FIXTURES, ids=certfixture_to_id)
def test_cert_returns_completed_chain_with_root(capsys, bundle):
    cli(file_bytes=bundle[0]["cert_pem"], include_root=True)

    out, err = capsys.readouterr()
    stdout, stderr = unicode(out), unicode(err)

    valid_bundle = []
    for cert in bundle:
        valid_bundle.append(cert)
        if cert["meta"]["ca_issuer_access_location"] is None:
            break  # stop processing, as we cant continue resolving without a helper!

    expected = "".join([unicode(x["cert_pem"], "ascii") for x in valid_bundle])
    assert stdout == expected


@pytest.mark.parametrize("bundle", BUNDLE_FIXTURES, ids=certfixture_to_id)
def test_cert_returns_completed_chain_with_root_resolved_through_ca_store(
    capsys, bundle
):
    cli(
        file_bytes=bundle[0]["cert_pem"],
        include_root=True,
        root_ca_store=FileSystemStore(),
    )

    out, err = capsys.readouterr()
    stdout, stderr = unicode(out), unicode(err)

    expected = "".join([unicode(x["cert_pem"], "ascii") for x in bundle])
    assert stdout == expected


def test_display_flag_is_properly_formatted(capsys, monkeypatch, mocker):
    bundle = BUNDLE_FIXTURES[0]
    # Serve single certs: the live CA file also holds cross-signs, which --info lists.
    monkeypatch.setattr(
        "cert_chain_resolver.resolver._download",
        mocker.Mock(side_effect=[bundle[1]["cert_pem"], bundle[2]["cert_pem"]]),
    )
    cli(file_bytes=bundle[0]["cert_pem"], show_details=True)

    captured = unicode(capsys.readouterr().out)

    expected = unicode(
        """== Certificate #1 ==
Subject:            CN=github.com
Issuer:             CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB
NotBefore:          2026-10-30T00:00:00{tz}
NotAfter:           2027-01-27T23:59:59{tz}
Serial:             82564662525475317624684868510143141931
Sha256Fingeprint:   7dc4d85cf1e310971225bc9a9257679043a243d70a3cc2a91cc5d389892c2776
CAIssuerLoc:        http://crt.sectigo.com/SectigoPublicServerAuthenticationCADVE36.crt
Is root:            False
Is CA:              False
Domains:
  Common name:      github.com
  SANExtensions:
    github.com
    www.github.com

== Certificate #2 ==
Subject:            CN=Sectigo Public Server Authentication CA DV E36,O=Sectigo Limited,C=GB
Issuer:             CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB
NotBefore:          2021-03-22T00:00:00{tz}
NotAfter:           2036-03-21T23:59:59{tz}
Serial:             72943210222487927412882101581299817434
Sha256Fingeprint:   873f0ba80e3ac222656dfd04158cc15c2927d42d5d05f01dee4a47eb43a916df
CAIssuerLoc:        http://crt.sectigo.com/SectigoPublicServerAuthenticationRootE46.p7c
Is root:            False
Is CA:              True
Domains:
  Common name:      Sectigo Public Server Authentication CA DV E36

== Certificate #3 ==
Subject:            CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB
Issuer:             CN=Sectigo Public Server Authentication Root E46,O=Sectigo Limited,C=GB
NotBefore:          2021-03-22T00:00:00{tz}
NotAfter:           2046-03-21T23:59:59{tz}
Serial:             88989738453351742415770396670917916916
Sha256Fingeprint:   c90f26f0fb1b4018b22227519b5ca2b53e2ca5b3be5cf18efe1bef47380c5383

Is root:            True
Is CA:              True
Domains:
  Common name:      Sectigo Public Server Authentication Root E46

"""
    ).format(tz="+00:00" if CRYPTOGRAPHY_MAJOR > 42 else "")

    assert expected == captured


def test_display_flag_includes_warning_when_root_was_requested_but_not_found(
    capsys, monkeypatch, mocker
):
    bundle = BUNDLE_FIXTURES[0]
    # Serve the intermediate, but make the root's CA issuer location unreachable
    monkeypatch.setattr(
        "cert_chain_resolver.resolver._download",
        mocker.Mock(side_effect=[bundle[1]["cert_pem"], None]),
    )
    cli(file_bytes=bundle[0]["cert_pem"], show_details=True, include_root=True)
    captured = unicode(capsys.readouterr().err)
    assert captured == "WARNING: Root certificate was requested, but not found!\n"


@pytest.mark.parametrize(
    "file_name, expected_content",
    [("test.pem", b"test certificate data"), ("-", b"stdin data")],
)
def test_main_handles_different_file_input(mocker, file_name, expected_content):
    args = mocker.Mock(
        info=True,
        include_root=True,
        cross_sign_issuer=None,
        ca_bundle_path="/test/path",
        file_name="test.pem",
    )
    args.file_name = file_name
    mocker.patch("cert_chain_resolver.cli.parse_args", return_value=args)

    fs_store = mocker.patch("cert_chain_resolver.cli.FileSystemStore")

    if file_name == "-":
        if __is_py3__:
            mocker.patch("sys.stdin.buffer.read", return_value=expected_content)
        else:
            mocker.patch("sys.stdin.read", return_value=expected_content)
    else:
        if __is_py3__:
            mocker.patch("builtins.open", mocker.mock_open(read_data=expected_content))
        else:
            mocker.patch(
                "__builtin__.open", mocker.mock_open(read_data=expected_content)
            )

    mock_cli = mocker.patch("cert_chain_resolver.cli.cli")

    main()

    assert fs_store.call_args == mocker.call(
        "/test/path",
    )
    assert mock_cli.call_args == mocker.call(
        file_bytes=expected_content,
        show_details=True,
        include_root=True,
        root_ca_store=fs_store.return_value,
        cross_sign_match=None,
    )


def test_main_needs_a_ca_bundle_only_with_include_root(monkeypatch, capsys, tmpdir):
    root = make_cert("Root", make_key())
    cert_file = tmpdir.join("root.pem")
    cert_file.write_binary(pem(root))
    missing = str(tmpdir.join("missing.pem"))

    monkeypatch.setattr(
        "sys.argv", ["script_name", "--ca-bundle-path", missing, str(cert_file)]
    )
    main()
    assert capsys.readouterr().out == Cert(root).export()

    monkeypatch.setattr(
        "sys.argv",
        ["script_name", "--include-root", "--ca-bundle-path", missing, str(cert_file)],
    )
    with pytest.raises(CertificateChainResolverError):
        main()


def test_main_no_args_tty_shows_help_and_exits(mocker):
    mocker.patch("sys.stdin.isatty", return_value=True)
    mocker.patch("sys.argv", ["script_name"])

    with pytest.raises(SystemExit):
        main()
    assert sys.argv == ["script_name", "-h"]


# --- Cross-signs, offline, against the real Sectigo R46 bundle ---

P7C_WARNING = "ignore:PKCS#7 certificates could not be parsed as DER:UserWarning"
R36_PEM = "tests/certs/ca/Sectigo_Public_Server_Authentication_CA_DV_R36.pem"
USERTRUST_PEM = "tests/certs/ca/USERTrust_RSA_Certification_Authority.pem"
R46 = "CN=Sectigo Public Server Authentication Root R46,O=Sectigo Limited,C=GB"


def _read(path):
    with open(path, "rb") as f:
        return f.read()


def _sectigo(monkeypatch):
    """Serve the checked-in R46 .p7c for R36's issuer URL; return R36 as PEM."""
    p7c = _read("tests/certs/ca/sectigo_r46.p7c")
    monkeypatch.setattr("cert_chain_resolver.resolver._download", lambda url: p7c)
    return _read(R36_PEM)


def _cross_sign(issuer_prefix):
    for x in load_bytes_to_x509_all(_read("tests/certs/ca/sectigo_r46.p7c")):
        c = Cert(x)
        if not c.is_root and c.issuer.startswith("CN=" + issuer_prefix):
            return c
    raise AssertionError("no cross-sign by " + issuer_prefix)


@pytest.mark.filterwarnings(P7C_WARNING)
def test_cli_mentions_cross_signs_without_using_them(capsys, monkeypatch):
    r36 = _sectigo(monkeypatch)
    cli(r36)
    out, err = capsys.readouterr()
    assert out == Cert.load(r36).export()
    assert "Note: 2 cross-signs of {0} are available".format(R46) in err


@pytest.mark.filterwarnings(P7C_WARNING)
def test_cli_cross_sign_replaces_the_root(capsys, monkeypatch):
    r36 = _sectigo(monkeypatch)
    store = FileSystemStore(USERTRUST_PEM)
    cli(r36, include_root=True, root_ca_store=store, cross_sign_match="usertrust")
    out, err = capsys.readouterr()
    assert out == (
        Cert.load(r36).export()
        + _cross_sign("USERTrust").export()
        + Cert.load(_read(USERTRUST_PEM)).export()
    )
    assert "Note:" not in err


@pytest.mark.filterwarnings(P7C_WARNING)
def test_cli_cross_sign_by_fingerprint(capsys, monkeypatch):
    r36 = _sectigo(monkeypatch)
    aaa = _cross_sign("AAA")
    store = FileSystemStore(USERTRUST_PEM)
    cli(r36, root_ca_store=store, cross_sign_match=aaa.fingerprint)
    out, err = capsys.readouterr()
    assert out == Cert.load(r36).export() + aaa.export()

    # AAA Certificate Services isn't in the store
    with pytest.raises(SystemExit) as e:
        cli(r36, include_root=True, root_ca_store=store, cross_sign_match="AAA")
    out, err = capsys.readouterr()
    assert e.value.code == 1
    assert out == ""
    assert err == "ERROR: {0}\n".format(ROOT_NOT_FOUND)


@pytest.mark.filterwarnings(P7C_WARNING)
@pytest.mark.parametrize("match", ["Cert", "Nobody"])
def test_cli_cross_sign_match_must_select_exactly_one(capsys, monkeypatch, match):
    r36 = _sectigo(monkeypatch)
    with pytest.raises(SystemExit) as e:
        cli(r36, cross_sign_match=match)
    out, err = capsys.readouterr()
    assert e.value.code == 1
    assert out == ""
    assert (
        'ERROR: "{0}" does not select exactly one cross-sign. Choose from:\n'
        "  {1}, cross-signed by:\n".format(match, R46)
    ) in err
    for name, until in [("AAA", "2028-12-31"), ("USERTrust", "2038-01-18")]:
        c = _cross_sign(name)
        line = "    {0}  valid until {1}  {2}\n".format(c.fingerprint, until, c.issuer)
        assert line in err


def test_cli_cross_sign_match_without_cross_signs(capsys, monkeypatch):
    root_key = make_key()
    root = make_cert("Root", root_key)
    leaf = make_cert(
        "leaf",
        make_key(),
        issuer="Root",
        issuer_key=root_key,
        ca=False,
        aia_url="http://ca",
    )
    serve_downloads(monkeypatch, {"http://ca": [root]})
    with pytest.raises(SystemExit) as e:
        cli(pem(leaf), cross_sign_match="Alpha")
    out, err = capsys.readouterr()
    assert e.value.code == 1
    assert out == ""
    assert "ERROR: no cross-signs found for this chain." in err


@pytest.mark.filterwarnings(P7C_WARNING)
def test_cli_info_lists_cross_signs(capsys, monkeypatch):
    r36 = _sectigo(monkeypatch)
    cli(r36, show_details=True)
    out, _ = capsys.readouterr()
    assert out.count("== Certificate #") == 2
    assert "== Cross-sign #1 ==" in out
    assert "== Cross-sign #2 ==" in out
    assert "Issuer:             CN=AAA Certificate Services" in out


@pytest.mark.filterwarnings(P7C_WARNING)
def test_cli_info_shows_the_chain_through_the_chosen_cross_sign(capsys, monkeypatch):
    r36 = _sectigo(monkeypatch)
    cli(r36, show_details=True, cross_sign_match="usertrust")
    out, _ = capsys.readouterr()
    assert out.count("== Certificate #") == 2
    assert "Issuer:             CN=USERTrust RSA Certification Authority" in out
    assert "== Cross-sign #" not in out


def test_cli_prints_a_self_signed_input_once(capsys):
    root = make_cert("Root", make_key())
    for include_root in [False, True]:
        cli(pem(root), include_root=include_root)
        out, _ = capsys.readouterr()
        assert out == Cert(root).export()


def test_cli_keeps_root_ca_store_as_fourth_positional_argument(capsys):
    root_key = make_key()
    root = make_cert("Root", root_key)
    leaf = make_cert("leaf", make_key(), issuer="Root", issuer_key=root_key, ca=False)
    cli(pem(leaf), False, True, ListStore(root))
    out, _ = capsys.readouterr()
    assert out == Cert(leaf).export() + Cert(root).export()


def test_cli_root_without_common_name(capsys, monkeypatch):
    org_root = x509.Name(
        [x509.NameAttribute(NameOID.ORGANIZATION_NAME, text("Org Root"))]
    )
    root_key = make_key()
    root = make_cert(org_root, root_key)
    cross = make_cert(org_root, root_key, issuer="Alpha", issuer_key=make_key())
    leaf = make_cert(
        "leaf",
        make_key(),
        issuer=org_root,
        issuer_key=root_key,
        ca=False,
        aia_url="http://ca",
    )
    serve_downloads(monkeypatch, {"http://ca": [root, cross]})
    cli(pem(leaf), include_root=True)
    out, err = capsys.readouterr()
    assert out == Cert(leaf).export() + Cert(root).export()
    assert "Note: 1 cross-sign of O=Org Root is available" in err


def _pki_without_self_signed_root():
    """leaf <- Inter <- New Root, which the CA publishes only as cross-signs."""
    k_new, k_inter, ka, kb = make_key(), make_key(), make_key(), make_key()
    p = dict(
        alpha_root=make_cert("Old Root Alpha", ka),
        beta_root=make_cert("Old Root Beta", kb),
        x_a=make_cert("New Root", k_new, issuer="Old Root Alpha", issuer_key=ka),
        x_b=make_cert("New Root", k_new, issuer="Old Root Beta", issuer_key=kb),
        inter=make_cert(
            "Inter",
            k_inter,
            issuer="New Root",
            issuer_key=k_new,
            aia_url="http://ca/new",
        ),
    )
    p["leaf"] = make_cert(
        "leaf",
        make_key(),
        issuer="Inter",
        issuer_key=k_inter,
        ca=False,
        aia_url="http://ca/inter",
    )
    p["store"] = ListStore(p["alpha_root"], p["beta_root"])
    return p


def test_cli_cross_signs_without_a_self_signed_root(capsys, monkeypatch):
    p = _pki_without_self_signed_root()
    serve_downloads(
        monkeypatch,
        {"http://ca/inter": [p["inter"]], "http://ca/new": [p["x_a"], p["x_b"]]},
    )

    cli(pem(p["leaf"]), root_ca_store=p["store"])
    out, err = capsys.readouterr()
    assert out == "".join(Cert(c).export() for c in [p["leaf"], p["inter"], p["x_a"]])
    assert "Note: 2 cross-signs of CN=New Root are available" in err

    cli(pem(p["leaf"]), include_root=True, root_ca_store=p["store"])
    out, err = capsys.readouterr()
    assert out == "".join(
        Cert(c).export() for c in [p["leaf"], p["inter"], p["x_a"], p["alpha_root"]]
    )

    cli(
        pem(p["leaf"]),
        include_root=True,
        root_ca_store=p["store"],
        cross_sign_match="beta",
    )
    out, err = capsys.readouterr()
    assert out == "".join(
        Cert(c).export() for c in [p["leaf"], p["inter"], p["x_b"], p["beta_root"]]
    )


ROOT_NOT_FOUND = "Root certificate was requested, but not found in the trust store."


def _leaf_of_a_hidden_root():
    return make_cert(
        "leaf", make_key(), issuer="Hidden Root", issuer_key=make_key(), ca=False
    )


@pytest.mark.parametrize("show_details", [False, True])
def test_cli_uses_the_store_only_for_the_root(capsys, show_details):
    leaf = _leaf_of_a_hidden_root()
    cli(pem(leaf), show_details, False, ListStore())
    out, err = capsys.readouterr()
    if show_details:
        assert "Subject:            CN=leaf" in out
    else:
        assert out == Cert(leaf).export()
    assert "not found" not in err


@pytest.mark.parametrize("show_details", [False, True])
def test_cli_root_missing_from_the_store_is_an_error(capsys, show_details):
    with pytest.raises(SystemExit) as e:
        cli(pem(_leaf_of_a_hidden_root()), show_details, True, ListStore())
    out, err = capsys.readouterr()
    assert e.value.code == 1
    assert out == ""
    assert err == "ERROR: {0}\n".format(ROOT_NOT_FOUND)
