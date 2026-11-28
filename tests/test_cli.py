import importlib
import sys
from tempfile import NamedTemporaryFile
import pytest
from cert_chain_resolver import __is_py3__

from cert_chain_resolver.cli import cli, main, parse_args
from cert_chain_resolver.castore.file_system import FileSystemStore
from tests._utils import CRYPTOGRAPHY_MAJOR
from .fixtures import BUNDLE_FIXTURES, certfixture_to_id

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
                "ca_bundle_path": None,
            },
        ),
        (
            ["test.crt"],
            {
                "file_name": "test.crt",
                "info": False,
                "include_root": False,
                "ca_bundle_path": None,
            },
        ),
        (
            ["-i"],
            {
                "file_name": "-",
                "info": True,
                "include_root": False,
                "ca_bundle_path": None,
            },
        ),
        (
            ["--include-root"],
            {
                "file_name": "-",
                "info": False,
                "include_root": True,
                "ca_bundle_path": None,
            },
        ),
        (
            ["--ca-bundle-path", "/path/to/ca/bundle"],
            {
                "file_name": "-",
                "info": False,
                "include_root": False,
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
                "ca_bundle_path": "/path/to/ca/bundle",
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
    assert args.ca_bundle_path == expected["ca_bundle_path"]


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


def test_display_flag_is_properly_formatted(capsys):
    bundle = BUNDLE_FIXTURES[0]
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
        info=True, include_root=False, ca_bundle_path="/test/path", file_name="test.pem"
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
        include_root=False,
        root_ca_store=mocker.ANY,
    )


def test_main_no_args_tty_shows_help_and_exits(mocker):
    mocker.patch("sys.stdin.isatty", return_value=True)
    mocker.patch("sys.argv", ["script_name"])

    with pytest.raises(SystemExit):
        main()
    assert sys.argv == ["script_name", "-h"]
