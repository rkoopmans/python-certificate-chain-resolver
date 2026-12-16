import argparse
import ssl
import sys
from typing import Optional
from cert_chain_resolver.resolver import resolve, resolve_via_cross_sign
from cert_chain_resolver import __is_py3__
from cert_chain_resolver.castore.file_system import FileSystemStore
from cert_chain_resolver.exceptions import (
    CrossSignSelectionError,
    RootCertificateNotFound,
)

try:
    from typing import List, Optional
    from cert_chain_resolver.castore.base_store import CAStore
    from cert_chain_resolver.models import Cert
except ImportError:  # pragma: no cover
    pass


def _print_cert_details(cert, heading, index):
    print("== {0} #{1} ==".format(heading, index))
    print("Subject:".ljust(20) + cert.subject)
    print("Issuer:".ljust(20) + cert.issuer)
    print("NotBefore:".ljust(20) + cert.not_valid_before.isoformat())
    print("NotAfter:".ljust(20) + cert.not_valid_after.isoformat())
    print("Serial:".ljust(20) + str(cert.serial))
    print("Sha256Fingeprint:".ljust(20) + str(cert.fingerprint))
    print(
        "CAIssuerLoc:".ljust(20) + cert.ca_issuer_access_location
        if cert.ca_issuer_access_location
        else ""
    )
    print("Is root:".ljust(20) + repr(cert.is_root))
    print("Is CA:".ljust(20) + repr(cert.is_ca))
    print("Domains:")
    print("  Common name:".ljust(20) + cert.common_name)
    if cert.subject_alternative_names:
        print("  SANExtensions:")
        for domain in cert.subject_alternative_names:
            print("    " + domain)
    print("")


def _print_chain_details(chain, include_root):
    for index, cert in enumerate(chain, 1):
        _print_cert_details(cert, "Certificate", index)
    for index, cert in enumerate(chain.cross_signs, 1):
        _print_cert_details(cert, "Cross-sign", index)

    if include_root and not chain.root:
        sys.stderr.write("WARNING: Root certificate was requested, but not found!\n")


def _print_selection_error(error):
    # type: (CrossSignSelectionError) -> None
    if not error.candidates:
        sys.stderr.write("ERROR: no cross-signs found for this chain.\n")
        return
    sys.stderr.write(
        'ERROR: "{0}" does not select exactly one cross-sign. '
        "Choose from:\n".format(error.match)
    )
    subject = None
    for c in error.candidates:
        if c.subject != subject:
            subject = c.subject
            sys.stderr.write("  {0}, cross-signed by:\n".format(c.subject))
        sys.stderr.write(
            "    {0}  valid until {1}  {2}\n".format(
                c.fingerprint,
                c.not_valid_after.date().isoformat(),
                c.issuer,
            )
        )
    sys.stderr.write(
        "Pass part of an issuer name, or a fingerprint, to --cross-sign-issuer.\n"
    )


def _print_cross_sign_note(cross_signs):
    # type: (List[Cert]) -> None
    subjects = []  # type: List[str]
    for c in cross_signs:
        if c.subject not in subjects:
            subjects.append(c.subject)
    one = len(cross_signs) == 1
    sys.stderr.write(
        "Note: {0} {1} of {2} {3} available. To use one in its place, "
        "pass --cross-sign-issuer; --info lists them.\n".format(
            len(cross_signs),
            "cross-sign" if one else "cross-signs",
            " and ".join(subjects),
            "is" if one else "are",
        )
    )


def cli(
    file_bytes,
    show_details=False,
    include_root=False,
    root_ca_store=None,
    cross_sign_match=None,
):
    # type: (bytes, bool, bool, Optional[CAStore], Optional[str]) -> None
    # The trust store is only asked for the root, and fails when it has none.
    store = root_ca_store if include_root else None
    try:
        if cross_sign_match is None:
            chain = resolve(file_bytes, root_ca_store=store)
        else:
            # The first walk finds the cross-signs; the second goes through the chosen one.
            chain = resolve(file_bytes)
            cross_sign = chain.select_cross_sign(cross_sign_match)
            chain = resolve_via_cross_sign(chain, cross_sign, root_ca_store=store)
    except CrossSignSelectionError as e:
        _print_selection_error(e)
        sys.exit(1)
    except RootCertificateNotFound:
        sys.stderr.write(
            "ERROR: Root certificate was requested, but not found in the trust store.\n"
        )
        sys.exit(1)

    if show_details:
        _print_chain_details(chain, include_root=include_root)
    else:
        certs = list(chain)
        if chain.root and len(certs) > 1 and not include_root:
            certs.pop()
        for c in certs:
            sys.stdout.write(c.export())

        for i, c in enumerate(certs, 1):
            sys.stderr.write(str(i) + ". " + repr(c) + "\n")

        if include_root and not chain.root:
            sys.stderr.write(
                str(i + 1) + ". Root certificate was requested, but not found!\n"
            )
            if not root_ca_store:
                sys.stderr.write(
                    "Consider running the CLI with --use-certifi-store to find the matching root CA\n"
                )

        if cross_sign_match is None and chain.cross_signs:
            _print_cross_sign_note(chain.cross_signs)


def _non_empty(value):
    # type: (str) -> str
    if not value.strip():
        raise argparse.ArgumentTypeError(
            "must not be empty; pass part of an issuer name or a SHA-256 fingerprint"
        )
    return value


def parse_args():
    parser = argparse.ArgumentParser(
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description="""
Resolve / obtain the certificate intermediates of given x509 certificate. This tool writes the full bundle to stdout.

Examples:

    Using a file:

    $ cert_chain_resolver certificate.crt > bundle.crt

    Using stdin:

    $ cat certificate.crt | cert_chain_resolver > bundle.crt
    """,
    )
    parser.add_argument(
        "file_name",
        nargs="?",
        default="-",
        type=str,
        help="file formatted as PEM",
    )
    parser.add_argument(
        "-i", "--info", action="store_true", help="Print chain derived information"
    )
    parser.add_argument(
        "--include-root",
        action="store_true",
        help="Include root certificate in the chain if available",
    )
    parser.add_argument(
        "--cross-sign-issuer",
        metavar="MATCH",
        type=_non_empty,
        help=(
            "Put the cross-signed version of a chain certificate (usually the root) "
            "whose issuer name contains MATCH (case-insensitive), or whose SHA-256 "
            "fingerprint is MATCH, in place of that certificate"
        ),
    )
    parser.add_argument(
        "--ca-bundle-path",
        type=str,
        default=None,
        help="Use a custom CA bundle for completing the chain",
    )
    return parser.parse_args()


def main():
    if sys.stdin.isatty() and len(sys.argv) == 1:
        sys.argv += ["-h"]

    args = parse_args()

    cli_args = {
        "file_bytes": None,
        "show_details": args.info,
        "include_root": args.include_root,
        "cross_sign_match": args.cross_sign_issuer,
    }

    # The store only supplies the root, so don't load it otherwise.
    cli_args["root_ca_store"] = (
        FileSystemStore(args.ca_bundle_path) if args.include_root else None
    )

    if args.file_name == "-":
        source = None
        if __is_py3__:
            source = sys.stdin.buffer
        else:
            source = sys.stdin
        cli_args["file_bytes"] = source.read()
    else:
        with open(args.file_name, "rb") as f:
            cli_args["file_bytes"] = f.read()

    cli(**cli_args)


if __name__ == "__main__":  # pragma: no cover
    main()
