import datetime
from cryptography import x509
import itertools


def _add_cert_objects_to_chain(cert):
    with open(cert["source_cert"], "rb") as f:
        cert["cert_pem"] = f.read()
    cert["cert_x509"] = x509.load_pem_x509_certificate(cert["cert_pem"])
    return cert


_TEST_BUNDLES = [
    ### github.com
    [
        {
            "name": "github.com",
            "type": "leaf",
            "source_cert": "tests/certs/github.com.pem",
            "meta": {
                "ca": False,
                "common_name": "github.com",
                "subject": "CN=github.com",
                "fingerprint_sha256": "7dc4d85cf1e310971225bc9a9257679043a243d70a3cc2a91cc5d389892c2776",
                "issuer": "CN=Sectigo Public Server Authentication CA DV E36,"
                "O=Sectigo Limited,C=GB",
                "not_after": datetime.datetime(2027, 1, 27, 23, 59, 59),
                "not_before": datetime.datetime(2026, 10, 30, 0, 0),
                "san": ["github.com", "www.github.com"],
                "serial": 82564662525475317624684868510143141931,
                "signature_algorithm": "sha256",
                "ca_issuer_access_location": "http://crt.sectigo.com/SectigoPublicServerAuthenticationCADVE36.crt",
            },
        },
        {
            "name": "Sectigo Public Server Authentication CA DV E36",
            "type": "intermediate",
            "source_cert": "tests/certs/ca/Sectigo_Public_Server_Authentication_CA_DV_E36.pem",
            "meta": {
                "ca": True,
                "common_name": "Sectigo Public Server Authentication CA DV E36",
                "fingerprint_sha256": "873f0ba80e3ac222656dfd04158cc15c2927d42d5d05f01dee4a47eb43a916df",
                "issuer": "CN=Sectigo Public Server Authentication Root E46,"
                "O=Sectigo Limited,C=GB",
                "not_after": datetime.datetime(2036, 3, 21, 23, 59, 59),
                "not_before": datetime.datetime(2021, 3, 22, 0, 0),
                "san": [],
                "serial": 72943210222487927412882101581299817434,
                "signature_algorithm": "sha384",
                "subject": "CN=Sectigo Public Server Authentication CA DV E36,"
                "O=Sectigo Limited,C=GB",
                "ca_issuer_access_location": "http://crt.sectigo.com/SectigoPublicServerAuthenticationRootE46.p7c",
            },
        },
        {
            "name": "Sectigo Public Server Authentication Root E46",
            "type": "root",
            "source_cert": "tests/certs/ca/Sectigo_Public_Server_Authentication_Root_E46.pem",
            "meta": {
                "ca": True,
                "common_name": "Sectigo Public Server Authentication Root E46",
                "fingerprint_sha256": "c90f26f0fb1b4018b22227519b5ca2b53e2ca5b3be5cf18efe1bef47380c5383",
                "issuer": "CN=Sectigo Public Server Authentication Root E46,"
                "O=Sectigo Limited,C=GB",
                "not_after": datetime.datetime(2046, 3, 21, 23, 59, 59),
                "not_before": datetime.datetime(2021, 3, 22, 0, 0),
                "san": [],
                "serial": 88989738453351742415770396670917916916,
                "signature_algorithm": "sha384",
                "subject": "CN=Sectigo Public Server Authentication Root E46,"
                "O=Sectigo Limited,C=GB",
                "ca_issuer_access_location": None,
            },
        },
    ],
    ### cert-chain-resolver.remcokoopmans.com
    [
        {
            "name": "cert-chain-resolver.remcokoopmans.com",
            "type": "leaf",
            "source_cert": "tests/certs/cert-chain-resolver.remcokoopmans.com.pem",
            "meta": {
                "ca": False,
                "common_name": "cert-chain-resolver.remcokoopmans.com",
                "fingerprint_sha256": "d6e4c5abdeb076b904ab948fd1982f55173a51776f8c84cd14bb1e26b73a3acc",
                "issuer": "CN=R3,O=Let's Encrypt,C=US",
                "not_after": datetime.datetime(2021, 3, 6, 23, 22, 11),
                "not_before": datetime.datetime(2020, 12, 6, 23, 22, 11),
                "san": ["cert-chain-resolver.remcokoopmans.com"],
                "serial": 263000687849867688464024588993439613763508,
                "signature_algorithm": "sha256",
                "subject": "CN=cert-chain-resolver.remcokoopmans.com",
                "ca_issuer_access_location": "http://r3.i.lencr.org/",
            },
        },
        {
            "name": "LetsEncrypt R3",
            "source_cert": "tests/certs/ca/LetsEncrypt_R3.pem",
            "type": "intermediate",
            "meta": {
                "ca": True,
                "common_name": "R3",
                "fingerprint_sha256": "67add1166b020ae61b8f5fc96813c04c2aa589960796865572a3c7e737613dfd",
                "issuer": "CN=ISRG Root X1,O=Internet Security Research Group,C=US",
                "not_before": datetime.datetime(2020, 9, 4, 0, 0),
                "not_after": datetime.datetime(2025, 9, 15, 16, 0),
                "san": [],
                "serial": 192961496339968674994309121183282847578,
                "signature_algorithm": "sha256",
                "subject": "CN=R3,O=Let's Encrypt,C=US",
                "ca_issuer_access_location": "http://x1.i.lencr.org/",
            },
        },
        {
            "name": "ISRG root X1",
            "source_cert": "tests/certs/ca/ISRG_Root_X1_O=Internet_Security_Research_Group.pem",
            "type": "root",
            "meta": {
                "ca": True,
                "common_name": "ISRG Root X1",
                "fingerprint_sha256": "96bcec06264976f37460779acf28c5a7cfe8a3c0aae11a8ffcee05c0bddf08c6",
                "issuer": "CN=ISRG Root X1,O=Internet Security Research Group,C=US",
                "not_before": datetime.datetime(2015, 6, 4, 11, 4, 38),
                "not_after": datetime.datetime(2035, 6, 4, 11, 4, 38),
                "san": [],
                "serial": 172886928669790476064670243504169061120,
                "signature_algorithm": "sha256",
                "subject": "CN=ISRG Root X1,O=Internet Security Research Group,C=US",
                "ca_issuer_access_location": None,
            },
        },
    ],
]


TEST_CERTS_IN_VARIOUS_FORMATS = {
    "pem": "./tests/certs/cert-chain-resolver.remcokoopmans.com.pem",
    "p7b-der": "./tests/certs/cert-chain-resolver.remcokoopmans.com.der.p7b",
    "p7b-pem": "./tests/certs/cert-chain-resolver.remcokoopmans.com.pem.p7b",
    "der": "./tests/certs/cert-chain-resolver.remcokoopmans.com.der",
}
BUNDLE_FIXTURES = [
    list(map(_add_cert_objects_to_chain, bundle)) for bundle in _TEST_BUNDLES
]
CERT_FIXTURES = list(itertools.chain(*BUNDLE_FIXTURES))


def certfixture_to_id(fixt):
    """pytest helper to create a human readable string when using parametrize"""
    if isinstance(fixt, dict):
        return fixt["type"] + ":" + fixt["name"]
    elif isinstance(fixt, list):
        return "bundle:" + fixt[0]["name"]
    raise Exception("Unsupported type")
