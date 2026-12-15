class CertificateChainResolverError(Exception):
    pass


class ImproperlyFormattedCert(CertificateChainResolverError):
    pass


class MissingCertProperty(CertificateChainResolverError):
    pass


class RootCertificateNotFound(CertificateChainResolverError):
    pass


class Python2IncompatibleFeature(CertificateChainResolverError):
    pass


class CrossSignSelectionError(CertificateChainResolverError):
    """``match`` fits none of the ``candidates``, or more than one."""

    def __init__(self, candidates, match):
        # type: (list, str) -> None
        super(CrossSignSelectionError, self).__init__(
            '"{0}" does not select exactly one of {1} cross-sign(s)'.format(
                match, len(candidates)
            )
        )
        self.candidates = candidates
        self.match = match
