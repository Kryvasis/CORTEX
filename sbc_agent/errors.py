"""Typed failures for the SBC-edge agent."""


class SbcAgentError(Exception):
    """Base class for SBC-agent failures."""


class ConsentError(SbcAgentError):
    """Consent is malformed, expired, out-of-scope or badly signed."""


class PreflightError(SbcAgentError):
    """A file cannot be screened safely."""


class SourceAdapterError(SbcAgentError):
    """A source root or repository cannot be used under the consent scope."""


class BundleError(SbcAgentError):
    """A selected bundle cannot be built or verified safely."""
