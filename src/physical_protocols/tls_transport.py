"""Authenticated MPCC stream sessions over TLS 1.3 (TCP reference, NOT QUIC).

Server requires client certificates. Identity is the SHA-256 fingerprint of the
verified peer certificate, not a caller-provided subject string.
"""
import hashlib
import re
import ssl
from .authorization import CapabilityPolicy
from .profiles import Action

class TransportAuthenticationError(PermissionError):
    pass

def server_context(certfile: str, keyfile: str, cafile: str, crlfile: str = None) -> ssl.SSLContext:
    """Server context requiring a client certificate.

    With ``crlfile`` (PEM, one CRL per trusted CA) the client leaf certificate
    is checked against it during the handshake; a missing or expired CRL for
    the issuing CA fails closed.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_cert_chain(certfile, keyfile)
    context.load_verify_locations(cafile=cafile)
    if crlfile is not None:
        # OpenSSL loads CRLs through load_verify_locations, which also turns any
        # certificate in that file into a trust anchor. Accept CRLs only.
        _check_crl_only(crlfile)
        context.load_verify_locations(cafile=crlfile)
        context.verify_flags |= ssl.VERIFY_CRL_CHECK_LEAF
    return context

_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----")


def _check_crl_only(crlfile) -> None:
    with open(crlfile, "rb") as handle:
        labels = _PEM_BLOCK.findall(handle.read())
    if not labels or any(label != b"X509 CRL" for label in labels):
        raise ValueError("CRL file must contain only PEM X509 CRL blocks")


def client_context(certfile: str, keyfile: str, cafile: str) -> ssl.SSLContext:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.maximum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    context.load_cert_chain(certfile, keyfile)
    context.load_verify_locations(cafile=cafile)
    return context

def verified_peer_fingerprint(writer) -> str:
    ssl_object = writer.get_extra_info("ssl_object")
    if ssl_object is None:
        raise TransportAuthenticationError("TLS required")
    cert = ssl_object.getpeercert(binary_form=True)
    if not cert:
        raise TransportAuthenticationError("verified peer certificate required")
    return hashlib.sha256(cert).hexdigest()

def authorize_peer_action(writer, action: Action, policy: CapabilityPolicy) -> str:
    """Bind authorization to the TLS peer certificate fingerprint.

    Grants must use fingerprint identities; never trust a subject in a payload.
    """
    identity = verified_peer_fingerprint(writer)
    policy.authorize(identity, action)
    return identity
