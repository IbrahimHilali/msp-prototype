"""Disposable PKI for rotation/CRL tests: CA database, CRLs, second CA and keys."""
import asyncio
import hashlib
import ssl

from test_mtls_integration import make_ca, make_cert, openssl

CA_CONFIG = ("[ca]\ndefault_ca = d\n[d]\ndatabase = index.txt\ncrlnumber = crlnumber\n"
             "default_md = sha256\ndefault_crl_days = 1\n")


def fingerprint(path):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


def client_cert(root, name, ca):
    openssl("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={name}",
            "-keyout", f"{name}.key", "-out", f"{name}.csr", cwd=root)
    (root / f"{name}.ext").write_text("extendedKeyUsage=clientAuth\n")
    openssl("x509", "-req", "-in", f"{name}.csr", "-CA", f"{ca}.pem", "-CAkey", f"{ca}.key",
            "-CAcreateserial", "-days", "1", "-out", f"{name}.pem", "-extfile", f"{name}.ext", cwd=root)


def build(root):
    """ca: server, client, client2, outsider; ca2: server2, client_ca2. CRL ca.crl (empty)."""
    make_ca(root, "ca")
    make_ca(root, "ca2")
    make_cert(root, "server", "ca", "DNS:localhost")
    make_cert(root, "server2", "ca2", "DNS:localhost")
    for name in ("client", "client2", "outsider"):
        client_cert(root, name, "ca")
    client_cert(root, "client_ca2", "ca2")
    (root / "both.pem").write_text((root / "ca.pem").read_text() + (root / "ca2.pem").read_text())
    (root / "ca.cnf").write_text(CA_CONFIG)
    (root / "index.txt").write_text("")
    (root / "crlnumber").write_text("01\n")
    publish_crl(root)


def publish_crl(root, *revoke):
    for name in revoke:
        openssl("ca", "-config", "ca.cnf", "-keyfile", "ca.key", "-cert", "ca.pem",
                "-revoke", f"{name}.pem", cwd=root)
    openssl("ca", "-config", "ca.cnf", "-keyfile", "ca.key", "-cert", "ca.pem",
            "-gencrl", "-out", "ca.crl", cwd=root)


async def python_accepts(root, cafile, crlfile, client):
    """True when the Python mTLS server (with ``crlfile``) accepts ``client``'s certificate."""
    from physical_protocols.tls_transport import client_context, server_context

    async def handle(reader, writer):
        try:
            writer.write(b"ok")
            await writer.drain()
        finally:
            writer.close()

    server = await asyncio.start_server(
        handle, "127.0.0.1", 0, ssl=server_context(root / "server.pem", root / "server.key",
                                                    root / cafile, crlfile and root / crlfile))
    port = server.sockets[0].getsockname()[1]
    try:
        ctx = client_context(root / f"{client}.pem", root / f"{client}.key", root / "ca.pem")
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port, ssl=ctx, server_hostname="localhost"), 5)
        try:
            return await asyncio.wait_for(reader.read(2), 5) == b"ok"
        except (ssl.SSLError, OSError, asyncio.IncompleteReadError):
            return False
        finally:
            writer.close()
    except (ssl.SSLError, OSError):
        return False
    finally:
        server.close()
        await server.wait_closed()
