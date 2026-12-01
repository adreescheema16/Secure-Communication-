"""TLS certificate tool: creates a private CA and a server certificate for SecureChat.

    python3 certs.py --host 192.168.1.10 --host chat.example.com

Writes (default folder ./certs):
    ca.pem      public CA certificate  -> copy to every CLIENT machine (trust anchor)
    ca.key      CA private key         -> keep OFFLINE / on the admin machine only
    server.pem  server certificate     -> used by server.py (--cert)
    server.key  server private key     -> used by server.py (--key), never leaves the server

The server certificate lists every --host (IP or DNS name) in its Subject Alternative Names;
clients verify the name they connect to against that list, so use the same name/IP everywhere.
"""
import argparse
import datetime
import ipaddress
import os
import sys

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def _write(path, data, private=False):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600 if private else 0o644)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    if private:
        os.chmod(path, 0o600)


def _key_pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption())


def _san(host):
    try:
        return x509.IPAddress(ipaddress.ip_address(host))
    except ValueError:
        return x509.DNSName(host)


def generate(out_dir, hosts, force=False):
    """Creates ca.pem/ca.key/server.pem/server.key in out_dir. Returns their paths."""
    os.makedirs(out_dir, exist_ok=True)
    paths = {n: os.path.join(out_dir, n) for n in ("ca.pem", "ca.key", "server.pem", "server.key")}
    if not force and any(os.path.exists(p) for p in paths.values()):
        raise FileExistsError(f"Certificates already exist in '{out_dir}'. Use --force to replace them.")
    names = []
    for h in ["localhost", "127.0.0.1"] + list(hosts):
        if h not in names:
            names.append(h)
    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "SecureChat"),
                         x509.NameAttribute(NameOID.COMMON_NAME, "SecureChat Private CA")])
    ca_cert = (x509.CertificateBuilder()
               .subject_name(ca_name).issuer_name(ca_name).public_key(ca_key.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(now - datetime.timedelta(minutes=5))
               .not_valid_after(now + datetime.timedelta(days=3650))
               .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
               .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                            content_commitment=False, key_encipherment=False,
                                            data_encipherment=False, key_agreement=False,
                                            encipher_only=False, decipher_only=False), critical=True)
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
               .sign(ca_key, hashes.SHA256()))
    srv_key = ec.generate_private_key(ec.SECP256R1())
    srv_cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[-1])]))
                .issuer_name(ca_name).public_key(srv_key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(minutes=5))
                .not_valid_after(now + datetime.timedelta(days=825))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, content_commitment=False,
                                             key_encipherment=False, data_encipherment=False,
                                             key_agreement=False, key_cert_sign=False, crl_sign=False,
                                             encipher_only=False, decipher_only=False), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([_san(h) for h in names]), critical=False)
                .add_extension(x509.SubjectKeyIdentifier.from_public_key(srv_key.public_key()), critical=False)
                .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
                .sign(ca_key, hashes.SHA256()))
    _write(paths["ca.pem"], ca_cert.public_bytes(serialization.Encoding.PEM))
    _write(paths["ca.key"], _key_pem(ca_key), private=True)
    _write(paths["server.pem"], srv_cert.public_bytes(serialization.Encoding.PEM))
    _write(paths["server.key"], _key_pem(srv_key), private=True)
    return paths, names


def main():
    ap = argparse.ArgumentParser(description="Generate a private CA and a TLS server certificate for SecureChat.",
                                 epilog="Example: python3 certs.py --host 192.168.1.10 --host chat.example.com")
    ap.add_argument("--host", action="append", default=[],
                    help="IP address or DNS name clients will use to reach the server (repeatable). "
                         "localhost and 127.0.0.1 are always included.")
    ap.add_argument("--out", default="certs", help="output folder (default: certs)")
    ap.add_argument("--force", action="store_true", help="replace existing certificates")
    a = ap.parse_args()
    try:
        paths, names = generate(a.out, a.host, a.force)
    except FileExistsError as e:
        sys.exit(str(e))
    print("Created:")
    for p in paths.values():
        print("  ", p)
    print("Server certificate is valid for:", ", ".join(names))
    print("\nNext steps:\n  server : python3 server.py --host 0.0.0.0 --port 5000 --cert certs/server.pem --key certs/server.key"
          "\n  clients: copy certs/ca.pem to each client PC, then  python3 gui.py --host <one of the names above> --port 5000 --cafile ca.pem"
          "\n  KEEP ca.key and server.key private (never copy them to clients).")


if __name__ == "__main__":
    main()
