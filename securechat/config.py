"""Command-line handling shared by server, GUI and launcher.

The server IP/port are given ONLY on the command line - never typed in the GUI.
"""
import ipaddress
import os
import socket

HERE = os.path.dirname(os.path.abspath(__file__))


def add_server_args(parser):
    """--host / --port (required): where to listen (server) or connect (client)."""
    parser.add_argument("--host", required=True, help="server IP address or hostname (e.g. 0.0.0.0 for the server)")
    parser.add_argument("--port", required=True, type=int, help="server TCP port, 1-65535 (e.g. 5000)")


def add_server_tls_args(parser):
    parser.add_argument("--cert", default=os.path.join(HERE, "certs", "server.pem"), help="TLS certificate (PEM)")
    parser.add_argument("--key", default=os.path.join(HERE, "certs", "server.key"), help="TLS private key (PEM)")
    parser.add_argument("--db", default=os.path.join(HERE, "securechat.db"), help="SQLite database file")
    parser.add_argument("--retention-days", type=int, default=14,
                        help="how long undelivered encrypted messages are kept (1-60, default 14)")
    parser.add_argument("--session-hours", type=int, default=12, help="login session lifetime (default 12)")


def add_client_tls_args(parser):
    parser.add_argument("--cafile", default="",
                        help="CA certificate (PEM) that signed the server certificate "
                             "(default: certs/ca.pem if present, otherwise the system trust store)")
    parser.add_argument("--data-dir", default=os.path.join(os.path.expanduser("~"), ".securechat"),
                        help="folder for this user's encrypted local vault (keys, contacts, history)")


def default_cafile(cafile):
    if cafile:
        return cafile
    local = os.path.join(HERE, "certs", "ca.pem")
    return local if os.path.exists(local) else None


def validate_server_args(parser, args):
    """Exits with a clear message when --host / --port are invalid."""
    if not 1 <= args.port <= 65535:
        parser.error(f"--port must be between 1 and 65535 (got {args.port})")
    host = args.host.strip()
    if not host:
        parser.error("--host must not be empty")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            socket.getaddrinfo(host, None)
        except socket.gaierror:
            parser.error(f"--host '{host}' is not a valid IP address or a resolvable hostname")
    args.host = host
