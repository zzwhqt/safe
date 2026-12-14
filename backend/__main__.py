"""Single-machine preview. Never listen on a LAN address."""
import argparse
import os
import ssl
from pathlib import Path
from waitress import serve
from .app import create_app
from .store import HOME, initialize


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--ram-read", action="store_true", help="Enable manual current-identity queries")
    options=parser.parse_args()
    os.umask(0o077)
    file=initialize(HOME)
    reader=None
    if options.ram_read:
        # Some python.org macOS installations ship with an empty OpenSSL path.
        if not ssl.get_default_verify_paths().cafile and Path("/etc/ssl/cert.pem").is_file():
            os.environ.setdefault("SSL_CERT_FILE", "/etc/ssl/cert.pem")
        from ram_demo import client, inventory
        def reader():
            return inventory(client())
    print("http://127.0.0.1:18767/  ·  登录信息", HOME/"本机登录.txt",flush=True)
    serve(create_app(file,reader),host="127.0.0.1",port=18767,
          max_request_body_size=131072,threads=4)


if __name__=="__main__":
    main()
