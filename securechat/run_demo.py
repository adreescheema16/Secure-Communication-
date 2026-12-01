"""One command for a local demo: creates TLS certificates (first run), starts the server and opens
several chat windows. Accounts are created on the first run and simply logged into on later runs.

    python3 run_demo.py                      # alice, bob, carol on 127.0.0.1:5000
    python3 run_demo.py --port 6000 sara usman

Usernames are unique (case-insensitive, 3-32 letters/digits/_ . -). Accounts start with no contacts: in each
window open Contacts > Add contact, type another demo user's name, and accept the request in the other window.

Everything is stored in ./demo_data (certificates, database, each user's encrypted vault).
NOTE: the demo passes demo passwords on the command line for convenience - do not do that in real use.
"""
import argparse
import os
import subprocess
import sys
import time

import certs

ap = argparse.ArgumentParser()
ap.add_argument("--host", default="127.0.0.1")
ap.add_argument("--port", default="5000")
ap.add_argument("names", nargs="*", default=["alice", "bob", "carol"])
a = ap.parse_args()

here = os.path.dirname(os.path.abspath(__file__))
data = os.path.join(here, "demo_data")
cert_dir = os.path.join(data, "certs")
if not os.path.exists(os.path.join(cert_dir, "server.pem")):
    certs.generate(cert_dir, [a.host])
    print("Created TLS certificates in", cert_dir)

procs = [subprocess.Popen([sys.executable, os.path.join(here, "server.py"), "--host", a.host, "--port", a.port,
                           "--cert", os.path.join(cert_dir, "server.pem"), "--key", os.path.join(cert_dir, "server.key"),
                           "--db", os.path.join(data, "demo.db")])]
time.sleep(2)
for i, n in enumerate(a.names):
    procs.append(subprocess.Popen([sys.executable, os.path.join(here, "gui.py"), "--host", a.host, "--port", a.port,
                                   "--cafile", os.path.join(cert_dir, "ca.pem"), "--data-dir", os.path.join(data, "vaults"),
                                   "--name", n, "--password", f"demo-{n.lower()}-{i + 1}-pass", "--auto",
                                   "--pos", f"{40 + i * 60},{30 + i * 50}"]))
    time.sleep(0.5)
print("Running. Close the windows or press Ctrl+C here to stop everything.")
try:
    for p in procs[1:]:
        p.wait()
except KeyboardInterrupt:
    pass
finally:
    for p in procs:
        p.terminate()
