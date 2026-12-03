"""Starts a throwaway PostgreSQL cluster and runs pg_test against it. Skips when PostgreSQL is not installed."""
import glob, os, shutil, subprocess, sys, tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
bins = sorted(glob.glob("/usr/lib/postgresql/*/bin")) or ([os.path.dirname(shutil.which("pg_ctl"))] if shutil.which("pg_ctl") else [])
if not bins:
    print("pg_test skipped (PostgreSQL server binaries not found)")
    sys.exit(0)
bin_dir = bins[-1]
test_bin = os.path.abspath(sys.argv[1])
data = tempfile.mkdtemp(prefix="wormhole-pg-")
sock = tempfile.mkdtemp(prefix="wormhole-pgsock-")
port = "54329"
try:
    subprocess.run([os.path.join(bin_dir, "initdb"), "-D", data, "-A", "trust", "-U", "wormhole"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([os.path.join(bin_dir, "pg_ctl"), "-D", data, "-o", f"-p {port} -k {sock} -c listen_addresses=''", "-w", "start"], check=True, stdout=subprocess.DEVNULL)
    subprocess.run([os.path.join(bin_dir, "createdb"), "-h", sock, "-p", port, "-U", "wormhole", "wormhole"], check=True)
    env = dict(os.environ, WORMHOLE_TEST_PG_URL=f"postgresql://wormhole@/wormhole?host={sock}&port={port}")
    sys.exit(subprocess.run([test_bin], env=env).returncode)
finally:
    subprocess.run([os.path.join(bin_dir, "pg_ctl"), "-D", data, "-m", "immediate", "stop"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shutil.rmtree(data, ignore_errors=True)
    shutil.rmtree(sock, ignore_errors=True)
