import pathlib
import sys
import unittest
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import os
import subprocess
import tempfile
import time

from tools import server_common


class RunDNSGeeoTests(unittest.TestCase):
    # the binary is run through server_common._run_binary (own process group + timeout), so
    # that is the seam to patch — patching subprocess.check_output would hit the real binary
    @patch("tools.server_common._run_binary")
    def test_run_dnsgeeo_allows_https_doh_url(self, mock_run):
        mock_run.return_value = b"[]"

        server_common.run_dnsgeeo(
            ["example.com"],
            dns="https://dns.google/dns-query",
            doh=True,
        )

        args = mock_run.call_args.args[0]
        self.assertIn("--doh", args)
        dns_index = args.index("--dns")
        self.assertEqual(args[dns_index + 1], "https://dns.google/dns-query")


class RunBinaryTests(unittest.TestCase):
    def test_timeout_kills_the_whole_process_group_and_raises(self):
        with tempfile.TemporaryDirectory() as d:
            gpid = os.path.join(d, "gpid")
            stub = os.path.join(d, "stub.sh")
            with open(stub, "w") as f:
                f.write('sh -c "sleep 30" &\necho $! > %s\nsleep 30\n' % gpid)
            with patch.dict(os.environ, {"DNSGEEO_RESOLVE_TIMEOUT_S": "1"}):
                t = time.time()
                with self.assertRaises(server_common.ResolveTimeout):
                    server_common._run_binary(["/bin/sh", stub], os.environ.copy())   # via sh: $TMPDIR may be noexec
            self.assertLess(time.time() - t, 5)
            time.sleep(0.3)
            with open(gpid) as f:
                grandchild = f.read().strip()
            # dead = gone, or a zombie nobody reaped yet (running as PID 1, e.g. in a container,
            # the reparented grandchild stays in /proc with state Z until init reaps it)
            try:
                with open("/proc/%s/stat" % grandchild) as f:
                    state = f.read().rsplit(")", 1)[1].split()[0]
            except FileNotFoundError:
                state = "gone"
            self.assertIn(state, ("gone", "Z", "X"), "the helper grandchild survived the timeout (state %s)" % state)
            self.assertEqual(server_common.oldest_inflight_age(), 0.0)

    def test_nonzero_exit_is_a_called_process_error(self):
        with self.assertRaises(subprocess.CalledProcessError):
            server_common._run_binary(["/bin/sh", "-c", "exit 3"], os.environ.copy())


if __name__ == "__main__":
    unittest.main()
