import argparse
import contextlib
import io
import json
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

from test_linux_agent import agent


class ArestosInventoryTest(unittest.TestCase):
    def test_paths_stay_local_and_binding_id_is_stable(self):
        binding = dict(site_name="one.example", domain="one.example", port=443,
                       certificate_path="/example/fullchain.pem", key_path="/example/key.pem",
                       certificate_write_path="/example/fullchain.pem", binding_id="stable-id")
        with mock.patch.object(agent, "CONFIG", {}), mock.patch.object(agent, "inspect_certificate", return_value={}), \
                mock.patch.object(agent, "served_fingerprint", return_value="a" * 64):
            private = agent.inventory_item(binding)
            self.assertEqual(private["path_reporting"], "agent_only")
            self.assertNotIn("/example/", json.dumps(private))
            self.assertNotIn("cert_path", private)
            self.assertNotIn("key_path", private)
            agent.CONFIG["inventory_path_reporting"] = "reported"
            legacy = agent.inventory_item(binding)
            self.assertEqual(legacy["key_path"], binding["key_path"])
            self.assertEqual(private["binding_id"], legacy["binding_id"])


@unittest.skipUnless(shutil.which("nginx"), "requires an nginx binary")
class OfflineRollbackTest(unittest.TestCase):
    def test_offline_restore_shared_vhost_and_compensation(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = Path(tmp)
            for version in ("old", "new"):
                subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                                "-subj", "/CN=one.example", "-days", "1",
                                "-keyout", str(root / (version + ".key")),
                                "-out", str(root / (version + ".pem"))],
                               check=True, capture_output=True)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                port = listener.getsockname()[1]
            site = root / "sites.conf"
            original = "".join(
                f"server {{ listen 127.0.0.1:{port} ssl; server_name {name}; "
                f"ssl_certificate {root}/old.pem; ssl_certificate_key {root}/old.key; }}\n"
                for name in ("one.example", "two.example"))
            site.write_text(original)
            config = root / "nginx.conf"
            temp_paths = " ".join(f"{module}_temp_path {root}/{module};"
                                  for module in ("client_body", "proxy", "fastcgi", "uwsgi", "scgi"))
            config.write_text(f"pid {root}/nginx.pid; error_log {root}/error.log; events {{}} "
                              f"http {{ access_log off; {temp_paths} include {site}; }}")
            cmd = [shutil.which("nginx"), "-p", tmp, "-c", str(config)]
            def nginx(*args):
                return subprocess.run(cmd + list(args), check=True, capture_output=True, text=True)
            def reload():
                nginx("-t")
                master = (root / "nginx.pid").read_text().strip()
                def workers():
                    result = subprocess.run(["ps", "-o", "pid=", "--ppid", master],
                                            capture_output=True, text=True)
                    return set(result.stdout.split())
                previous = workers()
                nginx("-s", "reload")
                deadline = time.monotonic() + 8
                while time.monotonic() < deadline:
                    current = workers()
                    if current and current.isdisjoint(previous):
                        return
                    time.sleep(0.05)
                self.fail("nginx worker generation did not finish reloading")
            nginx()
            stack.callback(nginx, "-s", "stop")
            settings = {"paths": {"backup_root": str(root / "backups"),
                                  "managed_certificate_root": str(root / "managed"),
                                  "state_root": str(root / "state")},
                        "verify": {"retry_interval_seconds": 0.05, "retry_timeout_seconds": 4},
                        "discovery": {"allowed_config_roots": [tmp], "allowed_certificate_roots": [tmp]}}
            stack.enter_context(mock.patch.object(agent, "CONFIG", settings))
            stack.enter_context(mock.patch.object(agent, "nginx_dump", side_effect=lambda: nginx("-T").stdout))
            stack.enter_context(mock.patch.object(agent, "nginx_prefix", return_value=root))
            stack.enter_context(mock.patch.object(agent, "webserver_test_reload", side_effect=reload))
            bindings = agent.discover_bindings()
            old_fp = agent.fingerprint_file(root / "old.pem")
            new_fp = agent.fingerprint_file(root / "new.pem")
            desired = dict(certificate_id=1, certificate_version_id=2, version_id="1",
                           package_revision=1, deployment_revision="1-r1", matched_pattern="one.example",
                           fingerprint_sha256=new_fp)
            cert = (root / "new.pem").read_bytes()
            package = dict(deployment_id=1, certificate=cert, fullchain=cert,
                           key=(root / "new.key").read_bytes(), expected=new_fp)
            with mock.patch.object(agent, "api_request", return_value={"status":"ok"}), \
                    mock.patch.object(agent, "decode_package", return_value=package):
                self.assertTrue(agent.deploy_split_group(bindings, [desired, None], "token", "id"))
            self.assertEqual(agent.served_fingerprint(bindings[0]), new_fp)
            self.assertEqual(agent.served_fingerprint(bindings[1]), old_fp)
            record, = (root / "backups").glob("*/*/rollback.json")
            args = argparse.Namespace(command="rollback", dry_run=True,
                                      backup_id=str(record.parent.relative_to(root / "backups")))
            stack.enter_context(mock.patch.object(agent, "api_request", side_effect=AssertionError("offline")))
            deployed = site.read_text()
            site.write_text(deployed + "# operator edit\n")
            with self.assertRaisesRegex(RuntimeError, "changed since deployment"):
                agent.rollback_command(args)
            site.write_text(deployed)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                agent.rollback_command(args)
            self.assertIn("two.example", output.getvalue())
            self.assertEqual(site.read_text(), deployed)
            args.dry_run = False
            calls = []
            def fail_first_reload():
                if not calls:
                    calls.append(True)
                    raise RuntimeError("test reload failure")
                reload()
            with mock.patch.object(agent, "webserver_test_reload", side_effect=fail_first_reload):
                with self.assertRaisesRegex(RuntimeError, "previous live state restored"):
                    agent.rollback_command(args)
            self.assertEqual(site.read_text(), deployed)
            agent.rollback_command(args)
            self.assertEqual(site.read_text(), original)
            self.assertEqual(agent.served_fingerprint(bindings[0]), old_fp)
            self.assertEqual(agent.served_fingerprint(bindings[1]), old_fp)
