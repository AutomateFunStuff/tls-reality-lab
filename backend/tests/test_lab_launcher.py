import importlib.util
from pathlib import Path
import socket
import subprocess
from unittest import TestCase, mock

path = Path(__file__).resolve().parents[2] / "scripts/lab.py"
spec = importlib.util.spec_from_file_location("lab_launcher", path)
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class LauncherTests(TestCase):
    def test_occupied_listener_is_left_running(self):
        with socket.socket() as sock:
            sock.bind((lab.HOST, 0))
            sock.listen()
            port = sock.getsockname()[1]
            with self.assertRaisesRegex(RuntimeError, str(port)):
                lab.check_port(port)
            sock.settimeout(2)
            with socket.create_connection((lab.HOST, port), timeout=2) as client:
                connection, address = sock.accept()
                with connection:
                    self.assertEqual(address, client.getsockname())

    def test_preview_rejects_network_activity(self):
        with mock.patch.object(lab.http.client, "HTTPConnection") as create:
            client = create.return_value
            response = client.getresponse.return_value
            response.status = 200
            evidence = dict(mode="preview", origin=lab.DEMO, anchor="ISRG Root X1",
                            authorization="ALLOWED", dns_performed=False, handshake_performed=False)
            for field in (None, "dns_performed", "handshake_performed"):
                response.read.return_value = lab.json.dumps(
                    evidence if field is None else {**evidence, field: True})
                self.assertEqual(lab.ready(5173), field is None)
                self.assertEqual(lab.json.loads(client.request.call_args.args[2])["mode"], "preview")
            self.assertEqual(client.close.call_count, 3)

    def test_shutdown_skips_exited_child_and_reaps_slow_child(self):
        done, slow = mock.Mock(), mock.Mock()
        done.poll.return_value = 0
        slow.poll.return_value = None
        slow.wait.side_effect = [subprocess.TimeoutExpired("vite", 6), 0]
        lab.stop([done, slow])
        done.terminate.assert_not_called()
        slow.terminate.assert_called_once()
        slow.kill.assert_called_once()
        self.assertEqual(slow.wait.call_count, 2)
