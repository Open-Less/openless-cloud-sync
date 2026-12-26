from pathlib import Path
import unittest

from scripts.check_install import validate

ROOT = Path(__file__).resolve().parents[1]


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.settings = [
            "SYNC_BIND=127.0.0.1:8789",
            "SYNC_DATABASE=/var/lib/openless-cloud-sync-v2/sync-v2.db",
            "SYNC_ALLOW_LOCAL_HTTP=false",
        ]

    def test_only_an_isolated_tls_proxy_and_database_are_accepted(self):
        validate(self.settings, 9444, 8789)
        for changed in [
            ["SYNC_BIND=0.0.0.0:8789", *self.settings[1:]],
            [self.settings[0], "SYNC_DATABASE=/var/lib/openless-cloud-sync/sync.db"],
            self.settings[1:],
            [*self.settings[:2], "SYNC_ALLOW_LOCAL_HTTP=true"],
            [*self.settings, "SYNC_DATABASE=/tmp/other"],
            [*self.settings, "SYNC_GITHUB_CLIENT_SECRET=REPLACE_WITH_SECRET"],
            [*self.settings, "NOT_A_SERVICE_KEY=1"],
        ]:
            with self.assertRaises(ValueError):
                validate(changed, 9444, 8789)
        for ports in [(9443, 8789), (8789, 8789), (9444, 8788), (0, 8789), (9444, 65536)]:
            with self.assertRaises(ValueError):
                validate(self.settings, *ports)

    def test_units_and_maintenance_paths_are_separate_from_v1(self):
        deploy = ROOT / "deploy"
        name = "openless-cloud-sync-v2"
        for suffix in (".service", "-backup.service", "-prune.service"):
            unit = (deploy / (name + suffix)).read_text()
            self.assertIn("User=openless-sync-v2\n", unit)
            self.assertIn("Group=openless-sync-v2\n", unit)
            self.assertIn(f"/opt/{name}/current/", unit)
            self.assertNotIn("/openless-cloud-sync/", unit)
            if suffix == ".service":
                self.assertIn(f"StateDirectory={name}\n", unit)
                self.assertIn(f"EnvironmentFile=/etc/{name}/sync.env", unit)
            else:
                self.assertIn(f"ReadWritePaths=/var/backups/{name}", unit)
                timer = (deploy / (name + suffix.replace(".service", ".timer"))).read_text()
                self.assertIn(f"Unit={name}{suffix}\n", timer)
