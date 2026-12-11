import unittest

from scanner.catalog import sbom_path
from scanner.scan import ScanError


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
DIGEST = "sha256:" + "a" * 64


class CatalogPathTests(unittest.TestCase):
    def test_full_identity_is_in_path(self):
        prefix = "sboms/docker.io/library/redis/sha256-" + "a" * 64 + "/linux/"
        self.assertEqual(sbom_path("docker.io", "library/redis", DIGEST, "linux/amd64", ALLOWLIST),
                         prefix + "amd64.cdx.json")
        self.assertEqual(sbom_path("docker.io", "library/redis", DIGEST, "linux/arm64", ALLOWLIST),
                         prefix + "arm64.cdx.json")

    def test_rejects_untrusted_paths_and_noncanonical_identities(self):
        for registry, repo, digest, platform in (
            ("evil.example", "library/redis", DIGEST, "linux/amd64"),
            ("docker.io", "library/redis/../../evil", DIGEST, "linux/amd64"),
            ("docker.io", "library/redis", "sha256:abc", "linux/amd64"),
            ("docker.io", "library/redis", DIGEST, "../../evil"),
            ("docker.io", "library/nginx", DIGEST, "linux/amd64"),
        ):
            with self.subTest(repo=repo, platform=platform), self.assertRaises(ScanError):
                sbom_path(registry, repo, digest, platform, ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
