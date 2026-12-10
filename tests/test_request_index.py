import hashlib
import json
import unittest

from scanner.index import NoRedirect, fetch_index, resolve_arm64
from scanner.issue import parse_issue_event
from scanner.request import parse_request
from scanner.scan import ScanError


ALLOWLIST = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
AMD = "sha256:" + "a" * 64
ARM = "sha256:" + "b" * 64
TYPE = "application/vnd.oci.image.manifest.v1+json"


def index_bytes(manifests):
    raw = json.dumps({
        "schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
        "manifests": manifests,
    }).encode()
    return raw, "sha256:" + hashlib.sha256(raw).hexdigest()


def descriptor(digest, arch, variant=None):
    platform = {"os": "linux", "architecture": arch}
    if variant:
        platform["variant"] = variant
    return {"mediaType": TYPE, "digest": digest, "platform": platform}


class RequestAndIndexTests(unittest.TestCase):
    def test_strict_request_fields(self):
        body = {"registry": "docker.io", "repository": "library/redis",
                "manifest-digest": AMD, "platform": "linux/amd64", "index-digest": ARM}
        self.assertEqual(parse_request(json.dumps(body), ALLOWLIST), body)
        for invalid in (
            json.dumps(dict(body, tag="latest")),
            json.dumps(dict(body, **{"index-digest": ""})),
            json.dumps(dict(body, repository="s1kom/x;echo")),
            json.dumps(dict(body, platform=["linux/amd64"])),
            '{"registry":"docker.io","registry":"docker.io"}',
            " " * 4097,
        ):
            with self.subTest(body=invalid[:80]), self.assertRaises(ScanError):
                parse_request(invalid, ALLOWLIST)

    def test_selects_arm_from_verified_index(self):
        raw, digest = index_bytes([descriptor(AMD, "amd64"), descriptor(ARM, "arm64", "v8")])
        fetch = lambda repository, index_digest: raw
        self.assertEqual(resolve_arm64("docker.io", "library/redis", AMD, "linux/amd64",
                                       digest, ALLOWLIST, fetch), ARM)
        self.assertIsNone(resolve_arm64("docker.io", "library/redis", ARM, "linux/arm64",
                                       digest, ALLOWLIST, fetch))

    def test_rejects_wrong_index_or_ambiguous_platform(self):
        raw, digest = index_bytes([descriptor(AMD, "amd64"), descriptor(ARM, "arm64"),
                                   descriptor("sha256:" + "c" * 64, "arm64", "v8")])
        for manifest, index, fetched in (
            (AMD, digest, raw),
            ("sha256:" + "d" * 64, digest, raw),
            (AMD, "sha256:" + "f" * 64, raw),
        ):
            with self.subTest(manifest=manifest, index=index), self.assertRaises(ScanError):
                resolve_arm64("docker.io", "library/redis", manifest, "linux/amd64",
                              index, ALLOWLIST, lambda repository, index_digest: fetched)

    def test_no_arm_and_nondefault_variant(self):
        raw, digest = index_bytes([descriptor(AMD, "amd64"), descriptor(ARM, "arm64", "v9")])
        with self.assertRaises(ScanError):
            resolve_arm64("docker.io", "library/redis", AMD, "linux/amd64",
                          digest, ALLOWLIST, lambda repository, index_digest: raw)
        raw, digest = index_bytes([descriptor(AMD, "amd64", "v1"), descriptor(ARM, "arm64", "v8"),
                                   descriptor("sha256:" + "d" * 64, "arm64", "v9")])
        self.assertEqual(resolve_arm64("docker.io", "library/redis", AMD, "linux/amd64",
                                       digest, ALLOWLIST, lambda repository, index_digest: raw), ARM)
        for variant in ("8", "v8.0"):
            raw, digest = index_bytes([descriptor(AMD, "amd64"), descriptor(ARM, "arm64", variant)])
            self.assertEqual(resolve_arm64("docker.io", "library/redis", AMD, "linux/amd64",
                                           digest, ALLOWLIST, lambda repository, index_digest: raw), ARM)
        raw, digest = index_bytes([descriptor(AMD, "amd64")])
        self.assertIsNone(resolve_arm64("docker.io", "library/redis", AMD, "linux/amd64",
                                        digest, ALLOWLIST, lambda repository, index_digest: raw))

    def test_unrepresentable_primary_or_arm_features_are_rejected(self):
        primary = descriptor(AMD, "amd64", "v3")
        arm_features = descriptor(ARM, "arm64", "v8")
        arm_features["platform"]["os.features"] = ["feature"]
        for manifests in ([primary, descriptor(ARM, "arm64", "v8")],
                          [descriptor(AMD, "amd64"), arm_features]):
            raw, digest = index_bytes(manifests)
            with self.subTest(manifests=manifests), self.assertRaises(ScanError):
                resolve_arm64("docker.io", "library/redis", AMD, "linux/amd64",
                              digest, ALLOWLIST, lambda repository, index_digest: raw)

    def test_refuses_untrusted_registry_paths_and_redirects(self):
        with self.assertRaises(ScanError):
            fetch_index("../../example.com", AMD)
        with self.assertRaises(ScanError):
            NoRedirect().redirect_request(None, None, 302, "", {}, "https://example.com")

    def test_only_accepts_issue_opened_by_configured_bot(self):
        body = {"registry": "docker.io", "repository": "library/redis",
                "manifest-digest": AMD, "platform": "linux/amd64"}
        event = {"action": "opened", "sender": {"id": 123, "type": "Bot"},
                 "issue": {"user": {"id": 123, "type": "Bot"}, "body": json.dumps(body)}}
        self.assertEqual(parse_issue_event(event, 123, ALLOWLIST), body)
        for invalid in (
            dict(event, action="edited"),
            dict(event, sender={"id": 456, "type": "Bot"}),
            dict(event, issue=dict(event["issue"], user={"id": 123, "type": "User"})),
            dict(event, issue=dict(event["issue"], pull_request={})),
        ):
            with self.subTest(event=invalid), self.assertRaises(ScanError):
                parse_issue_event(invalid, 123, ALLOWLIST)
        with self.assertRaises(ScanError):
            parse_issue_event(event, 0, ALLOWLIST)


if __name__ == "__main__":
    unittest.main()
