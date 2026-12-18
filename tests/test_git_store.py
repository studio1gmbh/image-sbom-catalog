import base64
import copy
import hashlib
import json
import unittest
from unittest import mock

from scanner import catalog, consumer, git_store, intake, plan, state


ALLOW = {"docker_hub_namespaces": [], "docker_hub_repositories": ["library/redis"]}
IDENTITY = {"registry": "docker.io", "repository": "library/redis",
            "manifest-digest": "sha256:" + "a" * 64, "platform": "linux/amd64"}
PATH = catalog.sbom_path(*[IDENTITY[k] for k in ("registry", "repository", "manifest-digest", "platform")], ALLOW)


def object_id(kind, raw):
    return hashlib.sha1(kind.encode() + b" " + str(len(raw)).encode() + b"\0" + raw).hexdigest()


class FakeGitHub:
    """Immutable Git objects and atomic expectedHeadOid branch update."""

    def __init__(self):
        self.blobs = {}
        self.trees = {}
        self.commits = {}
        self.counter = 0
        self.head = self.commit(self.tree({}), [])
        self.fail = None
        self.calls = 0

    def blob(self, content):
        sha = object_id("blob", content)
        self.blobs[sha] = content
        return sha

    def tree(self, entries):
        # Git uses mode 40000 and sorts directory names as though suffixed '/'.
        raw = b"".join((mode.lstrip("0") + " " + name).encode() + b"\0" + bytes.fromhex(sha)
                       for name, (mode, _, sha) in sorted(entries.items(),
                           key=lambda e: e[0] + ("/" if e[1][1] == "tree" else "")))
        sha = object_id("tree", raw)
        self.trees[sha] = copy.deepcopy(entries)
        return sha

    def commit(self, tree, parents):
        self.counter += 1
        raw = (tree + repr(parents) + str(self.counter)).encode()
        sha = object_id("commit", raw)
        self.commits[sha] = {"sha": sha, "tree": {"sha": tree},
                             "parents": [{"sha": p} for p in parents]}
        return sha

    def put(self, root, path, mode, kind, sha):
        parts = path.split("/")
        entries = copy.deepcopy(self.trees[root])
        name = parts[0]
        if len(parts) == 1:
            entries[name] = (mode, kind, sha)
        else:
            old = entries.get(name)
            if old is not None and old[1] != "tree":
                raise AssertionError("file/directory conflict")
            child = old[2] if old else self.tree({})
            entries[name] = ("040000", "tree", self.put(child, "/".join(parts[1:]), mode, kind, sha))
        return self.tree(entries)

    def seed(self, path, data, mode="100644", kind="blob"):
        sha = self.blob(data)
        root = self.commits[self.head]["tree"]["sha"]
        self.head = self.commit(self.put(root, path, mode, kind, sha), [self.head])

    def get_ref(self, ref):
        if self.head is None:
            raise git_store.APIError(404)
        return {"ref": ref, "object": {"sha": self.head}}

    def get_commit(self, sha):
        if sha not in self.commits:
            raise git_store.APIError(404)
        return copy.deepcopy(self.commits[sha])

    def get_tree(self, sha):
        return {"sha": sha, "truncated": False, "tree": [
            {"path": path, "mode": mode, "type": kind, "sha": oid}
            for path, (mode, kind, oid) in self.trees[sha].items()]}

    def get_blob(self, sha):
        data = self.blobs[sha]
        return {"sha": sha, "encoding": "base64", "size": len(data),
                "content": base64.b64encode(data).decode()}

    def create_commit_on_branch(self, ref, expected_head_oid, additions, message):
        self.calls += 1
        if ref != git_store.REF or self.head is None:
            raise git_store.APIError(404, rejected=True)
        if self.head != expected_head_oid:
            raise git_store.APIError(200, rejected=True)
        if self.fail == "reject":
            raise git_store.APIError(200, rejected=True)
        root = self.commits[self.head]["tree"]["sha"]
        for index, entry in enumerate(additions):
            data = base64.b64decode(entry["contents"], validate=True)
            root = self.put(root, entry["path"], "100644", "blob", self.blob(data))
            if self.fail == "mid" and index == 0:
                raise git_store.APIError(200, rejected=True)
        self.head = self.commit(root, [expected_head_oid])
        if self.fail == "timeout":
            raise git_store.APIError(None)
        return {"commit": {"oid": self.head}}


def planned():
    p = plan.plan_requests([json.dumps(IDENTITY)], ALLOW)
    request = next(iter(p["requests"]))
    scan = next(iter(p["scans"]))
    return state.add_plan(state.new_state(), p, 10, {"1": request}), scan


class GitStoreTests(unittest.TestCase):
    def setUp(self):
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        self.initial, self.scan = planned()

    def initialize(self):
        snap = self.store.read(allow_missing=True)
        return self.store.write(snap.commit, self.initial, initialize=True)

    def claim(self, snapshot, name="first", now=10, lease=20):
        current, token = state.claim(snapshot.state, "scans", self.scan, now, lease, name)
        return self.store.write(snapshot.commit, current), token

    def public_record(self, commit):
        root = self.server.commits[commit]["tree"]["sha"]
        record_sha = self.store._entry(root, consumer.paths(IDENTITY)[0])
        return consumer.parse_record(self.server.blobs[record_sha], IDENTITY)

    def test_public_record_tracks_retries_restart_and_immutable_snapshots(self):
        initial = self.initialize()
        self.assertEqual(self.public_record(initial.commit)["status"], "pending")
        for attempt, now in enumerate((10, 71, 192), 1):
            claimed, token = self.store.claim(initial.commit, "scans", self.scan, now, 20, str(attempt))
            self.assertEqual(self.public_record(claimed.commit)["status"], "running")
            initial = self.store.fail(claimed.commit, token, now + 1)
            self.assertEqual(self.public_record(initial.commit)["status"], "failed" if attempt == 3 else "pending")
        restarted = self.store.restart(initial.commit, "scans", self.scan, 200)
        self.assertEqual(self.public_record(initial.commit)["status"], "failed")
        self.assertEqual(self.public_record(restarted.commit)["status"], "pending")

    def test_record_and_sbom_are_atomic_at_one_commit_and_cannot_be_forged_by_a_stale_writer(self):
        initial = self.initialize()
        claimed, token = self.claim(initial)
        result = self.store.commit_scan_unchecked(claimed.commit, token, 11, b"opaque SBOM", ALLOW)
        self.assertEqual(self.public_record(claimed.commit)["status"], "running")
        record = self.public_record(result.commit)
        self.assertEqual(record["status"], "succeeded")
        consumer.verify_sbom(record, self.store.read(identity=IDENTITY, allowlist=ALLOW).sbom)
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(claimed.commit, token, 12, b"other", ALLOW)
        self.assertEqual(self.public_record(result.commit), record)

    def test_scan_publishes_full_and_dtrack_files_with_separate_success_records(self):
        initial = self.initialize()
        claimed, token = self.claim(initial)
        full = b"full sbom"
        dtrack = b"projected sbom"
        result = self.store.commit_scan_unchecked(
            claimed.commit, token, 11, full, ALLOW, dtrack_sbom=dtrack)
        dtrack_record_path, dtrack_path = consumer.dtrack_paths(IDENTITY)
        root = self.server.commits[result.commit]["tree"]["sha"]
        full_sbom_sha = self.store._entry(root, PATH)
        dtrack_record = consumer.parse_dtrack_record(
            self.server.blobs[self.store._entry(root, dtrack_record_path)], IDENTITY)
        self.assertEqual(self.server.blobs[full_sbom_sha], full)
        self.assertEqual(dtrack_record["sbom"]["path"], dtrack_path)
        consumer.verify_dtrack_sbom(dtrack_record, self.server.blobs[self.store._entry(root, dtrack_path)])
        self.assertEqual(self.public_record(result.commit)["sbom"]["path"], PATH)

    def test_dtrack_backfill_preserves_full_record_and_sbom_bytes(self):
        initial = self.initialize()
        claimed, token = self.claim(initial)
        full = b"full sbom"
        published = self.store.commit_scan_unchecked(claimed.commit, token, 11, full, ALLOW)
        full_record_path, _ = consumer.paths(IDENTITY)
        root = self.server.commits[published.commit]["tree"]["sha"]
        old_record_blob = self.store._entry(root, full_record_path)
        old_sbom_blob = self.store._entry(root, PATH)
        projected = b"projected sbom"
        backfilled = self.store.write_dtrack_variant(published.commit, IDENTITY, full, projected, ALLOW)
        self.assertNotEqual(backfilled.commit, published.commit)
        updated = b"updated projected sbom"
        refreshed = self.store.write_dtrack_variant(backfilled.commit, IDENTITY, full, updated, ALLOW)
        self.assertNotEqual(refreshed.commit, backfilled.commit)
        new_root = self.server.commits[refreshed.commit]["tree"]["sha"]
        self.assertEqual(self.store._entry(new_root, full_record_path), old_record_blob)
        self.assertEqual(self.store._entry(new_root, PATH), old_sbom_blob)
        dtrack_record_path, dtrack_path = consumer.dtrack_paths(IDENTITY)
        dtrack_record = consumer.parse_dtrack_record(
            self.server.blobs[self.store._entry(new_root, dtrack_record_path)], IDENTITY)
        self.assertEqual(self.server.blobs[self.store._entry(new_root, dtrack_path)], updated)
        consumer.verify_dtrack_sbom(dtrack_record, updated)
        again = self.store.write_dtrack_variant(refreshed.commit, IDENTITY, full, updated, ALLOW)
        self.assertEqual(again.commit, refreshed.commit)
        with self.assertRaises(git_store.StoreError):
            self.store.write_dtrack_variant(backfilled.commit, IDENTITY, full, b"stale", ALLOW)
        self.assertEqual(self.server.head, refreshed.commit)

    def test_missing_marker_or_record_and_inconsistent_sbom_fail_closed(self):
        claimed, token = self.claim(self.initialize())
        self.store.commit_scan_unchecked(claimed.commit, token, 11, b"sbom", ALLOW)
        self.server.seed(consumer.paths(IDENTITY)[0], b'{"version":1}')
        with self.assertRaises(git_store.StoreError):
            self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.server.seed(consumer.FORMAT_PATH, b'{"version":2}\n')
        with self.assertRaises(git_store.StoreError):
            self.store.read()

    def test_existing_unversioned_state_or_preseeded_records_require_migration(self):
        self.server.seed(git_store.STATE_PATH, json.dumps(self.initial).encode())
        with self.assertRaises(git_store.StoreError):
            self.store.read()
        other = FakeGitHub()
        other.seed(consumer.paths(IDENTITY)[0], b"old")
        with self.assertRaises(git_store.StoreError):
            git_store.GitStore(other).read(allow_missing=True)

    def test_parallel_scan_updates_preserve_both_public_records(self):
        second = dict(IDENTITY, platform="linux/arm64")
        work = plan.plan_requests([json.dumps(IDENTITY), json.dumps(second)], ALLOW)
        requests = list(work["requests"])
        initial = state.add_plan(state.new_state(), work, 10, {"1": requests[0], "2": requests[1]})
        base = self.store.read(allow_missing=True)
        base = self.store.write(base.commit, initial, initialize=True)
        first_id = plan.identity("scan", IDENTITY)
        second_id = plan.identity("scan", second)
        first, _ = state.claim(base.state, "scans", first_id, 10, 20, "first")
        other, _ = state.claim(base.state, "scans", second_id, 10, 20, "other")
        current = self.store.write(base.commit, first)
        with self.assertRaises(git_store.Conflict):
            self.store.write(base.commit, other)
        current, _ = self.store.claim(current.commit, "scans", second_id, 10, 20, "other")
        root = self.server.commits[current.commit]["tree"]["sha"]
        for identity in (IDENTITY, second):
            record_sha = self.store._entry(root, consumer.paths(identity)[0])
            self.assertEqual(consumer.parse_record(self.server.blobs[record_sha], identity)["status"], "running")

    def test_explicit_initialization_and_missing_branch(self):
        with self.assertRaises(git_store.StoreError):
            self.store.read()
        with self.assertRaises(git_store.StoreError):
            self.store.write(self.server.head, self.initial)
        snap = self.initialize()
        self.assertEqual(self.store.read().state, self.initial)
        with self.assertRaises(git_store.StoreError):
            self.store.write(snap.commit, self.initial, initialize=True)
        self.server.head = None
        with self.assertRaises(git_store.StoreError):
            self.store.read(allow_missing=True)

    def test_competing_writers_and_replan(self):
        base = self.initialize()
        first, _ = state.claim(base.state, "scans", self.scan, 10, 20, "first")
        second, _ = state.claim(base.state, "scans", self.scan, 10, 20, "second")
        winner = self.store.write(base.commit, first)
        with self.assertRaises(git_store.Conflict):
            self.store.write(base.commit, second)
        reread = self.store.read()
        self.assertEqual(reread.commit, winner.commit)
        with self.assertRaises(state.StateError):
            state.claim(reread.state, "scans", self.scan, 10, 20, "second")
        recovered = state.recover(reread.state, "scans", self.scan, 30)
        committed = self.store.write(reread.commit, recovered)
        retried, _ = state.claim(committed.state, "scans", self.scan, 90, 20, "new")
        self.assertEqual(self.store.write(committed.commit, retried).state["scans"][self.scan]["attempt"], 2)

    def test_persistent_opening_is_idempotent_and_deduplicates(self):
        snapshot = self.store.read(allow_missing=True)
        self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        first = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        replay = intake.persist_opening(self.store, event, 5, ALLOW, 11)
        self.assertEqual(first.commit, replay.commit)
        event["issue"]["number"] = 2
        second = intake.persist_opening(self.store, event, 5, ALLOW, 12)
        persisted = self.store.read()
        self.assertEqual(second.commit, persisted.commit)
        self.assertEqual(persisted.state["issues"]["1"], persisted.state["issues"]["2"])
        self.assertEqual(len(persisted.state["scans"]), 1)

    def test_first_opening_initializes_empty_branch_and_reconciles_unknown_outcome(self):
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        self.server.fail = "timeout"
        result = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertEqual(result.commit, self.store.read().commit)
        self.assertIn("1", result.state["issues"])
        self.assertEqual(self.public_record(result.commit)["status"], "pending")
        self.assertEqual(self.server.calls, 1)

    def test_concurrent_first_openings_are_merged_after_initialization_race(self):
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        other_event = copy.deepcopy(event)
        other_event["issue"]["number"] = 2
        real_write = self.store.write
        other_store = git_store.GitStore(self.server)
        raced = []

        def race(commit, updated, **kwargs):
            if not raced:
                raced.append(True)
                intake.persist_opening(other_store, other_event, 5, ALLOW, 10)
            return real_write(commit, updated, **kwargs)

        with mock.patch.object(self.store, "write", side_effect=race):
            result = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertEqual(result.state["issues"]["1"], result.state["issues"]["2"])
        self.assertEqual(len(result.state["scans"]), 1)

    def test_opening_replans_after_cas_conflict(self):
        snapshot = self.store.read(allow_missing=True)
        self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        real_write = self.store.write
        races = []
        def race(commit, updated, **kwargs):
            if not races:
                races.append(True)
                real_write(commit, state.new_state())
            return real_write(commit, updated, **kwargs)
        with mock.patch.object(self.store, "write", side_effect=race):
            persisted = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertIn("1", persisted.state["issues"])

    def test_opening_retries_a_ten_way_cas_race(self):
        snapshot = self.store.read(allow_missing=True)
        self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        real_write = self.store.write
        other_store = git_store.GitStore(self.server)
        competing = []

        def race(commit, updated, **kwargs):
            if len(competing) < 9:
                number = len(competing) + 2
                competing.append(number)
                other = copy.deepcopy(event)
                other["issue"]["number"] = number
                intake.persist_opening(other_store, other, 5, ALLOW, 10)
            return real_write(commit, updated, **kwargs)

        with mock.patch.object(self.store, "write", side_effect=race):
            persisted = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertEqual(set(persisted.state["issues"]), {str(number) for number in range(1, 11)})
        self.assertEqual(len(persisted.state["scans"]), 1)

    def test_opening_retries_unknown_write_after_stale_readback(self):
        snapshot = self.initialize()
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 2, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        real_write, real_read = self.store.write, self.store.read
        writes = []
        stale = [False]

        def unknown(commit, updated, **kwargs):
            writes.append(True)
            result = real_write(commit, updated, **kwargs)
            if len(writes) == 1:
                raise git_store.StoreError("unknown push outcome")
            return result

        def stale_read(*args, **kwargs):
            if writes and not stale[0]:
                stale[0] = True
                return snapshot
            return real_read(*args, **kwargs)

        with mock.patch.object(self.store, "write", side_effect=unknown), \
                mock.patch.object(self.store, "read", side_effect=stale_read):
            persisted = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertIn("2", persisted.state["issues"])
        self.assertEqual(len(writes), 1)

    def test_opening_conflicts_are_bounded_and_never_acknowledge_missing_issue(self):
        snapshot = self.store.read(allow_missing=True)
        self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        with mock.patch.object(self.store, "write", side_effect=git_store.Conflict("race")) as write:
            with self.assertRaises(git_store.Conflict):
                intake.persist_opening(self.store, event, 5, ALLOW, 10, max_conflicts=2)
            self.assertEqual(write.call_count, 3)
        self.assertEqual(self.store.read().state["issues"], {})

    def test_opening_replans_push_error_only_after_head_advances(self):
        snapshot = self.store.read(allow_missing=True)
        self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        real_write = self.store.write
        called = []
        def race(commit, updated, **kwargs):
            if not called:
                called.append(True)
                real_write(commit, state.new_state())
                raise git_store.StoreError("unknown push outcome")
            return real_write(commit, updated, **kwargs)
        with mock.patch.object(self.store, "write", side_effect=race):
            snapshot = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertIn("1", snapshot.state["issues"])

    def test_opening_unknown_outcome_acknowledged_only_after_readback(self):
        snapshot = self.store.read(allow_missing=True)
        self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        self.server.fail = "timeout"
        result = intake.persist_opening(self.store, event, 5, ALLOW, 10)
        self.assertEqual(result.commit, self.store.read().commit)
        self.assertIn("1", result.state["issues"])
        self.assertEqual(self.server.calls, 2)
        event["issue"]["number"] = 2
        self.server.fail = "reject"
        before = self.server.calls
        with self.assertRaises(git_store.StoreError):
            intake.persist_opening(self.store, event, 5, ALLOW, 11)
        self.assertEqual(self.server.calls, before + 11)
        self.assertNotIn("2", self.store.read().state["issues"])

    def test_opening_unknown_outcome_cannot_accept_changed_issue_or_unreadable_state(self):
        snapshot = self.store.read(allow_missing=True)
        snapshot = self.store.write(snapshot.commit, state.new_state(), initialize=True)
        event = {"action": "opened", "sender": {"type": "Bot", "id": 5},
                 "issue": {"number": 1, "user": {"type": "Bot", "id": 5},
                           "body": json.dumps(IDENTITY)}}
        real_read = self.store.read
        with mock.patch.object(self.store, "read", side_effect=[real_read(), git_store.StoreError("offline")]), \
                mock.patch.object(self.store, "write", side_effect=git_store.StoreError("unknown")) as write:
            with self.assertRaises(git_store.StoreError):
                intake.persist_opening(self.store, event, 5, ALLOW, 10)
            self.assertEqual(write.call_count, 1)
        other = copy.deepcopy(event)
        other["issue"]["body"] = json.dumps(dict(IDENTITY, platform="linux/arm64"))
        other_snapshot = intake.persist_opening(self.store, other, 5, ALLOW, 10)
        with mock.patch.object(self.store, "read", side_effect=[snapshot, other_snapshot]), \
                mock.patch.object(self.store, "write", side_effect=git_store.StoreError("unknown")) as write:
            with self.assertRaises(git_store.StoreError):
                intake.persist_opening(self.store, event, 5, ALLOW, 10)
            self.assertEqual(write.call_count, 1)

    def test_rewind_is_rejected_by_exact_expected_head(self):
        first = self.initialize()
        second, _ = self.claim(first)
        self.server.head = first.commit
        with self.assertRaises(git_store.Conflict):
            self.store.write(second.commit, second.state)

    def test_publication_is_atomic_and_preserves_unrelated_entries(self):
        self.server.seed("other/retain.txt", b"old")
        base = self.initialize()
        claimed, token = self.claim(base)
        result = self.store.commit_scan_unchecked(claimed.commit, token, 11, b"opaque SBOM", ALLOW)
        read = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.assertEqual((read.commit, read.sbom), (result.commit, b"opaque SBOM"))
        self.assertEqual(read.state["scans"][self.scan]["status"], "succeeded")
        root = self.server.commits[read.commit]["tree"]["sha"]
        other = self.store._entry(root, "other/retain.txt")
        self.assertEqual(self.server.blobs[other], b"old")
        self.assertEqual(len(self.server.commits[read.commit]["parents"]), 1)

    def test_atomic_failure_and_recovered_fence(self):
        claimed, token = self.claim(self.initialize())
        self.server.fail = "mid"
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(claimed.commit, token, 11, b"sbom", ALLOW)
        self.assertEqual(self.store.read(identity=IDENTITY, allowlist=ALLOW).sbom, None)
        self.assertEqual(self.store.read().state["scans"][self.scan]["status"], "running")
        self.server.fail = None
        recovered = state.recover(claimed.state, "scans", self.scan, 30)
        later = self.store.write(claimed.commit, recovered)
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(later.commit, token, 31, b"sbom", ALLOW)
        with self.assertRaises(git_store.Conflict):
            self.store.commit_scan_unchecked(claimed.commit, token, 11, b"sbom", ALLOW)

    def test_late_completion_and_recovery_race_on_the_persisted_fence(self):
        claimed, token = self.claim(self.initialize())
        recovery = state.recover(claimed.state, "scans", self.scan, 30)
        published = self.store.commit_scan_unchecked(claimed.commit, token, 31, b"sbom", ALLOW)
        with self.assertRaises(git_store.Conflict):
            self.store.write(claimed.commit, recovery)
        self.assertEqual(published.state["scans"][self.scan]["status"], "succeeded")
        self.assertEqual(self.store.read(identity=IDENTITY, allowlist=ALLOW).sbom, b"sbom")

    def test_persistent_recovery_retries_and_explicit_restart(self):
        initial = self.initialize()
        claimed, first_token = self.store.claim(initial.commit, "scans", self.scan, 10, 20, "first")
        recovered = self.store.recover(claimed.commit, "scans", self.scan, 30)
        self.assertEqual(recovered.state["scans"][self.scan]["available_at"], 90)
        with self.assertRaises(git_store.StoreError):
            self.store.claim(recovered.commit, "scans", self.scan, 89, 20, "early")
        second, token = self.store.claim(recovered.commit, "scans", self.scan, 90, 20, "second")
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(second.commit, first_token, 91, b"stale", ALLOW)
        with self.assertRaises(git_store.Conflict):
            self.store.commit_scan_unchecked(claimed.commit, first_token, 91, b"stale", ALLOW)
        retry = self.store.fail(second.commit, token, 91)
        self.assertEqual(retry.state["scans"][self.scan]["available_at"], 211)
        third, token = self.store.claim(retry.commit, "scans", self.scan, 211, 20, "third")
        failed = self.store.fail(third.commit, token, 212)
        self.assertEqual(failed.state["scans"][self.scan]["status"], "failed")
        restarted = self.store.restart(failed.commit, "scans", self.scan, 213)
        self.assertEqual((restarted.state["scans"][self.scan]["status"],
                          restarted.state["scans"][self.scan]["run"]), ("pending", 2))
        self.assertEqual(self.store.read().state, restarted.state)

    def test_run_binding_survives_recovery_and_prevents_reusing_a_github_run(self):
        initial = self.initialize()
        first, token = self.store.claim(initial.commit, "scans", self.scan, 10, 20, "first",
                                        github_run_id=123)
        self.assertEqual(first.state["scans"][self.scan]["run_binding"], {"active": 123, "used": [123]})
        recovered = self.store.recover(first.commit, "scans", self.scan, 30)
        self.assertEqual(recovered.state["scans"][self.scan]["run_binding"], {"active": None, "used": [123]})
        with self.assertRaises(git_store.StoreError):
            self.store.claim(recovered.commit, "scans", self.scan, 90, 20, "same", github_run_id=123)
        with self.assertRaises(git_store.StoreError):
            self.store.claim(recovered.commit, "scans", self.scan, 90, 20, "unbound")
        second, _ = self.store.claim(recovered.commit, "scans", self.scan, 90, 20, "second",
                                     github_run_id=124)
        self.assertEqual(second.state["scans"][self.scan]["run_binding"], {"active": 124, "used": [123, 124]})
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(second.commit, token, 91, b"stale", ALLOW)

    def test_legacy_unbound_attempt_cannot_be_retroactively_bound(self):
        initial = self.initialize()
        claimed, _ = self.store.claim(initial.commit, "scans", self.scan, 10, 20, "legacy")
        recovered = self.store.recover(claimed.commit, "scans", self.scan, 30)
        with self.assertRaises(git_store.StoreError):
            self.store.claim(recovered.commit, "scans", self.scan, 90, 20, "new", github_run_id=123)

    def test_index_resolution_and_arm_failure_do_not_erase_primary_success(self):
        body = dict(IDENTITY, **{"index-digest": "sha256:" + "b" * 64})
        work = plan.plan_requests([json.dumps(body)], ALLOW)
        request = next(iter(work["requests"]))
        scan = next(iter(work["scans"]))
        index = next(iter(work["indexes"]))
        start = self.store.read(allow_missing=True)
        start = self.store.write(start.commit, state.add_plan(state.new_state(), work, 10, {"1": request}),
                                 initialize=True)
        primary, token = self.store.claim(start.commit, "scans", scan, 10, 20, "primary")
        primary = self.store.commit_scan_unchecked(primary.commit, token, 11, b"primary", ALLOW)
        resolving, token = self.store.claim(primary.commit, "indexes", index, 12, 20, "index")
        resolved = self.store.commit_index_unchecked(resolving.commit, token, 33, "sha256:" + "c" * 64)
        arm = resolved.state["indexes"][index]["resolution"]["scan"]
        current = resolved
        for attempt, now in enumerate((34, 95, 216), 1):
            current, token = self.store.claim(current.commit, "scans", arm, now, 20, "arm-" + str(attempt))
            current = self.store.fail(current.commit, token, now + 1)
        self.assertEqual(state.request_details(self.store.read().state, request),
                         {"primary": "succeeded", "resolution": "succeeded", "arm": "failed"})
        self.assertEqual(self.store.read(identity=IDENTITY, allowlist=ALLOW).sbom, b"primary")

    def test_timeout_unknown_outcome_and_recovery(self):
        claimed, token = self.claim(self.initialize())
        self.server.fail = "timeout"
        with self.assertRaises(git_store.StoreError) as error:
            self.store.commit_scan_unchecked(claimed.commit, token, 11, b"sbom", ALLOW)
        self.assertNotIsInstance(error.exception, git_store.Conflict)
        self.server.fail = None
        read = self.store.read(identity=IDENTITY, allowlist=ALLOW)
        self.assertEqual(read.sbom, b"sbom")
        self.assertEqual(read.state["scans"][self.scan]["status"], "succeeded")
        with self.assertRaises(git_store.StoreError):
            self.store.commit_scan_unchecked(read.commit, token, 11, b"sbom", ALLOW)

    def test_blob_corruption_and_truncated_tree_rejected(self):
        self.initialize()
        original_blob = self.server.get_blob
        def corrupt(sha):
            result = original_blob(sha)
            result["content"] = base64.b64encode(b"x" * result["size"]).decode()
            return result
        with mock.patch.object(self.server, "get_blob", side_effect=corrupt):
            with self.assertRaises(git_store.StoreError):
                self.store.read()
        original_tree = self.server.get_tree
        def truncated(sha):
            result = original_tree(sha)
            result["truncated"] = True
            return result
        with mock.patch.object(self.server, "get_tree", side_effect=truncated):
            with self.assertRaises(git_store.StoreError):
                self.store.read()

    def test_rejects_nonregular_targets_and_ancestors(self):
        for target, mode in (("state", "120000"), (git_store.STATE_PATH, "120000"),
                             (PATH, "160000"), ("sboms", "120000"), (PATH, "100755")):
            with self.subTest(target=target, mode=mode):
                self.server = FakeGitHub()
                self.store = git_store.GitStore(self.server)
                self.server.seed(target, b"untrusted", mode, "commit" if mode == "160000" else "blob")
                if target.startswith("state"):
                    with self.assertRaises(git_store.StoreError):
                        self.store.read(allow_missing=True)
                else:
                    claimed, token = self.claim(self.initialize())
                    with self.assertRaises(git_store.StoreError):
                        self.store.commit_scan_unchecked(claimed.commit, token, 11, b"sbom", ALLOW)
                    self.assertEqual(self.server.head, claimed.commit)

    def test_malformed_state_and_api_responses_fail_closed(self):
        for raw in (b'{"version":2,"version":2}', b'null', b'\xff', b'{"version":NaN}'):
            with self.subTest(raw=raw):
                self.server = FakeGitHub()
                self.store = git_store.GitStore(self.server)
                self.server.seed(git_store.STATE_PATH, raw)
                with self.assertRaises(git_store.StoreError):
                    self.store.read()
        self.server = FakeGitHub()
        self.store = git_store.GitStore(self.server)
        self.initialize()
        for method, response in (("get_ref", {"ref": git_store.REF, "object": {"sha": "0" * 39}}),
                                 ("get_tree", {"sha": "0" * 40, "truncated": True, "tree": []}),
                                 ("get_blob", {"sha": "0" * 40, "encoding": "base64", "size": 1, "content": "%%%"})):
            with self.subTest(method=method), mock.patch.object(self.server, method, return_value=response):
                with self.assertRaises(git_store.StoreError):
                    self.store.read()

    def test_invalid_inputs_and_size_limits_do_not_mutate(self):
        claimed, token = self.claim(self.initialize())
        before = self.server.head
        bad_id = dict(IDENTITY, repository="../../outside")
        for kwargs in ({"sbom_identity": bad_id, "sbom": b"x", "allowlist": ALLOW},
                       {"sbom_identity": IDENTITY, "sbom": b"", "allowlist": ALLOW},
                       {"sbom_identity": IDENTITY, "sbom": b"x", "allowlist": {}},
                       {"sbom": b"x"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(git_store.StoreError):
                self.store.write(before, claimed.state, **kwargs)
        with mock.patch.object(git_store, "MAX_SBOM", 2):
            with self.assertRaises(git_store.StoreError):
                self.store.commit_scan_unchecked(before, token, 11, b"big", ALLOW)
        with self.assertRaises(git_store.StoreError):
            self.store.write(before, {"version": 2})
        self.assertEqual(self.server.head, before)


if __name__ == "__main__":
    unittest.main()
