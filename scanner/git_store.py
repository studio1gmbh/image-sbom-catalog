"""Data-branch Git object storage; no credentials, transport, or publisher activation.

The injected client implements the GitHub Git Database REST operations below,
returning decoded JSON dictionaries and raising APIError for transport, HTTP,
or GraphQL errors. It must authenticate the intended repository and bound
response sizes/timeouts. The mutation adapter must send a single GitHub GraphQL
createCommitOnBranch mutation with expectedHeadOid and fileChanges.additions.
It must reject partial GraphQL responses and errors, never fall back to REST
ref updates. A GitHub App needs repository Contents read/write permission;
GitHub mutation, payload, rate and branch-policy limits can reject writes.
Actual authorization, service limits and deployment integration remain the
caller's responsibility.
The caller authorizes plans and transitions; write() is a low-level trusted
primitive, not a transition validator. commit_scan_unchecked() fences completion
against recovery using an exact-head CAS over state and SBOM together. Lease
expiry only makes recovery eligible: whichever CAS wins decides the outcome.
The caller still needs a reliable scheduling clock for eventual recovery.

expectedHeadOid compares the current head even if it is rewound. Like any
value-based CAS it cannot detect an ABA sequence returning to the same SHA.
External writers must not rewind the branch; this backend cannot enforce that
policy or substitute for authorization.
"""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass
import hashlib
import json
import re
from typing import Protocol

from scanner import catalog, consumer, state
from scanner.scan import MAX_SBOM_BYTES, ScanError, no_duplicate_keys

REF = "refs/heads/catalog-data"
STATE_PATH = "state/state.json"
CLOSURE_PATH = "state/issue-closures.json"
MAX_STATE = 4 * 1024 * 1024
MAX_CLOSURES = 4 * 1024 * 1024
MAX_SBOM = MAX_SBOM_BYTES
MAX_TREE_ENTRIES = 100000
MAX_CAS_RETRIES = 10
_SHA = re.compile(r"[0-9a-f]{40}\Z")


class StoreError(Exception):
    """Invalid data, API response, or unavailable data branch."""


class Conflict(StoreError):
    """The observed branch head changed; reread and replan."""


class APIError(Exception):
    """Client transport error with HTTP status, or None for unknown outcome."""

    def __init__(self, status, message="GitHub API error", *, rejected=False):
        super().__init__(message)
        self.status = status
        # True only for a complete GraphQL error response proving no commit.
        self.rejected = rejected


class Client(Protocol):
    # Reads mirror REST Git endpoints. get_tree is non-recursive.
    def get_ref(self, ref: str) -> dict: ...
    def get_commit(self, sha: str) -> dict: ...
    def get_tree(self, sha: str) -> dict: ...
    def get_blob(self, sha: str) -> dict: ...
    # Returns the GraphQL mutation's data.createCommitOnBranch object. The
    # adapter supplies repositoryNameWithOwner and translates the full ref to
    # branchName; additions are {path, contents} with base64-encoded contents.
    def create_commit_on_branch(self, ref: str, expected_head_oid: str,
                                additions: list, message: str) -> dict: ...


def _sha(value):
    if type(value) is not str or not _SHA.fullmatch(value):
        raise StoreError("Invalid Git SHA")
    return value


def _field(obj, *keys):
    try:
        for key in keys:
            if type(obj) is not dict:
                raise KeyError(key)
            obj = obj[key]
        return obj
    except KeyError as exc:
        raise StoreError("Malformed GitHub response") from exc


def _blob_sha(data):
    return hashlib.sha1(b"blob " + str(len(data)).encode("ascii") + b"\0" + data).hexdigest()


def _encode_state(value):
    try:
        state.validate_state(value)
        raw = (json.dumps(value, sort_keys=True, ensure_ascii=True, separators=(",", ":"),
                          allow_nan=False) + "\n").encode("ascii")
    except (ValueError, TypeError, RecursionError, ScanError) as exc:
        raise StoreError("Invalid state") from exc
    if len(raw) > MAX_STATE:
        raise StoreError("State too large")
    return raw


def _decode_state(raw):
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid constant")))
        state.validate_state(value)
        return value
    except (ValueError, TypeError, RecursionError, UnicodeError, ScanError) as exc:
        raise StoreError("Invalid stored state") from exc


def _validate_closure_intents(intents, stored_state):
    if type(intents) is not dict or type(stored_state) is not dict:
        raise StoreError("Invalid issue closure ledger")
    for ref, intent in intents.items():
        if (type(ref) is not str or ref not in stored_state["issues"]
                or type(intent) is not dict or set(intent) != {"commit", "run"}
                or type(intent["run"]) is not int or intent["run"] <= 0
                or len(str(intent["run"])) > 20):
            raise StoreError("Invalid issue closure intent")
        _sha(intent["commit"])
    return intents


def _sbom_path(identity, allowlist):
    if type(identity) is not dict or set(identity) != {"registry", "repository", "manifest-digest", "platform"}:
        raise StoreError("Invalid scan identity")
    if any(type(value) is not str for value in identity.values()):
        raise StoreError("Invalid scan identity")
    try:
        return catalog.sbom_path(identity["registry"], identity["repository"],
                                 identity["manifest-digest"], identity["platform"], allowlist)
    except (ScanError, TypeError, ValueError, KeyError) as exc:
        raise StoreError("Invalid catalog identity") from exc


@dataclass(frozen=True)
class Snapshot:
    commit: str
    state: dict | None
    sbom: bytes | None = None


class GitStore:
    def __init__(self, client: Client):
        self.client = client

    def _head(self):
        obj = self.client.get_ref(REF)
        if _field(obj, "ref") != REF:
            raise StoreError("Unexpected ref")
        return _sha(_field(obj, "object", "sha"))

    def _root(self, commit):
        commit = _sha(commit)
        obj = self.client.get_commit(commit)
        if _sha(_field(obj, "sha")) != commit:
            raise StoreError("Unexpected commit")
        return _sha(_field(obj, "tree", "sha"))

    def _entry(self, root, path, *, directory=False):
        parts = path.split("/")
        current = root
        for index, part in enumerate(parts):
            obj = self.client.get_tree(current)
            if _sha(_field(obj, "sha")) != current or _field(obj, "truncated") is not False:
                raise StoreError("Invalid or truncated tree")
            entries = _field(obj, "tree")
            if type(entries) is not list or len(entries) > MAX_TREE_ENTRIES:
                raise StoreError("Invalid tree entries")
            matches = []
            names = set()
            for entry in entries:
                name = _field(entry, "path")
                if (type(name) is not str or not name or "/" in name or name in (".", "..")
                        or "\0" in name or name in names):
                    raise StoreError("Invalid tree entry name")
                names.add(name)
                if name == part:
                    matches.append(entry)
            if not matches:
                return None
            entry = matches[0]
            current = _sha(_field(entry, "sha"))
            if index < len(parts) - 1:
                if (_field(entry, "mode"), _field(entry, "type")) != ("040000", "tree"):
                    raise StoreError("Non-directory in target path")
            elif (_field(entry, "mode"), _field(entry, "type")) != (
                    ("040000", "tree") if directory else ("100644", "blob")):
                raise StoreError("Target has an unexpected file type")
        return current

    def _read_blob(self, sha, limit):
        obj = self.client.get_blob(sha)
        if _sha(_field(obj, "sha")) != sha or _field(obj, "encoding") != "base64":
            raise StoreError("Invalid blob response")
        encoded = _field(obj, "content")
        size = _field(obj, "size")
        if (type(size) is not int or size < 0 or size > limit or type(encoded) is not str
                or len(encoded) > ((limit + 2) // 3) * 4 + 2 * ((limit + 2) // 3)):
            raise StoreError("Invalid blob size")
        try:
            raw = base64.b64decode(encoded.replace("\n", ""), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise StoreError("Invalid blob encoding") from exc
        if len(raw) != size or _blob_sha(raw) != sha:
            raise StoreError("Blob content mismatch")
        return raw

    def _read_at(self, commit, *, allow_missing=False, identity=None, allowlist=None):
        root = self._root(commit)
        state_sha = self._entry(root, STATE_PATH)
        if state_sha is None and not allow_missing:
            raise StoreError("State missing; explicit initialization required")
        format_sha = self._entry(root, consumer.FORMAT_PATH)
        if state_sha is None:
            if format_sha is not None or self._entry(root, "catalog/v1", directory=True) is not None:
                raise StoreError("Existing catalog v1 data requires explicit migration")
        elif format_sha is None or self._read_blob(format_sha, len(consumer.FORMAT_CONTENT)) != consumer.FORMAT_CONTENT:
            raise StoreError("Missing or invalid catalog v1 format marker")
        current = None if state_sha is None else _decode_state(self._read_blob(state_sha, MAX_STATE))
        sbom = None
        if identity is not None:
            path = _sbom_path(identity, allowlist)
            sha = self._entry(root, path)
            if sha is not None:
                sbom = self._read_blob(sha, MAX_SBOM)
            tasks = [task for task in current["scans"].values() if task["identity"] == identity] if current else []
            if tasks:
                try:
                    record_path, _ = consumer.paths(identity)
                    record_sha = self._entry(root, record_path)
                    if record_sha is None:
                        raise StoreError("Public scan record missing")
                    record = consumer.parse_record(self._read_blob(record_sha, consumer.MAX_RECORD), identity)
                    if record["status"] != tasks[0]["status"]:
                        raise StoreError("Public scan record differs from state")
                    if record["status"] == "succeeded":
                        consumer.verify_sbom(record, sbom)
                except ScanError as exc:
                    raise StoreError("Invalid public scan record or SBOM") from exc
        return Snapshot(commit, current, sbom)

    def read(self, *, allow_missing=False, identity=None, allowlist=None):
        """Read one immutable commit. Missing state is accepted only explicitly."""
        if type(allow_missing) is not bool:
            raise StoreError("Invalid initialization option")
        try:
            return self._read_at(self._head(), allow_missing=allow_missing,
                                 identity=identity, allowlist=allowlist)
        except APIError as exc:
            raise StoreError("Unable to read data branch") from exc

    def read_closure_intents(self, commit, stored_state):
        """Read the optional closure ledger from the same immutable commit."""
        try:
            root = self._root(commit)
            sha = self._entry(root, CLOSURE_PATH)
            if sha is None:
                return {}
            raw = self._read_blob(sha, MAX_CLOSURES)
            value = json.loads(raw.decode("utf-8"), object_pairs_hook=no_duplicate_keys,
                               parse_constant=lambda _: (_ for _ in ()).throw(ValueError("Invalid constant")))
            if (type(value) is not dict or set(value) != {"version", "issues"}
                    or type(value["version"]) is not int or value["version"] != 1
                    or type(value["issues"]) is not dict):
                raise StoreError("Invalid issue closure ledger")
            return _validate_closure_intents(value["issues"], stored_state)
        except (APIError, ScanError, UnicodeError, ValueError, TypeError, RecursionError) as exc:
            raise StoreError("Unable to read issue closure ledger") from exc

    def write(self, expected_commit, new_state, *, sbom_identity=None, sbom=None,
              dtrack_identity=None, dtrack_sbom=None, allowlist=None, initialize=False, closure_intents=None):
        """Commit trusted state and optional opaque SBOM together, or raise Conflict.

        On uncertain transport failure reread the branch to determine the outcome;
        do not blindly retry. No state transition or SBOM provenance is inferred.
        """
        expected_commit = _sha(expected_commit)
        if type(initialize) is not bool:
            raise StoreError("Invalid initialization option")
        raw_state = _encode_state(new_state)
        if (sbom_identity is None) != (sbom is None):
            raise StoreError("SBOM and identity must be supplied together")
        if (dtrack_identity is None) != (dtrack_sbom is None):
            raise StoreError("DTrack SBOM and identity must be supplied together")
        path = None
        if sbom is not None:
            if type(sbom) is not bytes or not 0 < len(sbom) <= MAX_SBOM:
                raise StoreError("SBOM must be nonempty bytes and not exceed 32 MiB")
            path = _sbom_path(sbom_identity, allowlist)
        try:
            base = self._read_at(expected_commit, allow_missing=initialize)
            if initialize and base.state is not None:
                raise StoreError("State already initialized")
            root = self._root(expected_commit)
            if path is not None:
                self._entry(root, path)
            additions = [{"path": STATE_PATH,
                          "contents": base64.b64encode(raw_state).decode("ascii")}]
            if initialize:
                additions.append({"path": consumer.FORMAT_PATH,
                                  "contents": base64.b64encode(consumer.FORMAT_CONTENT).decode("ascii")})
            previous = base.state["scans"] if base.state else {}
            if closure_intents is not None:
                if base.state is None:
                    raise StoreError("Closure ledger requires initialized state")
                _validate_closure_intents(closure_intents, new_state)
                previous_intents = self.read_closure_intents(expected_commit, base.state)
                if any(closure_intents.get(ref) != intent for ref, intent in previous_intents.items()):
                    raise StoreError("Issue closure intents are immutable")
                encoded = (json.dumps({"version": 1, "issues": closure_intents}, sort_keys=True,
                                      ensure_ascii=True, separators=(",", ":"), allow_nan=False)
                           + "\n").encode("ascii")
                if len(encoded) > MAX_CLOSURES:
                    raise StoreError("Issue closure ledger too large")
                additions.append({"path": CLOSURE_PATH, "contents": base64.b64encode(encoded).decode("ascii")})
            if previous.keys() - new_state["scans"].keys():
                raise StoreError("Removing scans requires an explicit migration")
            matched_sbom = False
            for key, task in new_state["scans"].items():
                old = previous.get(key)
                is_sbom = sbom_identity == task["identity"] and sbom is not None
                if is_sbom:
                    matched_sbom = True
                    if task["status"] != "succeeded":
                        raise StoreError("SBOM requires a successful scan")
                if old is not None and old["status"] == task["status"] and not is_sbom:
                    continue
                try:
                    record_path, _ = consumer.paths(task["identity"])
                    raw_record = consumer.encode_record(task["identity"], task["status"], sbom if is_sbom else None)
                except (ScanError, TypeError, KeyError) as exc:
                    raise StoreError("Unable to create public scan record") from exc
                if is_sbom:
                    evidence = task.get("publication", {})
                    declared = evidence.get("sbom_digest")
                    digest = "sha256:" + hashlib.sha256(sbom).hexdigest()
                    if declared is not None and declared != digest:
                        raise StoreError("Publication digest does not match SBOM")
                self._entry(root, record_path)
                additions.append({"path": record_path, "contents": base64.b64encode(raw_record).decode("ascii")})
            if sbom is not None and not matched_sbom:
                raise StoreError("SBOM has no matching successful scan")
            if path is not None:
                additions.append({"path": path,
                                  "contents": base64.b64encode(sbom).decode("ascii")})
            if dtrack_sbom is not None:
                try:
                    dtrack_record_path, dtrack_path = consumer.dtrack_paths(dtrack_identity)
                    raw_dtrack_record = consumer.encode_dtrack_record(dtrack_identity, dtrack_sbom)
                except (ScanError, TypeError, KeyError) as exc:
                    raise StoreError("Unable to create public DTrack record") from exc
                if not any(task["identity"] == dtrack_identity and task["status"] == "succeeded"
                           for task in new_state["scans"].values()):
                    raise StoreError("DTrack SBOM requires a successful matching scan")
                for dtrack_addition_path, content in (
                        (dtrack_record_path, raw_dtrack_record), (dtrack_path, dtrack_sbom)):
                    self._entry(root, dtrack_addition_path)
                    additions.append({"path": dtrack_addition_path,
                                      "contents": base64.b64encode(content).decode("ascii")})
            try:
                result = self.client.create_commit_on_branch(
                    REF, expected_commit, additions, "Update catalog data")
            except APIError as exc:
                if exc.rejected is True:
                    try:
                        if self._head() != expected_commit:
                            raise Conflict("Data branch changed; reread and replan") from exc
                    except APIError:
                        pass
                raise StoreError("Mutation failed or outcome unknown; reread branch") from exc
            commit = _sha(_field(result, "commit", "oid"))
            # A malformed success response is an unknown outcome, not a retry.
            created = self.client.get_commit(commit)
            parents = _field(created, "parents")
            if (type(parents) is not list or len(parents) != 1
                    or _sha(_field(parents[0], "sha")) != expected_commit):
                raise StoreError("Unexpected commit parent; reread branch")
            new_root = self._root(commit)
            if self._entry(new_root, STATE_PATH) != _blob_sha(raw_state):
                raise StoreError("Unexpected committed state; reread branch")
            for entry in additions[1:]:
                content = base64.b64decode(entry["contents"], validate=True)
                if self._entry(new_root, entry["path"]) != _blob_sha(content):
                    raise StoreError("Unexpected committed catalog file; reread branch")
            return Snapshot(commit, json.loads(raw_state), sbom)
        except APIError as exc:
            raise StoreError("GitHub data operation failed") from exc

    def commit_scan_unchecked(self, expected_commit, token, now, sbom, allowlist, *, publication=None,
                              dtrack_sbom=None):
        """Commit a fenced scan and state atomically; does not validate provenance or SBOM.

        This is not a safe publisher on its own. Lease expiry permits a
        recovery to race; it does not revoke a claim until recovery commits.
        """
        try:
            base = self._read_at(_sha(expected_commit))
            completed = state.succeed_with_cas_fence(base.state, token, now, publication=publication)
            identity = base.state["scans"][token[1]]["identity"]
        except APIError as exc:
            raise StoreError("Unable to read observed commit") from exc
        except (state.StateError, KeyError, TypeError, IndexError) as exc:
            raise StoreError("Invalid or stale scan fence") from exc
        return self.write(expected_commit, completed, sbom_identity=identity, sbom=sbom,
                          dtrack_identity=identity if dtrack_sbom is not None else None,
                          dtrack_sbom=dtrack_sbom,
                          allowlist=allowlist)

    def write_dtrack_variant(self, expected_commit, identity, full_sbom, dtrack_sbom, allowlist):
        """Publish one projection and its descriptor without changing full catalog data."""
        try:
            base = self._read_at(_sha(expected_commit), identity=identity, allowlist=allowlist)
            if base.state is None or base.sbom != full_sbom:
                raise StoreError("Full SBOM changed since projection")
            tasks = [task for task in base.state["scans"].values() if task["identity"] == identity]
            if not tasks or tasks[0]["status"] != "succeeded":
                raise StoreError("DTrack projection requires a successful full SBOM")
            record_path, sbom_path = consumer.dtrack_paths(identity)
            root = self._root(expected_commit)
            record_sha, sbom_sha = self._entry(root, record_path), self._entry(root, sbom_path)
            if record_sha is not None or sbom_sha is not None:
                if record_sha is None or sbom_sha is None:
                    raise StoreError("Incomplete existing DTrack publication")
                record = consumer.parse_dtrack_record(
                    self._read_blob(record_sha, consumer.MAX_RECORD), identity)
                existing_sbom = self._read_blob(sbom_sha, MAX_SBOM)
                consumer.verify_dtrack_sbom(record, existing_sbom)
                if existing_sbom != dtrack_sbom:
                    raise StoreError("Existing DTrack projection differs from source projection")
                return Snapshot(expected_commit, base.state, base.sbom)
        except ScanError as exc:
            raise StoreError("Invalid source or DTrack catalog entry") from exc
        try:
            return self.write(expected_commit, base.state, dtrack_identity=identity,
                              dtrack_sbom=dtrack_sbom, allowlist=allowlist)
        except StoreError as original:
            try:
                current = self.read(identity=identity, allowlist=allowlist)
                record_sha, sbom_sha = self._entry(self._root(current.commit), record_path), \
                    self._entry(self._root(current.commit), sbom_path)
                if record_sha is not None and sbom_sha is not None:
                    record = consumer.parse_dtrack_record(
                        self._read_blob(record_sha, consumer.MAX_RECORD), identity)
                    existing_sbom = self._read_blob(sbom_sha, MAX_SBOM)
                    consumer.verify_dtrack_sbom(record, existing_sbom)
                    if existing_sbom == dtrack_sbom and current.sbom == full_sbom:
                        return current
            except (APIError, ScanError, StoreError):
                pass
            raise original

    def claim(self, expected_commit, kind, key, now, lease_seconds, claim_id, *, github_run_id=None):
        """Return a usable claim only after the claim's CAS commit succeeds."""
        try:
            base = self._read_at(_sha(expected_commit))
            updated, token = state.claim(base.state, kind, key, now, lease_seconds, claim_id,
                                         github_run_id=github_run_id)
        except APIError as exc:
            raise StoreError("Unable to read observed commit") from exc
        except state.StateError as exc:
            raise StoreError("Unable to claim task") from exc
        return self.write(expected_commit, updated), token

    def commit_index_unchecked(self, expected_commit, token, now, arm_digest):
        """Commit a fenced index result; does not verify its provenance or membership."""
        try:
            base = self._read_at(_sha(expected_commit))
            updated = state.resolve_index_with_cas_fence(base.state, token, now, arm_digest)
        except APIError as exc:
            raise StoreError("Unable to read observed commit") from exc
        except state.StateError as exc:
            raise StoreError("Invalid or stale index fence") from exc
        return self.write(expected_commit, updated)

    def recover(self, expected_commit, kind, key, now):
        """Persist the revocation of an expired claim before retrying it."""
        try:
            base = self._read_at(_sha(expected_commit))
            updated = state.recover(base.state, kind, key, now)
        except APIError as exc:
            raise StoreError("Unable to read observed commit") from exc
        except state.StateError as exc:
            raise StoreError("Unable to recover task") from exc
        return self.write(expected_commit, updated)

    def fail(self, expected_commit, token, now):
        """Persist a current claim's failure and retry schedule."""
        try:
            base = self._read_at(_sha(expected_commit))
            updated = state.fail(base.state, token, now)
        except APIError as exc:
            raise StoreError("Unable to read observed commit") from exc
        except state.StateError as exc:
            raise StoreError("Unable to fail task") from exc
        return self.write(expected_commit, updated)

    def restart(self, expected_commit, kind, key, now):
        """Persist an explicit restart of a terminally failed task."""
        try:
            base = self._read_at(_sha(expected_commit))
            updated = state.restart(base.state, kind, key, now)
        except APIError as exc:
            raise StoreError("Unable to read observed commit") from exc
        except state.StateError as exc:
            raise StoreError("Unable to restart task") from exc
        return self.write(expected_commit, updated)
