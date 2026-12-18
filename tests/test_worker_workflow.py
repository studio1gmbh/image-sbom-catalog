import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


WORKFLOW = (Path(__file__).resolve().parents[1] / ".github/workflows/image-scan.yml").read_text()
BACKFILL_WORKFLOW = (
    Path(__file__).resolve().parents[1] / ".github/workflows/backfill-dtrack-sboms.yml"
).read_text()
JOBS = {
    match.group(1): match.group(2)
    for match in re.finditer(r"^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)", WORKFLOW, re.M | re.S)
}


def condition(job, event, needs, cancelled=False):
    match = re.search(r"^    if: \$\{\{ (.+) \}\}$", JOBS[job], re.M)
    if not match:
        raise AssertionError(f"{job} has no explicit job condition")
    expression = match.group(1)
    if job not in ("request", "restart-request"):
        # A status function is necessary to override GitHub's implicit success().
        if not re.search(r"\b(?:always|cancelled|success|failure)\(\)", expression):
            raise AssertionError(f"{job} inherits implicit success()")
    expression = re.sub(
        r"needs\.([\w-]+)\.(result|outputs\.[\w-]+)",
        lambda m: repr(needs.get(m.group(1), {}).get(m.group(2), "")),
        expression,
    )
    expression = expression.replace("github.event_name", repr(event))
    expression = expression.replace("!cancelled()", str(not cancelled)).replace("always()", "True")
    expression = expression.replace("&&", " and ").replace("||", " or ")
    if re.search(r"[^a-zA-Z0-9_' .!=()\-]", expression):
        raise AssertionError("Unexpected expression syntax: " + expression)
    return bool(eval(expression, {"__builtins__": {}}, {}))


def need(result="success", **outputs):
    return {"result": result, **{"outputs." + key: value for key, value in outputs.items()}}


class WorkerWorkflowTests(unittest.TestCase):
    def test_manual_drain_uses_verified_dispatch_and_serialized_claim_job(self):
        self.assertIn("options: [drain, scans, indexes]", WORKFLOW)
        self.assertIn("default: drain", WORKFLOW)
        self.assertIn("run: python3 -m scanner.pipeline restart-request", JOBS["restart-request"])
        self.assertIn("RESTART_KIND: ${{ needs.restart-request.outputs.kind }}", JOBS["dispatch"])
        self.assertIn("RESTART_KEY: ${{ needs.restart-request.outputs.key }}", JOBS["dispatch"])
        self.assertIn("environment: catalog-publisher", JOBS["dispatch"])
        self.assertIn("environment: catalog-publisher", JOBS["publish"])
        needs = {"restart-request": need("success"), "preflight": need()}
        self.assertTrue(condition("dispatch", "workflow_dispatch", needs))
        needs["restart-request"] = need("failure")
        self.assertFalse(condition("dispatch", "workflow_dispatch", needs))

    def test_catalog_writers_share_bounded_queue_without_serializing_scans(self):
        writers = ("dispatch", "publish", "commit-index", "record-failure", "reserve-issue")
        groups = set()
        for job in writers:
            with self.subTest(job=job):
                match = re.search(
                    r"^    concurrency:\n      group: (.+)\n      queue: max$",
                    JOBS[job],
                    re.M,
                )
                self.assertIsNotNone(match)
                groups.add(match.group(1))
                self.assertNotIn("cancel-in-progress:", JOBS[job])
        self.assertEqual(groups, {"image-sbom-catalog-data-writers-${{ github.repository }}"})
        for job in ("primary", "index", "handoff-validate"):
            with self.subTest(job=job):
                self.assertIsNone(re.search(r"^    concurrency:", JOBS[job], re.M))

    def test_issue_closure_permissions_are_separated(self):
        reserve = JOBS["reserve-issue"]
        closer = JOBS["close-issues"]
        self.assertIn("permission-contents: write", reserve)
        self.assertNotIn("issues: write", reserve)
        self.assertIn("issues: write", closer)
        self.assertIn("contents: read", closer)
        self.assertNotIn("PUBLISHER_TOKEN", closer)
        self.assertNotIn("secrets.", closer)
        self.assertIn("needs.reserve-issue.result", closer)
        needs = {"preflight": need(), "dispatch": need(), "reserve-issue": need("failure")}
        self.assertTrue(condition("reserve-issue", "schedule", needs))
        self.assertTrue(condition("close-issues", "schedule", needs))
        self.assertFalse(condition("close-issues", "schedule", needs, cancelled=True))
        needs["preflight"] = need("failure")
        self.assertFalse(condition("reserve-issue", "schedule", needs))
        self.assertFalse(condition("close-issues", "schedule", needs))

    def test_issue_schedule_and_dispatch_run_both_task_branches(self):
        for event in ("issues", "schedule", "workflow_dispatch"):
            for kind in ("scans", "indexes"):
                with self.subTest(event=event, kind=kind):
                    needs = {
                        "request": need("success" if event == "issues" else "skipped"),
                        "restart-request": need("success" if event == "workflow_dispatch" else "skipped"),
                    }
                    self.assertTrue(condition("preflight", event, needs))
                    needs["preflight"] = need()
                    self.assertTrue(condition("dispatch", event, needs))
                    needs["dispatch"] = need(ready="true", kind=kind)
                    self.assertEqual(condition("primary", event, needs), kind == "scans")
                    self.assertEqual(condition("index", event, needs), kind == "indexes")
                    needs["primary"] = need("success" if kind == "scans" else "skipped", artifact_id="42")
                    needs["index"] = need("success" if kind == "indexes" else "skipped")
                    self.assertEqual(condition("handoff-validate", event, needs), kind == "scans")
                    needs["handoff-validate"] = need("success" if kind == "scans" else "skipped",
                                                     artifact_id="43", upload_sha256="hash",
                                                     sbom_size="1", sbom_sha256="hash",
                                                     dtrack_artifact_id="44", dtrack_upload_sha256="hash",
                                                     dtrack_size="1", dtrack_sha256="hash")
                    self.assertEqual(condition("publish", event, needs), kind == "scans")
                    self.assertEqual(condition("commit-index", event, needs), kind == "indexes")
                    self.assertFalse(condition("record-failure", event, needs))

    def test_failed_inputs_and_no_work_never_enter_worker_or_write_paths(self):
        for event, failed in (("issues", "request"), ("workflow_dispatch", "restart-request")):
            needs = {failed: need("failure")}
            self.assertFalse(condition("preflight", event, needs))
            needs["preflight"] = need("skipped")
            self.assertFalse(condition("dispatch", event, needs))
        for dispatch in (need("failure", ready="true", kind="scans"),
                         need(ready="false", kind="scans"), need(ready="true", kind="unknown")):
            needs = {"dispatch": dispatch, "primary": need(artifact_id="42"), "index": need(),
                     "handoff-validate": need(artifact_id="43", upload_sha256="h",
                                              sbom_size="1", sbom_sha256="h",
                                              dtrack_artifact_id="44", dtrack_upload_sha256="h",
                                              dtrack_size="1", dtrack_sha256="h")}
            for job in ("primary", "handoff-validate", "publish", "index", "commit-index", "record-failure"):
                with self.subTest(job=job, dispatch=dispatch):
                    self.assertFalse(condition(job, "schedule", needs))

    def test_failure_and_cancellation_guards(self):
        for kind, stages in (("scans", ("primary", "handoff-validate", "publish")),
                             ("indexes", ("index", "commit-index"))):
            for stage in stages:
                needs = {"dispatch": need(ready="true", kind=kind), stage: need("failure")}
                with self.subTest(kind=kind, stage=stage):
                    self.assertTrue(condition("record-failure", "schedule", needs))
                    self.assertFalse(condition("record-failure", "schedule", needs, cancelled=True))
            needs = {"dispatch": need(ready="true", kind=kind), stages[0]: need("cancelled")}
            self.assertFalse(condition("record-failure", "schedule", needs))
        needs = {"request": need(), "preflight": need(), "dispatch": need(ready="true", kind="scans"),
                 "primary": need(artifact_id="42"),
                 "handoff-validate": need(artifact_id="43", upload_sha256="h", sbom_size="1", sbom_sha256="h",
                                          dtrack_artifact_id="44", dtrack_upload_sha256="h",
                                          dtrack_size="1", dtrack_sha256="h"),
                 "index": need()}
        for job in ("preflight", "dispatch", "primary", "handoff-validate", "publish", "index", "commit-index"):
            self.assertFalse(condition(job, "issues", needs, cancelled=True), job)
        needs["primary"] = need("failure", artifact_id="42")
        self.assertFalse(condition("handoff-validate", "issues", needs))
        self.assertFalse(condition("publish", "issues", needs))
        needs["primary"] = need(artifact_id="42")
        needs["handoff-validate"]["result"] = "failure"
        self.assertFalse(condition("publish", "issues", needs))
        needs["handoff-validate"]["result"] = "success"
        needs["index"] = need("failure")
        self.assertFalse(condition("record-failure", "issues", needs))
        needs["dispatch"] = need(ready="true", kind="indexes")
        needs["index"] = need("failure")
        self.assertFalse(condition("commit-index", "schedule", needs))

    def test_missing_artifact_outputs_fail_closed(self):
        needs = {"dispatch": need(ready="true", kind="scans"), "primary": need(artifact_id="42"),
                 "handoff-validate": need(artifact_id="43", upload_sha256="h",
                                          sbom_size="1", sbom_sha256="h",
                                          dtrack_artifact_id="44", dtrack_upload_sha256="h",
                                          dtrack_size="1", dtrack_sha256="h")}
        needs["primary"]["outputs.artifact_id"] = ""
        self.assertFalse(condition("handoff-validate", "issues", needs))
        self.assertFalse(condition("publish", "issues", needs))
        needs["primary"]["outputs.artifact_id"] = "42"
        for name in ("artifact_id", "upload_sha256", "sbom_size", "sbom_sha256",
                     "dtrack_artifact_id", "dtrack_upload_sha256", "dtrack_size", "dtrack_sha256"):
            original = needs["handoff-validate"]["outputs." + name]
            needs["handoff-validate"]["outputs." + name] = ""
            self.assertFalse(condition("publish", "issues", needs), name)
            needs["handoff-validate"]["outputs." + name] = original

    def test_scan_handoff_projects_the_validated_sbom_and_publishes_both_artifacts(self):
        validator = JOBS["handoff-validate"]
        publisher = JOBS["publish"]
        self.assertIn("uses: ./.github/actions/project-dtrack-sbom", validator)
        self.assertIn("sbom-path: ${{ runner.temp }}/validated-sbom/sbom.cdx.json", validator)
        self.assertIn("id: upload-dtrack", validator)
        self.assertIn("artifact-ids: ${{ needs.handoff-validate.outputs.dtrack_artifact_id }}", publisher)
        self.assertIn("DTRACK_SHA256: ${{ needs.handoff-validate.outputs.dtrack_sha256 }}", publisher)

    def test_manual_backfill_only_projects_existing_catalog_sboms(self):
        self.assertIn("workflow_dispatch:", BACKFILL_WORKFLOW)
        self.assertIn("environment: catalog-publisher", BACKFILL_WORKFLOW)
        self.assertIn("python3 -m scanner.dtrack_backfill", BACKFILL_WORKFLOW)
        self.assertNotIn("scanner.pipeline", BACKFILL_WORKFLOW)
        self.assertNotIn("scanner.scan", BACKFILL_WORKFLOW)
        self.assertNotIn("workflow_run:", BACKFILL_WORKFLOW)

    def test_result_script_fails_closed_even_when_no_task_is_ready(self):
        script = JOBS["result"].split("      - run: |\n", 1)[1]
        script = "\n".join(line[10:] for line in script.splitlines() if line.startswith("          "))
        base = {"PREFLIGHT_RESULT": "success", "DISPATCH_RESULT": "success", "READY": "false",
                "TASK_KIND": "", "PUBLISH_RESULT": "skipped", "INDEX_COMMIT_RESULT": "skipped",
                "RESERVE_RESULT": "success", "CLOSE_RESULT": "success"}
        cases = [
            ({}, True),
            ({"PREFLIGHT_RESULT": "failure"}, False),
            ({"DISPATCH_RESULT": "failure"}, False),
            ({"RESERVE_RESULT": "failure"}, False),
            ({"CLOSE_RESULT": "failure"}, False),
            ({"READY": ""}, False),
            ({"READY": "unexpected", "TASK_KIND": "scans", "PUBLISH_RESULT": "success"}, False),
            ({"READY": "true", "TASK_KIND": "scans", "PUBLISH_RESULT": "success"}, True),
            ({"READY": "true", "TASK_KIND": "indexes", "INDEX_COMMIT_RESULT": "success"}, True),
            ({"READY": "true", "TASK_KIND": "scans", "PUBLISH_RESULT": "skipped"}, False),
        ]
        with tempfile.TemporaryDirectory() as directory:
            for changes, expected in cases:
                env = dict(os.environ, **base, GITHUB_STEP_SUMMARY=directory + "/summary")
                env.update(changes)
                result = subprocess.run(["bash", "-e", "-c", script], env=env, capture_output=True)
                with self.subTest(changes=changes):
                    self.assertEqual(result.returncode == 0, expected)


if __name__ == "__main__":
    unittest.main()
