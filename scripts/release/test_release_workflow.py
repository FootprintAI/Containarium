"""Structure checks on release.yml's bundle and signing jobs (#3118).

v0.119.0 stayed unsigned for 46 minutes because sign-release waited on a
build-bundle job whose apt download had stalled, with no job timeout. The
binary and SHA256SUMS.txt are now signed by a job that does not wait on the
bundle; the bundle is signed by its own job; the full-inventory check runs
once both are done; and every one of these jobs has a timeout.
"""
from pathlib import Path
import unittest

import yaml

WORKFLOW = Path(__file__).resolve().parents[2] / ".github" / "workflows" / "release.yml"


def needs(job):
    n = job.get("needs", [])
    return [n] if isinstance(n, str) else list(n)


def run_text(job):
    return "\n".join(step.get("run", "") for step in job.get("steps", []))


class ReleaseWorkflowTest(unittest.TestCase):

    BUILD_JOBS = ("build-core", "build-extras", "build-toolchains")

    def test_managed_toolchain_release_contains_inventory_and_scans(self):
        job = self.jobs["build-toolchains"]
        text = run_text(job)
        self.assertIn("scripts/toolchains/package.sh", text)
        self.assertIn("amd64 arm64", text)
        scans = [s for name in self.BUILD_JOBS for s in self.jobs[name]["steps"]
                 if s.get("uses", "").startswith("aquasecurity/trivy-action")]
        self.assertEqual({s["with"]["scan-ref"] for s in scans}, {"dist/toolchains-amd64", "dist/toolchains-arm64", "${{ runner.temp }}/caddy-scan"})
        for scan in scans:
            self.assertEqual(scan["with"]["scan-type"], "rootfs")
            self.assertEqual(scan["with"]["exit-code"], "1")
        self.assertIn("scripts/toolchains/validate_scan.py", text)
        uploads = "\n".join(str(s.get("with", {}).get("files", "")) for s in self.jobs["build-and-release"]["steps"])
        for arch in ("amd64", "arm64"):
            for suffix in ("tar.gz", "manifest.json", "spdx.json"):
                self.assertIn(f"bin/toolchains-linux-{arch}.{suffix}", uploads)

    def test_build_jobs_cannot_publish(self):
        # The build jobs run the compilers and the downloads. They get the
        # workflow's read-only token and no OIDC token, and nothing in them
        # is allowed to fail quietly.
        self.assertEqual(self.workflow["permissions"], {"contents": "read"})
        for name in ("preflight",) + self.BUILD_JOBS:
            with self.subTest(job=name):
                job = self.jobs[name]
                self.assertNotIn("permissions", job)
                self.assertNotIn("continue-on-error", job)
                self.assertNotIn("if", job)
                for step in job["steps"]:
                    self.assertNotIn("continue-on-error", step)
                    self.assertFalse(step.get("uses", "").startswith("softprops/action-gh-release"))

    def test_publish_waits_for_every_build_job(self):
        job = self.jobs["build-and-release"]
        self.assertEqual(set(needs(job)), {"preflight"} | set(self.BUILD_JOBS))
        self.assertNotIn("if", job)
        for name in self.BUILD_JOBS:
            with self.subTest(job=name):
                self.assertEqual(needs(self.jobs[name]), ["preflight"])

    def test_every_published_file_is_handed_over_by_exactly_one_build_job(self):
        handed = []
        for name in self.BUILD_JOBS:
            for step in self.jobs[name]["steps"]:
                w = step.get("with", {})
                if step.get("uses", "").startswith("actions/upload-artifact") and str(w.get("name", "")).startswith("release-files-"):
                    self.assertEqual(w.get("if-no-files-found"), "error")
                    handed += [line.strip() for line in w["path"].splitlines() if line.strip()]
        self.assertEqual(len(handed), len(set(handed)))
        release = next(s for s in self.jobs["build-and-release"]["steps"] if s.get("name") == "Create GitHub Release")
        published = {f.strip() for f in release["with"]["files"].splitlines() if f.strip().startswith("bin/")}
        parts = {f for f in handed if f.startswith("bin/SHA256SUMS.")}
        self.assertEqual(parts, {"bin/SHA256SUMS.core.txt", "bin/SHA256SUMS.extras.txt", "bin/SHA256SUMS.toolchains.txt"})
        self.assertEqual(set(handed) - parts, published - {"bin/SHA256SUMS.txt"})

    def test_checksum_file_is_assembled_then_verified_before_the_release(self):
        names = [s.get("name", "") for s in self.jobs["build-and-release"]["steps"]]
        order = [names.index(n) for n in ("Assemble SHA256SUMS.txt in its fixed order", "Verify SHA256SUMS.txt before publishing (#2702)", "Create GitHub Release")]
        self.assertEqual(order, sorted(order))
        text = run_text(self.jobs["build-and-release"])
        self.assertIn("sha256sum -c SHA256SUMS.txt", text)
        # The publish job only orders the lines the build jobs computed.
        self.assertNotIn("shasum -a 256", text)

    def test_bundle_is_uploaded_only_after_the_publish_job_succeeded(self):
        job = self.jobs["build-bundle"]
        self.assertEqual(needs(job), ["preflight"])
        names = [s.get("name", "") for s in job["steps"]]
        # It takes build-core's binaries only after build-core handed them over.
        handoff = "Hand the bundle's binaries to build-bundle"
        self.assertIn(handoff, [s.get("name", "") for s in self.jobs["build-core"]["steps"]])
        got = names.index("Wait for build-core's binaries")
        self.assertEqual(names[got + 1], "Fetch the released binaries")
        self.assertLess(got, names.index("Assemble bundle tarball"))
        self.assertNotIn("continue-on-error", job["steps"][got])
        self.assertNotIn("if", job["steps"][got])
        self.assertIn('select(.name == "build-core")', job["steps"][got]["run"])
        self.assertIn(handoff.replace("'", "\\u0027"), job["steps"][got]["run"])
        wait, upload = names.index("Wait for the publish job"), names.index("Upload bundle to release")
        self.assertEqual(wait + 1, upload)
        step = job["steps"][wait]
        self.assertEqual(step["if"], job["steps"][upload]["if"])
        self.assertNotIn("continue-on-error", step)
        self.assertIn('select(.name == "build-and-release")', step["run"])
        self.assertIn('"completed success")', step["run"])

    @classmethod
    def setUpClass(cls):
        cls.workflow = yaml.safe_load(WORKFLOW.read_text())
        cls.jobs = cls.workflow["jobs"]

    def closure(self, name):
        seen, todo = set(), needs(self.jobs[name])
        while todo:
            n = todo.pop()
            if n not in seen:
                seen.add(n)
                todo.extend(needs(self.jobs[n]))
        return seen

    def test_build_bundle_times_out_in_30_minutes(self):
        self.assertEqual(self.jobs["build-bundle"].get("timeout-minutes"), 30)

    def test_signing_jobs_are_bounded(self):
        for name in ("sign-release", "sign-bundle", "verify-release"):
            with self.subTest(job=name):
                t = self.jobs[name].get("timeout-minutes")
                self.assertIsInstance(t, int)
                self.assertLessEqual(t, 30)

    def test_binary_signing_does_not_wait_on_the_bundle(self):
        self.assertNotIn("build-bundle", self.closure("sign-release"))
        self.assertNotIn("sign-bundle", self.closure("sign-release"))
        # SHA256SUMS.txt is final only after helm-chart appends the chart.
        self.assertTrue({"build-and-release", "helm-chart"} <= set(needs(self.jobs["sign-release"])))

    def test_binary_signing_leaves_the_bundle_to_its_own_job(self):
        # The bundle may land on the Release while sign-release runs; it must
        # not be signed twice by two jobs racing to upload the same file.
        text = run_text(self.jobs["sign-release"])
        self.assertIn('select(startswith("containarium-bundle-") | not)', text)
        self.assertRegex(text, r"rm -f [^\n]*release-files/containarium-bundle-\*")
        self.assertNotIn("verify_assets.py", run_text(self.jobs["sign-release"]))

    def test_bundle_signed_after_it_is_built(self):
        job = self.jobs["sign-bundle"]
        self.assertIn("build-bundle", needs(job))
        self.assertIn("sign-assets.sh", run_text(job))
        self.assertIn("containarium-bundle-", run_text(job))

    def test_full_inventory_checked_after_both_signing_jobs(self):
        job = self.jobs["verify-release"]
        self.assertTrue({"sign-release", "sign-bundle"} <= set(needs(job)))
        self.assertIn("verify_assets.py", run_text(job))

    def test_verify_release_is_the_documented_gate(self):
        # docs/RELEASE-PROCESS.md tells operators to gate rollout on
        # verify-release (#3156). It must exist, be unskippable by a failed
        # signing job (no always()/failure() override, no continue-on-error),
        # and the docs must name it.
        job = self.jobs["verify-release"]
        self.assertEqual(self.jobs["verify-release"].get("if"), "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')")
        self.assertTrue({"sign-release", "sign-bundle"} <= set(needs(job)))
        self.assertNotIn("continue-on-error", job)
        for step in job["steps"]:
            self.assertNotIn("continue-on-error", step)
        root = WORKFLOW.parents[2]
        for doc in ("docs/RELEASE-PROCESS.md", "docs/security/VERIFYING-RELEASES.md"):
            with self.subTest(doc=doc):
                self.assertIn("`verify-release`", (root / doc).read_text())
        text = (root / "docs/RELEASE-PROCESS.md").read_text()
        self.assertIn("The release gate is the `verify-release` job", text)

    def test_signing_runs_on_tags_only(self):
        for name in ("sign-release", "sign-bundle", "verify-release"):
            with self.subTest(job=name):
                self.assertEqual(self.jobs[name].get("if"), "github.event_name == 'push' && startsWith(github.ref, 'refs/tags/v')")

    def test_only_signing_jobs_get_an_oidc_token(self):
        for name in ("sign-release", "sign-bundle"):
            with self.subTest(job=name):
                self.assertEqual(self.jobs[name]["permissions"].get("id-token"), "write")
        self.assertNotIn("id-token", self.jobs["verify-release"].get("permissions", {}))


if __name__ == "__main__":
    unittest.main()
