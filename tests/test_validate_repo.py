"""Unit tests for scripts/validate_repo.py (stdlib unittest only)."""

from __future__ import annotations

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import validate_repo  # noqa: E402


def _valid_index() -> dict:
    return {
        "version": 2,
        "product": "sobol-infinity",
        "surface": "mcp",
        "value": {
            "audience": "Advisor and home keepers",
            "outcome": "Hypotheses and INFINITY-XX PRs",
            "why": "Separates proposal from execution",
            "not_for": "Self-merge or foreign repos",
        },
        "verification": {
            "method": "Schema, size, parity, hygiene",
            "criteria": ["Passes validator"],
            "status": "NOT_RUN",
            "evidence": [],
        },
        "capabilities": [
            {
                "name": "check_preflight",
                "intent": "Verify mandate and slot",
                "mutability": "read_only",
                "kind": "validate",
            }
        ],
        "truncated": False,
        "total": 1,
    }


def _valid_contract() -> dict:
    return {
        "contract_version": 2,
        "product": "sobol-infinity",
        "version": "2",
        "product_id": "sobol-infinity",
        "display_name": "Sobol Infinity Keeper seat",
        "provenance": "LIVE",
        "role_id": "infinity_keeper",
        "mode": "mcp",
        "tag": "matryoshka",
        "inherited_from": [{"layer": "framework_base", "ref": "urn:agentx:test"}],
        "active_mechanisms": {"surface": "mcp"},
        "value": {
            "audience": "advisor",
            "outcome": "Evidence-driven proposals",
            "why": "Reproducible checks",
            "not_for": "Self-implementation",
        },
        "scenarios": [
            {
                "id": "S1_preflight",
                "title": "Preflight",
                "status": "supported",
                "summary": "Check mandate and slot.",
                "guidance": {"steps": [{"action": "Check mandate."}]},
            }
        ],
        "capabilities": [
            {
                "name": "check_preflight",
                "intent": "Verify mandate and slot",
                "mutability": "read_only",
                "kind": "validate",
            }
        ],
        "constraints": {
            "roles": ["infinity_keeper"],
            "policies": {"m01": "delegate edits"},
            "limitations": ["No self-merge"],
        },
        "verification": {
            "method": "Validation gate",
            "criteria": ["Zero errors"],
            "status": "NOT_RUN",
            "evidence": [],
        },
        "feedback": {
            "enabled": True,
            "tool_name": "agentx_report_feedback",
            "auto_report_on_run": False,
            "sink": "scoped_threads:advisor",
            "reason": "Explicit revision feedback",
        },
        "counts": {"supported": 1, "gated": 0, "unsupported": 0},
        "total": 1,
    }


def _valid_proposal_text() -> str:
    return "\n".join(
        [
            "# INFINITY-99 — Test Proposal",
            "",
            "## 1. Проблема или возможность",
            "Problem statement.",
            "",
            "## 2. Предлагаемое решение",
            "Proposed solution.",
            "",
            "## 3. Детали: как к этому пришли",
            "Supporting details.",
            "",
            "## 4. Результаты практической проверки",
            "NOT_RUN.",
            "",
            "## 5. Постановка задачи на реализацию",
            "Task scope.",
            "",
        ]
    )


def _write_lf(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


def _build_valid_fixture(root: Path) -> None:
    _write_lf(
        root / "matryoshkas" / "REGISTRY.yaml",
        yaml.safe_dump({"schema_version": 1, "matryoshkas": []}, sort_keys=False),
    )
    _write_lf(
        root / "matryoshkas" / "demo_seat" / "MATRYOSHKA.yaml",
        yaml.safe_dump({"id": "demo_seat", "version": 1}, sort_keys=False),
    )
    _write_lf(
        root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json",
        json.dumps(_valid_index(), indent=2, ensure_ascii=False) + "\n",
    )
    _write_lf(
        root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
        yaml.safe_dump(_valid_contract(), sort_keys=False, allow_unicode=True),
    )
    _write_lf(
        root / "proposals" / "INFINITY-99-test.md",
        _valid_proposal_text(),
    )


class ValidateRepoTests(unittest.TestCase):
    def test_valid_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            results, _notes = validate_repo.run_validation(root, allow_crlf=False)
            for name, errs in results.items():
                self.assertEqual(errs, [], f"Expected 0 errors for {name}, got {errs}")

    def test_crlf_rejected_by_default_and_allowed_with_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            idx_path = (
                root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json"
            )
            idx_path.write_bytes(idx_path.read_bytes().replace(b"\n", b"\r\n"))

            strict_res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("CRLF" in e for e in strict_res["capability_index"]),
                strict_res["capability_index"],
            )

            relaxed_res, _ = validate_repo.run_validation(root, allow_crlf=True)
            self.assertEqual(relaxed_res["capability_index"], [])

    def test_utf8_bom_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            idx_path = (
                root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json"
            )
            idx_path.write_bytes(b"\xef\xbb\xbf" + idx_path.read_bytes())

            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(any("BOM" in e for e in res["capability_index"]))

    def test_index_rejects_forbidden_extra_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            data = _valid_index()
            data["scenarios"] = []
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json",
                json.dumps(data, indent=2) + "\n",
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("forbidden extra keys" in e for e in res["capability_index"]),
                res["capability_index"],
            )

    def test_index_rejects_over_2048_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            data = _valid_index()
            data["value"]["why"] = "x" * 2100
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json",
                json.dumps(data, separators=(",", ":")) + "\n",
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("exceeds 2048" in e for e in res["capability_index"]),
                res["capability_index"],
            )

    def test_index_rejects_not_run_with_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            data = _valid_index()
            data["verification"]["evidence"] = ["unexpected"]
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json",
                json.dumps(data, indent=2) + "\n",
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("empty evidence" in e for e in res["capability_index"]),
                res["capability_index"],
            )

    def test_contract_capability_parity_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            contract = _valid_contract()
            contract["capabilities"][0]["intent"] = "Different intent"
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
                yaml.safe_dump(contract, sort_keys=False, allow_unicode=True),
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("parity" in e for e in res["contract_v2"]),
                res["contract_v2"],
            )

    def test_contract_counts_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            contract = _valid_contract()
            contract["total"] = 2
            contract["counts"]["supported"] = 2
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
                yaml.safe_dump(contract, sort_keys=False, allow_unicode=True),
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("total" in e for e in res["contract_v2"]),
                res["contract_v2"],
            )
            self.assertTrue(
                any("counts" in e for e in res["contract_v2"]),
                res["contract_v2"],
            )

    def test_proposal_missing_or_reordered_headers_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            _write_lf(
                root / "proposals" / "INFINITY-99-test.md",
                "# INFINITY-99\n\n"
                "## 1. Проблема или возможность\n\n"
                "## 3. Детали: как к этому пришли\n\n"
                "## 2. Предлагаемое решение\n\n"
                "## 4. Результаты практической проверки\n\n"
                "## 5. Постановка задачи на реализацию\n",
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any("exact order" in e for e in res["proposals"]),
                res["proposals"],
            )

    def test_hygiene_detects_secret_uuid_path_mcp_and_placeholder(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)

            # Construct synthetic leak patterns via concatenation so this test file stays clean.
            synthetic_token = "gh" + "p_" + "A" * 24
            synthetic_mcp = "mc" + "p:12345678:thread"
            synthetic_path = "C:\\" + "Us" + "ers\\alice\\secret.txt"
            synthetic_uuid = (
                "12345678" + "-" + "1234" + "-" + "1234" + "-" + "1234" + "-" + "123456789abc"
            )
            synthetic_placeholder = "TO" + "DO"

            _write_lf(
                root / "docs" / "leak.md",
                f"token={synthetic_token}\npath={synthetic_path}\nuuid={synthetic_uuid}\n",
            )
            contract = _valid_contract()
            contract["feedback"]["reason"] = f"{synthetic_placeholder} {synthetic_mcp}"
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
                yaml.safe_dump(contract, sort_keys=False, allow_unicode=True),
            )

            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            hygiene_text = "\n".join(res["hygiene"])
            self.assertIn("secret_or_key", hygiene_text)
            self.assertIn("local_path", hygiene_text)
            self.assertIn("uuid", hygiene_text)
            self.assertIn("mcp_thread_id", hygiene_text)
            self.assertIn("placeholder", hygiene_text)

    def test_main_nonexistent_root_exits_nonzero(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = validate_repo.main(["--root", str(missing)])
            self.assertEqual(code, 1)
            self.assertIn("[FAIL] root:", out.getvalue())

    def test_empty_root_fails_required_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            for check in (
                "capability_index",
                "contract_v2",
                "matryoshka_manifests",
                "proposals",
            ):
                self.assertTrue(res[check], f"{check} must fail on empty root")
            self.assertTrue(
                any(
                    "REGISTRY.yaml" in e and "required file is missing" in e
                    for e in res["matryoshka_manifests"]
                ),
                res["matryoshka_manifests"],
            )

    def test_missing_required_artifacts_fail(self) -> None:
        targets = [
            ("matryoshkas/REGISTRY.yaml", "matryoshka_manifests"),
            ("matryoshkas/demo_seat/agentx/capability-index.json", "capability_index"),
            ("matryoshkas/demo_seat/agentx/contract.v2.yaml", "contract_v2"),
            ("matryoshkas/demo_seat/MATRYOSHKA.yaml", "matryoshka_manifests"),
            ("proposals/INFINITY-99-test.md", "proposals"),
        ]
        for rel_path, check in targets:
            with self.subTest(rel_path=rel_path), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                _build_valid_fixture(root)
                (root / rel_path).unlink()
                res, _ = validate_repo.run_validation(root, allow_crlf=False)
                self.assertTrue(
                    any("required file is missing" in e for e in res[check]),
                    f"{rel_path}: {res[check]}",
                )

    def test_secret_pattern_ignores_ordinary_words_and_detects_modern_keys(self) -> None:
        for word in (
            "risk-management",
            "task-20261225",
            "flask-sqlalchemy",
            "desk-workflow",
            "mask-sensitive",
            "ask-questions",
        ):
            self.assertIsNone(validate_repo._SECRET_PATTERN.search(word), word)

        synthetic_proj = "s" + "k-proj-" + "A" * 24
        synthetic_ant = "s" + "k-ant-" + "api03-" + "B" * 24
        self.assertIsNotNone(validate_repo._SECRET_PATTERN.search(synthetic_proj))
        self.assertIsNotNone(validate_repo._SECRET_PATTERN.search(synthetic_ant))

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            _write_lf(
                root / "docs" / "keys.md",
                f"proj={synthetic_proj}\nant={synthetic_ant}\n",
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            secret_hits = [e for e in res["hygiene"] if "secret_or_key" in e]
            self.assertEqual(len(secret_hits), 2, res["hygiene"])

    def test_malformed_scalar_types_fail_without_type_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            index = _valid_index()
            index["surface"] = ["mcp"]
            index["verification"]["status"] = {"a": "b"}
            index["capabilities"][0]["mutability"] = {"a": "b"}
            index["capabilities"][0]["kind"] = ["validate"]
            index["capabilities"][0]["aliases"] = [{}]
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "capability-index.json",
                json.dumps(index, indent=2) + "\n",
            )
            contract = _valid_contract()
            contract["scenarios"][0]["status"] = ["supported"]
            contract["verification"]["status"] = {"a": "b"}
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
                yaml.safe_dump(contract, sort_keys=False, allow_unicode=True),
            )

            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            index_text = "\n".join(res["capability_index"])
            contract_text = "\n".join(res["contract_v2"])
            self.assertIn("surface must be one of", index_text)
            self.assertIn("verification.status must be in", index_text)
            self.assertIn("mutability must be in", index_text)
            self.assertIn("kind must be in", index_text)
            self.assertIn("aliases must be", index_text)
            self.assertIn("scenarios[0].status must be in", contract_text)
            self.assertIn("verification.status must be in", contract_text)

            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                code = validate_repo.main(["--root", str(root)])
            self.assertEqual(code, 1)
            self.assertIn("[FAIL] capability_index:", out.getvalue())
            self.assertIn("[FAIL] contract_v2:", out.getvalue())

    def test_contract_counts_per_status_mismatch_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            contract = _valid_contract()
            contract["counts"] = {"supported": 0, "gated": 1, "unsupported": 0}
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
                yaml.safe_dump(contract, sort_keys=False, allow_unicode=True),
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            contract_text = "\n".join(res["contract_v2"])
            self.assertIn("counts.supported", contract_text)
            self.assertIn("counts.gated", contract_text)
            self.assertNotIn("total", contract_text)

    def test_contract_verification_fields_validated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            contract = _valid_contract()
            contract["verification"]["method"] = ""
            contract["verification"]["criteria"] = []
            contract["verification"]["status"] = "PASSED"
            contract["verification"]["evidence"] = [""]
            _write_lf(
                root / "matryoshkas" / "demo_seat" / "agentx" / "contract.v2.yaml",
                yaml.safe_dump(contract, sort_keys=False, allow_unicode=True),
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            contract_text = "\n".join(res["contract_v2"])
            self.assertIn("verification.method must be a non-empty string", contract_text)
            self.assertIn("verification.criteria must be a non-empty list", contract_text)
            self.assertIn(
                "verification.evidence must be a list of non-empty strings",
                contract_text,
            )

    def test_proposal_missing_canonical_header_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            text = _valid_proposal_text().replace(
                "## 3. Детали: как к этому пришли", "## 3. Детали"
            )
            _write_lf(root / "proposals" / "INFINITY-99-test.md", text)
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            self.assertTrue(
                any(
                    "missing canonical section header" in e
                    for e in res["proposals"]
                ),
                res["proposals"],
            )

    def test_hygiene_detects_docs_email_ipv4_home_forward_slash_and_placeholder(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _build_valid_fixture(root)
            synthetic_email = "alice" + "@" + "example.com"
            synthetic_ip = "10." + "0." + "0." + "1"
            synthetic_home = "/" + "ho" + "me/alice/secret.txt"
            synthetic_fwd_path = "C:" + "/" + "Us" + "ers/alice/secret.txt"
            synthetic_placeholder = "TO" + "DO"
            _write_lf(
                root / "docs" / "leak.md",
                f"email={synthetic_email}\n"
                f"ip={synthetic_ip}\n"
                f"home={synthetic_home}\n"
                f"path={synthetic_fwd_path}\n"
                f"note={synthetic_placeholder}\n",
            )
            res, _ = validate_repo.run_validation(root, allow_crlf=False)
            hygiene = res["hygiene"]
            joined = "\n".join(hygiene)
            self.assertIn("(email)", joined)
            self.assertIn("(ipv4)", joined)
            self.assertIn("(placeholder)", joined)
            local_hits = [e for e in hygiene if "(local_path)" in e]
            self.assertEqual(len(local_hits), 2, hygiene)


if __name__ == "__main__":
    unittest.main()
