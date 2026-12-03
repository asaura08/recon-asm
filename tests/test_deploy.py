from __future__ import annotations

import json
import os
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NEW_SHA = "b" * 40
OLD_SHA = "a" * 40


def _write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


def _run_remote_deploy(
    tmp_path: Path, scenario: str
) -> tuple[subprocess.CompletedProcess[str], Path]:
    target = tmp_path / "target"
    stage = target / ".deploy" / "staging" / NEW_SHA
    (target / ".deploy" / "history").mkdir(parents=True)
    (target / ".deploy" / "image.env").write_text(
        f"ASM_IMAGE=recon-asm/controller:{OLD_SHA}\n",
        encoding="utf-8",
    )
    (target / "compose.yaml").write_text("name: test\nservices: {}\n", encoding="utf-8")
    stage.mkdir(parents=True)
    shutil.copy2(ROOT / "ops" / "remote-deploy.sh", stage / "remote-deploy.sh")
    _write_executable(
        stage / "ops" / "verify-production.sh",
        textwrap.dedent(
            f"""\
            #!/usr/bin/env bash
            if [[ "${{SCENARIO:-}}" == "health-failure" && "$*" == *"{NEW_SHA}"* ]]; then
              exit 1
            fi
            exit 0
            """
        ),
    )
    (stage / "compose.yaml").write_text("name: test\nservices: {}\n", encoding="utf-8")
    (stage / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")

    fake_bin = tmp_path / "bin"
    log_path = tmp_path / "docker.log"
    _write_executable(
        fake_bin / "docker",
        textwrap.dedent(
            """\
            #!/usr/bin/env bash
            printf '%s\n' "$*" >>"$DOCKER_LOG"
            if [[ "$*" == *"exec -T postgres psql"* ]]; then
              [[ "$SCENARIO" == "active-job" ]] && printf '1\n' || printf '0\n'
              exit 0
            fi
            if [[ "$1" == "build" && "$SCENARIO" == "build-failure" ]]; then
              exit 42
            fi
            if [[ "$*" == *"run --rm migrate"* && "$SCENARIO" == "migration-failure" ]]; then
              exit 43
            fi
            exit 0
            """
        ),
    )
    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "DOCKER_LOG": str(log_path),
        "SCENARIO": scenario,
        "ASM_DEPLOY_TESTING": "1",
        "ASM_DEPLOY_WAIT_SECONDS": "0",
    }
    result = subprocess.run(
        [
            "bash",
            str(stage / "remote-deploy.sh"),
            "--target",
            str(target),
            "--sha",
            NEW_SHA,
        ],
        cwd=stage,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    return result, target


def _receipt(target: Path) -> dict[str, object]:
    receipts = list((target / ".deploy" / "history").glob("*.json"))
    assert len(receipts) == 1
    return json.loads(receipts[0].read_text(encoding="utf-8"))


def test_deploy_excludes_state_and_secrets() -> None:
    result = subprocess.run(
        ["bash", str(ROOT / "ops" / "deploy.sh"), "--print-excludes"],
        capture_output=True,
        text=True,
        check=True,
    )
    patterns = set(result.stdout.splitlines())
    assert {".env", ".env.*", "secrets/", "runtime/", "evidence/", "scope-inbox/"} <= patterns


@pytest.mark.parametrize(
    ("scenario", "step"),
    [("active-job", "active_jobs"), ("build-failure", "build"), ("migration-failure", "migrate")],
)
def test_deploy_aborts_before_service_change(
    tmp_path: Path,
    scenario: str,
    step: str,
) -> None:
    result, target = _run_remote_deploy(tmp_path, scenario)
    assert result.returncode != 0
    assert _receipt(target)["step"] == step
    assert (target / ".deploy" / "image.env").read_text(encoding="utf-8").endswith(f":{OLD_SHA}\n")


def test_failed_health_check_rolls_back_image(tmp_path: Path) -> None:
    result, target = _run_remote_deploy(tmp_path, "health-failure")
    assert result.returncode != 0
    receipt = _receipt(target)
    assert receipt["outcome"] == "rolled_back"
    assert receipt["rollback_image"] == f"recon-asm/controller:{OLD_SHA}"
    assert (target / ".deploy" / "image.env").read_text(encoding="utf-8").endswith(f":{OLD_SHA}\n")


def test_success_records_immutable_image(tmp_path: Path) -> None:
    result, target = _run_remote_deploy(tmp_path, "success")
    assert result.returncode == 0, result.stderr
    assert _receipt(target)["outcome"] == "succeeded"
    assert (target / ".deploy" / "current-sha").read_text(encoding="utf-8").strip() == NEW_SHA
    assert (target / ".deploy" / "image.env").read_text(encoding="utf-8").endswith(f":{NEW_SHA}\n")
