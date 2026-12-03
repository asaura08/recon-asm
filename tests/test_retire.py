from __future__ import annotations

import json
import os
import subprocess
import textwrap
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]


def _write_executable(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    path.chmod(0o755)


FAKE_COMMAND = textwrap.dedent(
    """\
    #!/usr/bin/env python3
    import json
    import os
    import sys
    from pathlib import Path

    command = Path(sys.argv[0]).name
    args = sys.argv[1:]
    state_path = Path(os.environ["RETIRE_STATE"])
    event_path = Path(os.environ["RETIRE_EVENTS"])
    state = json.loads(state_path.read_text(encoding="utf-8"))

    with event_path.open("a", encoding="utf-8") as stream:
        stream.write(json.dumps([command, *args]) + "\\n")

    def save():
        state_path.write_text(json.dumps(state), encoding="utf-8")

    if command == "docker":
        if args and args[0] == "compose":
            if "config" in args:
                raise SystemExit(0)
            if "ps" in args and "--status" in args and "running" in args:
                print("\\n".join(state["running_services"]))
                raise SystemExit(0)
            if "exec" in args and "psql" in args:
                values = state["active_jobs"]
                value = values.pop(0) if len(values) > 1 else values[0]
                save()
                print(value)
                raise SystemExit(0)
            if "down" in args:
                state["running_services"] = []
                state["project_containers"] = []
                state["networks"] = state["networks"][1:]
                state["listeners"] = []
                if "--volumes" in args:
                    state["volumes"] = state["volumes"][1:]
                save()
                raise SystemExit(0)
        if args[:2] == ["ps", "-a"]:
            if "--filter" in args:
                print("\\n".join(item["name"] for item in state["project_containers"]))
            else:
                containers = [*state["project_containers"], *state["other_containers"]]
                for item in containers:
                    print(f'{item["name"]} {item["owner"]}')
            raise SystemExit(0)
        if args[:2] == ["network", "ls"]:
            print("\\n".join(state["networks"]))
            raise SystemExit(0)
        if args[:2] == ["network", "rm"]:
            network = args[-1]
            state["networks"] = [
                candidate for candidate in state["networks"] if candidate != network
            ]
            save()
            raise SystemExit(0)
        if args[:2] == ["volume", "ls"]:
            print("\\n".join(state["volumes"]))
            raise SystemExit(0)
        if args[:2] == ["volume", "rm"]:
            volume = args[-1]
            state["volumes"] = [candidate for candidate in state["volumes"] if candidate != volume]
            save()
            raise SystemExit(0)
        if args[:2] == ["image", "ls"]:
            print("\\n".join(state["images"]))
            raise SystemExit(0)
        if args[:2] == ["image", "rm"]:
            image = args[-1]
            state["images"] = [candidate for candidate in state["images"] if candidate != image]
            save()
            raise SystemExit(0)
        if args[:2] == ["builder", "prune"]:
            state["builder_pruned"] = True
            save()
            raise SystemExit(0)
        raise SystemExit(0)

    if command == "systemctl":
        action = args[0]
        unit = args[-1] if len(args) > 1 else ""
        if action == "disable":
            state["enabled_units"] = [item for item in state["enabled_units"] if item != unit]
            save()
        elif action == "stop":
            state["active_units"] = [item for item in state["active_units"] if item != unit]
            save()
            if unit == "recon-asm.service" and state["stale_runtime_stop"]:
                raise SystemExit(1)
        elif action == "is-enabled":
            raise SystemExit(0 if unit in state["enabled_units"] else 1)
        elif action == "is-active":
            raise SystemExit(0 if unit in state["active_units"] else 1)
        raise SystemExit(0)

    if command in {"iptables", "ip6tables"}:
        chains = state["chains"][command]
        if "-C" in args:
            chain = args[args.index("-j") + 1]
            raise SystemExit(0 if chains.get(chain, {}).get("jumps", 0) > 0 else 1)
        if "-D" in args:
            chain = args[args.index("-j") + 1]
            chains[chain]["jumps"] -= 1
            save()
            raise SystemExit(0)
        if "-nL" in args:
            chain = args[args.index("-nL") + 1]
            raise SystemExit(0 if chains.get(chain, {}).get("exists", False) else 1)
        if "-F" in args:
            raise SystemExit(0)
        if "-X" in args:
            chain = args[args.index("-X") + 1]
            chains[chain]["exists"] = False
            save()
            raise SystemExit(0)
        raise SystemExit(0)

    if command == "ss":
        print("\\n".join(state["listeners"]))
        raise SystemExit(0)

    raise SystemExit(f"unexpected fake command: {command}")
    """
)


@dataclass
class RetirementHarness:
    root: Path
    project: Path
    backup: Path
    unit_dir: Path
    config_dir: Path
    state_path: Path
    event_path: Path
    backup_log: Path
    env: dict[str, str]

    def run(self, *arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [
                "bash",
                str(ROOT / "ops" / "retire.sh"),
                "--project-dir",
                str(self.project),
                "--backup-dir",
                str(self.backup),
                *arguments,
            ],
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def state(self) -> dict[str, Any]:
        return json.loads(self.state_path.read_text(encoding="utf-8"))

    def events(self) -> list[list[str]]:
        if not self.event_path.exists():
            return []
        return [
            json.loads(line) for line in self.event_path.read_text(encoding="utf-8").splitlines()
        ]


def _harness(
    tmp_path: Path,
    *,
    active_jobs: list[int] | None = None,
    backup_exit: int = 0,
    other_containers: list[dict[str, str]] | None = None,
    stale_runtime_stop: bool = False,
) -> RetirementHarness:
    project = tmp_path / "project"
    backup = tmp_path / "backups"
    unit_dir = tmp_path / "systemd"
    config_dir = tmp_path / "etc-recon-asm"
    fake_bin = tmp_path / "bin"
    state_path = tmp_path / "state.json"
    event_path = tmp_path / "events.jsonl"
    backup_log = tmp_path / "backup.log"

    (project / ".deploy").mkdir(parents=True)
    (project / ".deploy" / "image.env").write_text(
        "ASM_IMAGE=recon-asm/controller:test\n", encoding="utf-8"
    )
    (project / "compose.yaml").write_text("name: recon-asm\nservices: {}\n", encoding="utf-8")
    for relative in (
        "secrets/api_token",
        "runtime/programs/state.json",
        "data/postgres/data",
        "evidence/sample.txt",
        "scope-inbox/incoming/.keep",
        "config/operator.yaml",
    ):
        path = project / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("keep\n", encoding="utf-8")
    (project / ".env").write_text("SECRET=keep\n", encoding="utf-8")
    (project / ".env.production").write_text("SECRET_TOO=keep\n", encoding="utf-8")

    _write_executable(
        project / "ops" / "backup.sh",
        textwrap.dedent(
            """\
            #!/usr/bin/env bash
            set -euo pipefail
            backup_record="$PROJECT_DIR|$BACKUP_DIR|$COMPOSE_PROJECT_NAME"
            printf '%s\n' "$backup_record" >>"$RETIRE_BACKUP_LOG"
            [[ "${RETIRE_BACKUP_EXIT:-0}" == "0" ]] || exit "$RETIRE_BACKUP_EXIT"
            mkdir -p -- "$BACKUP_DIR"
            touch -- "$BACKUP_DIR/final-backup"
            """
        ),
    )
    backup.mkdir()
    (backup / "existing-backup").write_text("keep\n", encoding="utf-8")

    units = [
        "recon-asm.service",
        "recon-asm-egress-firewall.service",
        "recon-asm-backup.service",
        "recon-asm-backup.timer",
    ]
    unit_dir.mkdir()
    for unit in units:
        (unit_dir / unit).write_text("test\n", encoding="utf-8")
    config_dir.mkdir()
    (config_dir / "backup.env").write_text("test\n", encoding="utf-8")

    initial_state: dict[str, Any] = {
        "running_services": ["postgres", "scheduler", "worker"],
        "active_jobs": active_jobs or [0],
        "project_containers": [{"name": "recon-asm-api-1", "owner": "recon-asm"}],
        "other_containers": other_containers or [],
        "networks": ["recon-asm_default", "recon-asm_stale"],
        "volumes": [
            "recon-asm_postgres_data",
            "recon-asm_bbot_data",
            "recon-asm_bbot_home_v3",
            "recon-asm_evidence",
            "recon-asm_nuclei_templates",
            "recon-asm_worker_tmp",
        ],
        "images": ["recon-asm/controller:test", "postgres:17"],
        "listeners": ["127.0.0.1:8000", "127.0.0.1:8080"],
        "enabled_units": units,
        "active_units": units,
        "stale_runtime_stop": stale_runtime_stop,
        "builder_pruned": False,
        "chains": {
            "iptables": {
                "RECON_ASM_EGRESS": {"exists": True, "jumps": 2},
                "RECON_ASM_INPUT": {"exists": True, "jumps": 1},
                "UNRELATED_FIREWALL": {"exists": True, "jumps": 1},
            },
            "ip6tables": {
                "RECON_ASM_EGRESS6": {"exists": True, "jumps": 1},
                "RECON_ASM_INPUT6": {"exists": True, "jumps": 1},
                "UNRELATED_FIREWALL6": {"exists": True, "jumps": 1},
            },
        },
    }
    state_path.write_text(json.dumps(initial_state), encoding="utf-8")
    for command in ("docker", "systemctl", "iptables", "ip6tables", "ss"):
        _write_executable(fake_bin / command, FAKE_COMMAND)

    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "ASM_RETIRE_TESTING": "1",
        "ASM_RETIRE_DRAIN_SECONDS": "0",
        "ASM_RETIRE_DRAIN_INTERVAL": "1",
        "ASM_RETIRE_UNIT_DIR": str(unit_dir),
        "ASM_RETIRE_CONFIG_DIR": str(config_dir),
        "RETIRE_STATE": str(state_path),
        "RETIRE_EVENTS": str(event_path),
        "RETIRE_BACKUP_LOG": str(backup_log),
        "RETIRE_BACKUP_EXIT": str(backup_exit),
    }
    return RetirementHarness(
        root=tmp_path,
        project=project,
        backup=backup,
        unit_dir=unit_dir,
        config_dir=config_dir,
        state_path=state_path,
        event_path=event_path,
        backup_log=backup_log,
        env=env,
    )


def test_conservative_retirement_is_idempotent_and_preserves_state(tmp_path: Path) -> None:
    harness = _harness(tmp_path, stale_runtime_stop=True)

    first = harness.run()
    second = harness.run()

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    assert len(harness.backup_log.read_text(encoding="utf-8").splitlines()) == 1
    for relative in (
        ".env",
        ".env.production",
        "secrets/api_token",
        "runtime/programs/state.json",
        "data/postgres/data",
        "evidence/sample.txt",
        "scope-inbox/incoming/.keep",
        "config/operator.yaml",
        ".deploy/image.env",
    ):
        assert (harness.project / relative).exists(), relative
    assert (harness.backup / "existing-backup").exists()
    assert (harness.backup / "final-backup").exists()
    assert not list(harness.unit_dir.iterdir())
    assert not harness.config_dir.exists()

    state = harness.state()
    assert state["project_containers"] == []
    assert state["networks"] == []
    assert state["volumes"] == [
        "recon-asm_postgres_data",
        "recon-asm_bbot_data",
        "recon-asm_bbot_home_v3",
        "recon-asm_evidence",
        "recon-asm_nuclei_templates",
        "recon-asm_worker_tmp",
    ]
    assert state["images"] == ["recon-asm/controller:test", "postgres:17"]
    assert state["chains"]["iptables"]["UNRELATED_FIREWALL"]["exists"] is True
    assert state["chains"]["ip6tables"]["UNRELATED_FIREWALL6"]["exists"] is True
    for command, chains in (
        ("iptables", ("RECON_ASM_EGRESS", "RECON_ASM_INPUT")),
        ("ip6tables", ("RECON_ASM_EGRESS6", "RECON_ASM_INPUT6")),
    ):
        for chain in chains:
            assert state["chains"][command][chain]["exists"] is False

    events = harness.events()
    compose_events = [event for event in events if event[:2] == ["docker", "compose"]]
    assert compose_events
    assert all(
        ["--env-file", str(harness.project / ".deploy" / "image.env")]
        == event[event.index("--env-file") : event.index("--env-file") + 2]
        for event in compose_events
    )
    first_down = next(index for index, event in enumerate(events) if "down" in event)
    stale_stop = next(
        index
        for index, event in enumerate(events)
        if event[:3] == ["systemctl", "stop", "recon-asm.service"]
    )
    assert first_down < stale_stop
    assert not any("--volumes" in event for event in events)
    assert [event[-1] for event in events if event[:3] == ["docker", "network", "rm"]] == [
        "recon-asm_stale"
    ]
    assert sum(event[:4] == ["iptables", "-w", "-D", "DOCKER-USER"] for event in events) == 2


def test_active_jobs_abort_before_backup_or_shutdown(tmp_path: Path) -> None:
    harness = _harness(tmp_path, active_jobs=[2])

    result = harness.run()

    assert result.returncode != 0
    assert "jobs are still executing" in result.stderr
    assert not harness.backup_log.exists()
    state = harness.state()
    assert state["running_services"] == ["postgres", "scheduler", "worker"]
    assert state["project_containers"]
    assert all(path.exists() for path in harness.unit_dir.iterdir())
    assert not any("down" in event for event in harness.events())


def test_failed_final_backup_aborts_before_shutdown(tmp_path: Path) -> None:
    harness = _harness(tmp_path, backup_exit=23)

    result = harness.run()

    assert result.returncode == 23
    assert harness.backup_log.exists()
    state = harness.state()
    assert state["running_services"] == ["postgres", "scheduler", "worker"]
    assert state["project_containers"]
    assert not any("down" in event for event in harness.events())


def test_purge_requires_confirmation_before_mutation(tmp_path: Path) -> None:
    for index, option in enumerate(
        ("--purge-data", "--purge-images", "--purge-build-cache", "--remove-source")
    ):
        harness = _harness(tmp_path / str(index))

        result = harness.run(option)

        assert result.returncode != 0
        assert "require --confirm recon-asm" in result.stderr
        assert harness.events() == []
        assert (harness.project / "secrets" / "api_token").exists()
        assert (harness.backup / "existing-backup").exists()


def test_explicit_data_and_image_purge_is_scoped_and_repeatable(tmp_path: Path) -> None:
    harness = _harness(tmp_path)

    first = harness.run("--purge-data", "--purge-images", "--confirm", "recon-asm")
    second = harness.run("--purge-data", "--purge-images", "--confirm", "recon-asm")

    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    for relative in (
        ".env",
        ".env.production",
        "secrets",
        "runtime",
        "data",
        "evidence",
        "scope-inbox",
    ):
        assert not (harness.project / relative).exists(), relative
    assert (harness.project / "config" / "operator.yaml").exists()
    assert (harness.project / ".deploy" / "image.env").exists()
    assert not harness.backup.exists()
    state = harness.state()
    assert state["volumes"] == []
    assert state["images"] == ["postgres:17"]
    assert state["chains"]["iptables"]["UNRELATED_FIREWALL"]["exists"] is True
    assert state["builder_pruned"] is False
    assert {event[-1] for event in harness.events() if event[:3] == ["docker", "volume", "rm"]} == {
        "recon-asm_bbot_data",
        "recon-asm_bbot_home_v3",
        "recon-asm_evidence",
        "recon-asm_nuclei_templates",
        "recon-asm_worker_tmp",
    }


def test_data_purge_cannot_bypass_final_backup(tmp_path: Path) -> None:
    harness = _harness(tmp_path)

    result = harness.run("--purge-data", "--skip-backup", "--confirm", "recon-asm")

    assert result.returncode != 0
    assert "cannot be combined" in result.stderr
    assert harness.events() == []
    assert (harness.project / "secrets" / "api_token").exists()


def test_data_purge_can_remove_source_before_final_verification(tmp_path: Path) -> None:
    harness = _harness(tmp_path)

    result = harness.run("--purge-data", "--remove-source", "--confirm", "recon-asm")

    assert result.returncode == 0, result.stderr
    assert not harness.project.exists()
    assert not harness.backup.exists()
    assert harness.state()["volumes"] == []


def test_build_cache_purge_refuses_other_projects_before_mutation(tmp_path: Path) -> None:
    harness = _harness(
        tmp_path,
        other_containers=[{"name": "portfolio-db", "owner": "portfolio"}],
    )

    result = harness.run("--purge-build-cache", "--confirm", "recon-asm")

    assert result.returncode != 0
    assert "unrelated containers exist" in result.stderr
    assert not harness.backup_log.exists()
    state = harness.state()
    assert state["builder_pruned"] is False
    assert state["running_services"] == ["postgres", "scheduler", "worker"]
    assert state["project_containers"]
    assert all(path.exists() for path in harness.unit_dir.iterdir())
    assert not any("down" in event for event in harness.events())


def test_explicit_build_cache_purge_allows_only_project_containers(tmp_path: Path) -> None:
    harness = _harness(tmp_path)

    result = harness.run("--purge-build-cache", "--confirm", "recon-asm")

    assert result.returncode == 0, result.stderr
    assert harness.state()["builder_pruned"] is True


def test_dry_run_does_not_mutate_or_loop_on_existing_firewall_jumps(tmp_path: Path) -> None:
    harness = _harness(tmp_path)
    before = harness.state()

    result = harness.run("--dry-run")

    assert result.returncode == 0, result.stderr
    assert "final state was not verified" in result.stdout
    assert harness.state() == before
    assert not harness.backup_log.exists()
    assert (harness.project / "secrets" / "api_token").exists()


def test_remote_host_must_be_explicit(tmp_path: Path) -> None:
    env = {key: value for key, value in os.environ.items() if key != "ASM_DEPLOY_HOST"}
    deploy = subprocess.run(
        ["bash", str(ROOT / "ops" / "deploy.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    verify = subprocess.run(
        ["bash", str(ROOT / "ops" / "verify-production.sh")],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    scope_file = tmp_path / "scope.csv"
    scope_file.write_text("identifier\nexample.com\n", encoding="utf-8")
    drop_scope = subprocess.run(
        ["bash", str(ROOT / "ops" / "drop-scope.sh"), str(scope_file)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert deploy.returncode == 2
    assert verify.returncode == 2
    assert drop_scope.returncode != 0
    assert "ASM_DEPLOY_HOST" in deploy.stderr
    assert "ASM_DEPLOY_HOST" in verify.stderr
    assert "ASM_DEPLOY_HOST" in drop_scope.stderr
