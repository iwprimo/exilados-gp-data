#!/usr/bin/env python3
"""Publica alterações válidas de data/races.json e data/identities.enc.json com retry e rollback."""

from __future__ import annotations

import json
import os
import random
import re
import subprocess
import sys
import time
from pathlib import Path

TRACKED_FILES = ["data/races.json", "data/identities.enc.json"]
PUBLIC_FILE = Path("data/races.json")
STEAM_GUID_RE = re.compile(r"\b7656119\d{10}\b")


def run_git(args: list[str], cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        capture_output=True,
        text=True,
        check=False,
    )


def verify_public_file_before_commit(public_path: Path = PUBLIC_FILE) -> None:
    if not public_path.exists():
        raise RuntimeError(f"Arquivo público ausente: {public_path}")
    raw = public_path.read_text(encoding="utf-8")
    if STEAM_GUID_RE.search(raw):
        raise RuntimeError(
            "Bloqueio de segurança no publish: padrão de SteamID64 detectado em data/races.json."
        )
    data = json.loads(raw)
    if not isinstance(data, dict) or data.get("ok") is not True or not isinstance(data.get("races"), list):
        raise RuntimeError("Bloqueio de integridade no publish: data/races.json inválido.")


def publish_changes(
    repo_dir: Path | None = None,
    remote: str = "origin",
    branch: str = "main",
    max_attempts: int = 3,
    sleep_fn=time.sleep,
) -> int:
    cwd = repo_dir or Path(".")
    status_proc = run_git(["status", "--porcelain", "--", *TRACKED_FILES], cwd=cwd)
    if status_proc.returncode != 0:
        print(f"Erro ao verificar git status: {status_proc.stderr.strip()}", file=sys.stderr)
        return 1

    if not status_proc.stdout.strip():
        print("Nenhuma corrida ou identidade nova/alterada.")
        return 0

    try:
        verify_public_file_before_commit(cwd / PUBLIC_FILE)
    except (OSError, json.JSONDecodeError, RuntimeError) as exc:
        print(f"Erro [publish_validation]: {exc}", file=sys.stderr)
        return 1

    for cfg in (
        ["config", "user.name", "exilados-gp-bot"],
        ["config", "user.email", "actions@users.noreply.github.com"],
    ):
        cfg_proc = run_git(cfg, cwd=cwd)
        if cfg_proc.returncode != 0:
            print(f"Erro ao configurar git: {cfg_proc.stderr.strip()}", file=sys.stderr)
            return 1

    add_proc = run_git(["add", *TRACKED_FILES], cwd=cwd)
    if add_proc.returncode != 0:
        print(f"Erro ao preparar commit: {add_proc.stderr.strip()}", file=sys.stderr)
        return 1

    commit_proc = run_git(
        ["commit", "-m", "Atualiza resultados e identidades criptografadas [skip ci]"],
        cwd=cwd,
    )
    if commit_proc.returncode != 0:
        print(f"Erro ao criar commit: {commit_proc.stderr.strip() or commit_proc.stdout.strip()}", file=sys.stderr)
        return 1

    for attempt in range(1, max_attempts + 1):
        push_proc = run_git(["push", remote, f"HEAD:{branch}"], cwd=cwd)
        if push_proc.returncode == 0:
            print(f"Publicação concluída no remoto '{remote}/{branch}' (tentativa {attempt}/{max_attempts}).")
            return 0

        err_msg = (push_proc.stderr or push_proc.stdout).strip()
        print(
            f"Falha no git push (tentativa {attempt}/{max_attempts}): {err_msg}",
            file=sys.stderr,
        )

        if attempt >= max_attempts:
            break

        fetch_proc = run_git(["fetch", remote, branch], cwd=cwd)
        if fetch_proc.returncode == 0:
            rebase_proc = run_git(["rebase", f"{remote}/{branch}"], cwd=cwd)
            if rebase_proc.returncode != 0:
                print(
                    "Conflito ou falha durante git pull --rebase; abortando rebase e revertendo commit local.",
                    file=sys.stderr,
                )
                run_git(["rebase", "--abort"], cwd=cwd)
                run_git(["reset", "--hard", f"{remote}/{branch}"], cwd=cwd)
                return 1

        wait = round(min(15.0, (2 ** (attempt - 1)) + random.uniform(0.2, 0.8)), 2)
        sleep_fn(wait)

    print("Erro [push_failed]: Não foi possível publicar alterações após retentativas.", file=sys.stderr)
    return 1


def main() -> int:
    try:
        return publish_changes()
    except KeyboardInterrupt:
        run_git(["rebase", "--abort"])
        print("Publicação cancelada/interrompida; repositório remoto preservado.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
