#!/usr/bin/env python3
"""Baixa e sanitiza as corridas dos últimos 30 dias do Exilados GP."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import random
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

REMOTE_BASE = os.environ.get(
    "ACSM_BASE_URL", "https://usa4.assettohosting.com:50709"
).rstrip("/")
DAYS = int(os.environ.get("DAYS_WINDOW", "30"))
MAX_PAGES = int(os.environ.get("MAX_PAGES", "100"))
MAX_RACES = int(os.environ.get("MAX_RACES", "200"))
OUTPUT = Path(os.environ.get("OUTPUT_FILE", "data/races.json"))
IDENTITY_BUNDLE_OUTPUT = Path(
    os.environ.get("IDENTITY_BUNDLE_OUTPUT", "data/identities.enc.json")
)
USER_AGENT = "Mozilla/5.0 (compatible; ExiladosGP-GitHubSync/1.6)"
IDENTITY_BUNDLE_KEY = os.environ.get("IDENTITY_BUNDLE_KEY", "").strip()
IDENTITY_BUNDLE_REQUIRED = os.environ.get(
    "IDENTITY_BUNDLE_REQUIRED", "1"
).strip().lower() in {"1", "true", "yes"}
IDENTITY_BUNDLE_AAD = b"exilados-gp-identity-bundle-v1"
REFRESH_STALE_HOURS = int(os.environ.get("REFRESH_STALE_HOURS", "24"))
STALE_ALERT_HOURS = float(os.environ.get("STALE_ALERT_HOURS", "2"))

IDENTITIES: dict[str, dict[str, Any]] = {}
FALLBACK_DRIVER_IDS: set[str] = set()

# A documentação do ACSM limita a API a 5 requisições em 20 segundos.
MIN_REQUEST_INTERVAL = float(os.environ.get("MIN_REQUEST_INTERVAL", "4.2"))
_last_request_at = 0.0

_STEAM_GUID_VALUE_RE = re.compile(r"\b7656119\d{10}\b")
_SEVENTEEN_DIGITS_RE = re.compile(r"\b\d{17}\b")
_FORBIDDEN_KEY_VALUE_RE = re.compile(
    r'("(?:DriverGuid|Guid|steam_guid|steam_id)"\s*:\s*)"[^"]*"',
    re.IGNORECASE,
)
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|key|secret|password|auth)=)[^&\s]+",
    re.IGNORECASE,
)
_FORBIDDEN_PUBLIC_KEYS = {"driverguid", "guid", "steam_guid", "steam_id"}


class SyncError(RuntimeError):
    """Erro classificado de coleta, validação ou persistência."""

    def __init__(self, classification: str, message: str) -> None:
        super().__init__(message)
        self.classification = classification


def parse_date(value: str) -> datetime | None:
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except (TypeError, ValueError):
        return None


def throttle() -> None:
    global _last_request_at
    if MIN_REQUEST_INTERVAL <= 0:
        return
    elapsed = time.monotonic() - _last_request_at
    if elapsed < MIN_REQUEST_INTERVAL:
        time.sleep(MIN_REQUEST_INTERVAL - elapsed)
    _last_request_at = time.monotonic()


def sanitize_log_text(text: Any) -> str:
    """Remove Steam GUIDs, segredos e parâmetros sensíveis antes de registrar logs."""
    cleaned = str(text or "")
    if IDENTITY_BUNDLE_KEY and len(IDENTITY_BUNDLE_KEY) >= 4:
        cleaned = cleaned.replace(IDENTITY_BUNDLE_KEY, "[REDACTED_KEY]")
    cleaned = _FORBIDDEN_KEY_VALUE_RE.sub(r'\1"[REDACTED_GUID]"', cleaned)
    cleaned = _STEAM_GUID_VALUE_RE.sub("[REDACTED_GUID]", cleaned)
    cleaned = _SEVENTEEN_DIGITS_RE.sub("[REDACTED_ID17]", cleaned)
    cleaned = _QUERY_SECRET_RE.sub(r"\1[REDACTED_SECRET]", cleaned)
    return cleaned


def response_preview(text: str, limit: int = 180) -> str:
    compact = re.sub(r"\s+", " ", sanitize_log_text(text)).strip()
    return compact[:limit] or "resposta vazia"


def parse_retry_after(header_value: str | None) -> float | None:
    """Interpreta Retry-After em segundos ou data HTTP (RFC 9110)."""
    if not header_value:
        return None
    raw = str(header_value).strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
        return max(1.0, min(120.0, seconds))
    except ValueError:
        pass
    try:
        target = parsedate_to_datetime(raw)
        if target.tzinfo is None:
            target = target.replace(tzinfo=timezone.utc)
        delta = (target.astimezone(timezone.utc) - datetime.now(timezone.utc)).total_seconds()
        return max(1.0, min(120.0, delta))
    except (TypeError, ValueError, OverflowError):
        return None


def backoff_with_jitter(
    attempt: int,
    base: float = 2.0,
    cap: float = 60.0,
    jitter_min: float = 0.2,
    jitter_max: float = 1.0,
) -> float:
    exponential = min(cap, base * (2 ** max(0, attempt - 1)))
    return min(cap + jitter_max, exponential + random.uniform(jitter_min, jitter_max))


def is_timeout_exception(exc: BaseException) -> bool:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return True
    if isinstance(exc, urllib.error.URLError):
        reason = getattr(exc, "reason", None)
        if isinstance(reason, (TimeoutError, socket.timeout)):
            return True
        if "timed out" in str(reason or exc).lower():
            return True
    return "timed out" in str(exc).lower()


def atomic_write_text(path: Path, content: str, encoding: str = "utf-8") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_suffix(f".tmp.{os.getpid()}.{time.time_ns()}")
    try:
        with tmp_path.open("w", encoding=encoding, newline="\n") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        tmp_path.replace(path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


def log_error(message: str) -> None:
    print(sanitize_log_text(message), file=sys.stderr)


def emit_gh_annotation(level: str, message: str) -> None:
    safe = sanitize_log_text(message).replace("\n", " ")
    if os.environ.get("GITHUB_ACTIONS", "").lower() == "true":
        print(f"::{level}::{safe}", file=sys.stderr if level == "error" else sys.stdout)


def write_step_summary(markdown: str) -> None:
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_file:
        return
    try:
        with Path(summary_file).open("a", encoding="utf-8") as handle:
            handle.write(sanitize_log_text(markdown) + "\n")
    except OSError:
        pass


def get_json(url: str, timeout: int = 45, attempts: int = 3) -> dict[str, Any]:
    safe_url = sanitize_log_text(url)
    for attempt in range(1, attempts + 1):
        throttle()
        request = urllib.request.Request(
            url,
            headers={
                "Accept": "application/json",
                "User-Agent": USER_AGENT,
                "Cache-Control": "no-cache",
            },
        )
        context = ssl.create_default_context()

        try:
            with urllib.request.urlopen(
                request, timeout=timeout, context=context
            ) as response:
                status = int(getattr(response, "status", 200))
                content_type = response.headers.get("Content-Type", "")
                raw = response.read()

            if status < 200 or status >= 300:
                raise SyncError("http_error", f"HTTP {status} em {safe_url}")

            text = raw.decode("utf-8-sig", errors="replace")
            stripped = text.lstrip()

            # Quando o Manager está fechado, a API costuma devolver a página
            # de login em HTML, embora o navegador autenticado mostre JSON.
            if stripped.startswith("<") or "text/html" in content_type.lower():
                raise SyncError(
                    "html_login_response",
                    "O endpoint devolveu HTML em vez de JSON. "
                    "Ative Public Access/Make Open em Server > Accounts e "
                    "libere as permissões Results Api List e Results Download. "
                    f"Início da resposta: {response_preview(text)}",
                )

            try:
                payload = json.loads(text)
            except json.JSONDecodeError as exc:
                raise SyncError(
                    "invalid_json",
                    "Resposta não é um JSON válido. "
                    f"Content-Type: {content_type or 'não informado'}. "
                    f"Tamanho: {len(raw)} bytes (linha {exc.lineno}, coluna {exc.colno}). "
                    f"Início da resposta: {response_preview(text)}",
                ) from exc

            if not isinstance(payload, dict):
                raise SyncError("invalid_json", f"Resposta JSON inválida (objeto esperado) em {safe_url}")

            return payload

        except urllib.error.HTTPError as exc:
            headers = getattr(exc, "headers", None) or {}
            retry_after_header = headers.get("Retry-After") if hasattr(headers, "get") else None
            retry_after = parse_retry_after(retry_after_header)

            if exc.code in {401, 403}:
                raise SyncError(
                    "auth_error",
                    f"HTTP {exc.code} (Autenticação/Permissão recusada) em {safe_url}",
                ) from exc

            if exc.code == 429:
                if attempt < attempts:
                    if retry_after is not None:
                        wait = round(retry_after + random.uniform(0.0, 0.5), 2)
                    else:
                        wait = round(
                            backoff_with_jitter(attempt, base=20.0, cap=120.0, jitter_min=0.5, jitter_max=2.5),
                            2,
                        )
                    log_error(
                        f"Limite da API atingido (HTTP 429); tentativa {attempt}/{attempts}, aguardando {wait:.2f}s..."
                    )
                    time.sleep(wait)
                    continue
                raise SyncError(
                    "rate_limit",
                    f"HTTP 429 (Limite de requisições excedido após {attempts} tentativas) em {safe_url}",
                ) from exc

            if exc.code >= 500:
                if attempt < attempts:
                    base_wait = backoff_with_jitter(attempt, base=2.0, cap=60.0)
                    wait = round(max(base_wait, retry_after or 0.0), 2)
                    log_error(
                        f"Erro {exc.code} no servidor; tentativa {attempt}/{attempts}, retentando em {wait:.2f}s..."
                    )
                    time.sleep(wait)
                    continue
                raise SyncError(
                    "server_error",
                    f"HTTP {exc.code} (Erro no servidor após {attempts} tentativas) em {safe_url}",
                ) from exc

            raise SyncError("http_error", f"HTTP {exc.code} em {safe_url}") from exc

        except (urllib.error.URLError, TimeoutError, socket.timeout, http.client.HTTPException, ssl.SSLError, OSError) as exc:
            timeout_err = is_timeout_exception(exc)
            classification = "timeout" if timeout_err else "network_error"
            if attempt < attempts:
                wait = round(backoff_with_jitter(attempt, base=2.0, cap=60.0), 2)
                log_error(
                    f"Tentativa {attempt}/{attempts} falhou [{classification}] ({exc}); aguardando {wait:.2f}s..."
                )
                time.sleep(wait)
                continue
            label = "Timeout na consulta" if timeout_err else "Falha de conexão"
            raise SyncError(classification, f"{label} com {safe_url}: {sanitize_log_text(exc)}") from exc

    raise SyncError("network_error", f"Não foi possível consultar {safe_url}")


def canonical_steam_guid(value: Any) -> str:
    guid = str(value or "").strip()
    return guid if re.fullmatch(r"\d{17}", guid) else ""


def stable_driver_id(guid: Any, name: Any) -> str:
    source = canonical_steam_guid(guid)
    if not source:
        source = re.sub(r"[^A-Z0-9]", "", str(name or "").upper()) or "PILOTO-SEM-ID"
    digest = hashlib.sha256(source.encode("utf-8")).hexdigest()[:20]
    return f"driver-{digest}"


def normalized_seen_at(value: Any) -> str:
    parsed = parse_date(str(value or ""))
    return (parsed or datetime.now(timezone.utc)).isoformat()


def capture_driver_identity(guid: Any, name: Any, seen_at: Any) -> tuple[str, str]:
    clean_name = str(name or "Piloto sem nome").strip() or "Piloto sem nome"
    steam_guid = canonical_steam_guid(guid)
    driver_id = stable_driver_id(steam_guid, clean_name)

    if not steam_guid:
        FALLBACK_DRIVER_IDS.add(driver_id)
        return driver_id, "name_fallback"

    seen = normalized_seen_at(seen_at)
    record = IDENTITIES.get(driver_id)
    if record is None:
        record = {
            "driver_id": driver_id,
            "steam_guid": steam_guid,
            "display_name": clean_name,
            "first_seen": seen,
            "last_seen": seen,
            "aliases": [clean_name],
        }
        IDENTITIES[driver_id] = record
    else:
        if seen < str(record["first_seen"]):
            record["first_seen"] = seen
        if seen >= str(record["last_seen"]):
            record["last_seen"] = seen
            record["display_name"] = clean_name
        if clean_name not in record["aliases"]:
            record["aliases"].append(clean_name)

    return driver_id, "steam_guid"


def sanitize_result(row: dict[str, Any], seen_at: Any) -> dict[str, Any]:
    name = str(row.get("DriverName") or "Piloto sem nome")
    driver_id, identity_type = capture_driver_identity(row.get("DriverGuid"), name, seen_at)
    return {
        "DriverId": driver_id,
        "IdentityType": identity_type,
        "DriverName": name,
        "BestLap": int(row.get("BestLap") or 0),
        "TotalTime": int(row.get("TotalTime") or 0),
        "NumLaps": int(row.get("NumLaps") or 0),
        "GridPosition": row.get("GridPosition"),
        "CarModel": str(row.get("CarModel") or ""),
        "Disqualified": bool(row.get("Disqualified")),
        "HasPenalty": bool(row.get("HasPenalty")),
    }


def sanitize_lap(lap: dict[str, Any], seen_at: Any) -> dict[str, Any] | None:
    name = str(lap.get("DriverName") or "Piloto sem nome")
    try:
        lap_time = int(lap.get("LapTime") or 0)
    except (TypeError, ValueError):
        lap_time = 0
    if lap_time <= 0:
        return None

    raw_cuts = lap.get("Cuts")
    try:
        cuts = int(raw_cuts) if raw_cuts is not None else None
    except (TypeError, ValueError):
        cuts = None

    sectors_raw = lap.get("Sectors") if isinstance(lap.get("Sectors"), list) else []
    sectors: list[int] = []
    for value in sectors_raw[:3]:
        try:
            sectors.append(max(0, int(value or 0)))
        except (TypeError, ValueError):
            sectors.append(0)

    timestamp = lap.get("Timestamp")
    try:
        timestamp = int(timestamp) if timestamp is not None else None
    except (TypeError, ValueError):
        timestamp = None

    driver_id, identity_type = capture_driver_identity(lap.get("DriverGuid"), name, seen_at)
    return {
        "DriverId": driver_id,
        "IdentityType": identity_type,
        "DriverName": name,
        "LapTime": lap_time,
        "Cuts": cuts,
        "Sectors": sectors,
        "Timestamp": timestamp,
        "CarModel": str(lap.get("CarModel") or ""),
        "Tyre": str(lap.get("Tyre") or ""),
    }


def sanitize_driver(driver: Any, seen_at: Any) -> dict[str, Any]:
    if not isinstance(driver, dict):
        driver_id, identity_type = capture_driver_identity("", "", seen_at)
        return {"Id": driver_id, "IdentityType": identity_type, "Name": ""}
    name = str(driver.get("Name") or "")
    driver_id, identity_type = capture_driver_identity(driver.get("Guid"), name, seen_at)
    return {"Id": driver_id, "IdentityType": identity_type, "Name": name}


def sanitize_event(event: dict[str, Any], seen_at: Any) -> dict[str, Any] | None:
    event_type = str(event.get("Type") or "")
    if event_type not in {"COLLISION_WITH_CAR", "COLLISION_WITH_ENV"}:
        return None
    position = event.get("WorldPosition") if isinstance(event.get("WorldPosition"), dict) else {}
    return {
        "Type": event_type,
        "Timestamp": event.get("Timestamp"),
        "AfterSessionEnd": bool(event.get("AfterSessionEnd")),
        "CarId": event.get("CarId"),
        "OtherCarId": event.get("OtherCarId"),
        "Driver": sanitize_driver(event.get("Driver"), seen_at),
        "OtherDriver": sanitize_driver(event.get("OtherDriver"), seen_at),
        "WorldPosition": {
            "X": position.get("X", 0),
            "Y": position.get("Y", 0),
            "Z": position.get("Z", 0),
        },
    }


def sanitize_race(raw: dict[str, Any], metadata: dict[str, Any]) -> dict[str, Any]:
    results = raw.get("Result") if isinstance(raw.get("Result"), list) else []
    laps = raw.get("Laps") if isinstance(raw.get("Laps"), list) else []
    events = raw.get("Events") if isinstance(raw.get("Events"), list) else []
    seen_at = raw.get("Date") or metadata.get("date") or datetime.now(timezone.utc).isoformat()
    clean_laps = [
        item
        for lap in laps
        if isinstance(lap, dict) and (item := sanitize_lap(lap, seen_at))
    ]
    clean_events = [
        item
        for event in events
        if isinstance(event, dict) and (item := sanitize_event(event, seen_at))
    ]
    return {
        "Type": "RACE",
        "Date": seen_at,
        "SessionFile": raw.get("SessionFile")
        or Path(str(metadata.get("results_json_url", "resultado"))).stem,
        "TrackName": raw.get("TrackName")
        or metadata.get("track")
        or "pista_desconhecida",
        "TrackConfig": raw.get("TrackConfig") or metadata.get("track_layout"),
        "Result": [sanitize_result(row, seen_at) for row in results if isinstance(row, dict)],
        "Laps": clean_laps,
        "Events": clean_events,
    }


def private_identity_payload(generated_at: str) -> dict[str, Any]:
    drivers = []
    for driver_id in sorted(IDENTITIES):
        record = dict(IDENTITIES[driver_id])
        record["aliases"] = sorted(
            set(str(alias) for alias in record.get("aliases", []) if str(alias).strip())
        )
        drivers.append(record)
    return {
        "ok": True,
        "generated_at": generated_at,
        "source": "acsm-github-actions",
        "drivers": drivers,
    }


def identity_content_without_timestamp(payload: dict[str, Any]) -> str:
    comparable = dict(payload)
    comparable.pop("generated_at", None)
    return json.dumps(
        comparable, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def identity_bundle_key_bytes() -> bytes:
    if not IDENTITY_BUNDLE_KEY:
        raise SyncError(
            "aes_key_missing",
            "Configure o secret IDENTITY_INGEST_KEY usado como chave do bundle privado.",
        )
    return hashlib.sha256(IDENTITY_BUNDLE_KEY.encode("utf-8")).digest()


def decrypt_identity_bundle(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    if not IDENTITY_BUNDLE_KEY:
        if IDENTITY_BUNDLE_REQUIRED:
            raise SyncError(
                "aes_key_missing",
                "Chave do bundle de identidades não configurada para ler o arquivo existente.",
            )
        return None
    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SyncError(
            "identity_bundle_corrupted",
            "Bundle de identidades existente está corrompido ou ilegível; preservação mantida sem sobrescrever.",
        ) from exc

    if not isinstance(bundle, dict) or int(bundle.get("version") or 0) != 1:
        raise SyncError(
            "identity_bundle_corrupted",
            "Formato ou versão inválida no bundle de identidades existente; preservação mantida sem sobrescrever.",
        )

    try:
        nonce = base64.b64decode(str(bundle.get("nonce") or ""), validate=True)
        ciphertext = base64.b64decode(
            str(bundle.get("ciphertext") or ""), validate=True
        )
        tag = base64.b64decode(str(bundle.get("tag") or ""), validate=True)
        plaintext = AESGCM(identity_bundle_key_bytes()).decrypt(
            nonce, ciphertext + tag, IDENTITY_BUNDLE_AAD
        )
        payload = json.loads(plaintext.decode("utf-8"))
    except (InvalidTag, ValueError, TypeError, json.JSONDecodeError) as exc:
        raise SyncError(
            "aes_key_invalid",
            "Chave AES inválida ou falha de integridade ao descriptografar bundle de identidades; preservação mantida sem sobrescrever.",
        ) from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("drivers"), list):
        raise SyncError(
            "identity_bundle_corrupted",
            "Conteúdo interno inválido no bundle de identidades existente.",
        )
    return payload


def load_existing_identities() -> None:
    """Preserva identidades conhecidas carregando o bundle anterior se existente."""
    if not IDENTITY_BUNDLE_KEY:
        if IDENTITY_BUNDLE_REQUIRED:
            raise SyncError(
                "aes_key_missing",
                "Chave do bundle de identidades não configurada.",
            )
        return
    if not IDENTITY_BUNDLE_OUTPUT.exists():
        return
    previous = decrypt_identity_bundle(IDENTITY_BUNDLE_OUTPUT)
    if isinstance(previous, dict) and isinstance(previous.get("drivers"), list):
        for record in previous["drivers"]:
            if isinstance(record, dict):
                driver_id = record.get("driver_id")
                if driver_id:
                    IDENTITIES[driver_id] = record
        print(f"Identidades prévias carregadas: {len(IDENTITIES)}")


def prepare_identity_bundle_text(payload: dict[str, Any]) -> str | None:
    if not IDENTITY_BUNDLE_KEY:
        message = "Chave do bundle de identidades não configurada."
        if IDENTITY_BUNDLE_REQUIRED:
            raise SyncError("aes_key_missing", message)
        log_error(f"Aviso: {message}")
        return None

    previous = decrypt_identity_bundle(IDENTITY_BUNDLE_OUTPUT)
    if (
        previous is not None
        and identity_content_without_timestamp(previous)
        == identity_content_without_timestamp(payload)
    ):
        print("Nenhuma mudança nas identidades capturadas.")
        return None

    plaintext = json.dumps(
        payload, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")
    nonce = os.urandom(12)
    sealed = AESGCM(identity_bundle_key_bytes()).encrypt(
        nonce, plaintext, IDENTITY_BUNDLE_AAD
    )
    ciphertext, tag = sealed[:-16], sealed[-16:]
    bundle = {
        "ok": True,
        "format": "exilados-gp-identity-bundle",
        "version": 1,
        "algorithm": "AES-256-GCM",
        "generated_at": payload.get("generated_at"),
        "driver_count": len(payload.get("drivers") or []),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
        "tag": base64.b64encode(tag).decode("ascii"),
    }
    return json.dumps(bundle, ensure_ascii=False, indent=2)


def write_identity_bundle(payload: dict[str, Any]) -> bool:
    bundle_text = prepare_identity_bundle_text(payload)
    if bundle_text is None:
        return False
    atomic_write_text(IDENTITY_BUNDLE_OUTPUT, bundle_text, encoding="utf-8")
    driver_count = len(payload.get("drivers") or [])
    print(
        f"Bundle privado atualizado: {IDENTITY_BUNDLE_OUTPUT} "
        f"({driver_count} identidades, conteúdo criptografado)"
    )
    return True


def _contains_forbidden_public_data(node: Any) -> str | None:
    if isinstance(node, dict):
        for key, value in node.items():
            if str(key).lower() in _FORBIDDEN_PUBLIC_KEYS:
                return f"chave proibida '{key}'"
            found = _contains_forbidden_public_data(value)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _contains_forbidden_public_data(item)
            if found:
                return found
    elif isinstance(node, str):
        if _STEAM_GUID_VALUE_RE.search(node):
            return "SteamID64 detectado em campo textual"
    return None


def validate_public_payload(payload: dict[str, Any]) -> str:
    """Valida o contrato público consumido pelo site e bloqueia qualquer vazamento de GUID."""
    if not isinstance(payload, dict) or payload.get("ok") is not True:
        raise SyncError("public_contract_error", "Payload público inválido: 'ok' deve ser true.")
    if payload.get("status") not in {"online", "empty_window"}:
        raise SyncError("public_contract_error", "Payload público inválido: 'status' desconhecido.")
    if not isinstance(payload.get("races"), list):
        raise SyncError("public_contract_error", "Payload público inválido: 'races' deve ser lista.")
    if payload.get("race_count") != len(payload["races"]):
        raise SyncError("public_contract_error", "Payload público inválido: 'race_count' inconsistente.")

    for idx, race in enumerate(payload["races"]):
        if not isinstance(race, dict):
            raise SyncError("public_contract_error", f"Corrida #{idx} inválida no payload público.")
        for required_key in ("Type", "Date", "SessionFile", "TrackName", "Result", "Laps", "Events"):
            if required_key not in race:
                raise SyncError(
                    "public_contract_error",
                    f"Campo obrigatório '{required_key}' ausente na corrida #{idx}.",
                )

    violation = _contains_forbidden_public_data(payload)
    if violation:
        raise SyncError(
            "guid_leak_prevented",
            f"Bloqueio de segurança: {violation} no payload público.",
        )

    serialized = json.dumps(payload, ensure_ascii=False, indent=2)
    if _STEAM_GUID_VALUE_RE.search(serialized):
        raise SyncError(
            "guid_leak_prevented",
            "Bloqueio de segurança: padrão de SteamID64 detectado no JSON público serializado.",
        )
    return serialized


def commit_outputs_with_rollback(
    bundle_text: str | None,
    races_text: str | None,
) -> tuple[bool, bool]:
    """Escreve bundle privado e JSON público atomicamente com rollback em caso de falha."""
    targets: list[tuple[Path, str]] = []
    if bundle_text is not None:
        targets.append((IDENTITY_BUNDLE_OUTPUT, bundle_text))
    if races_text is not None:
        targets.append((OUTPUT, races_text))

    if not targets:
        return False, False

    backups: dict[Path, bytes | None] = {}
    for path, _ in targets:
        backups[path] = path.read_bytes() if path.exists() else None

    written: list[Path] = []
    try:
        for path, content in targets:
            atomic_write_text(path, content, encoding="utf-8")
            written.append(path)
    except BaseException:
        for path in reversed(written):
            previous_bytes = backups.get(path)
            if previous_bytes is None:
                path.unlink(missing_ok=True)
            else:
                tmp_restore = path.with_suffix(f".rollback.{os.getpid()}.{time.time_ns()}")
                try:
                    tmp_restore.write_bytes(previous_bytes)
                    tmp_restore.replace(path)
                except BaseException:
                    tmp_restore.unlink(missing_ok=True)
        raise

    return bundle_text is not None, races_text is not None


def load_cached_races_by_session(output_path: Path = OUTPUT) -> dict[str, dict[str, Any]]:
    """Reaproveita corridas já sanitizadas em data/races.json para evitar redownloads no ACSM."""
    if not output_path.exists():
        return {}
    try:
        data = json.loads(output_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or data.get("ok") is not True or not isinstance(data.get("races"), list):
        return {}

    cached: dict[str, dict[str, Any]] = {}
    for race in data["races"]:
        if not isinstance(race, dict):
            continue
        session_file = str(race.get("SessionFile") or "").strip()
        results = race.get("Result")
        if (
            not session_file
            or not isinstance(results, list)
            or not results
            or "Events" not in race
            or "Laps" not in race
        ):
            continue
        if _contains_forbidden_public_data(race) is not None:
            continue
        cached[session_file] = race
        cached.setdefault(Path(session_file).stem, race)
    return cached


def fetch_recent_races() -> list[dict[str, Any]]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=DAYS)
    selected: dict[str, dict[str, Any]] = {}
    total_pages = 1

    for page in range(MAX_PAGES):
        if page >= total_pages:
            break

        query = urllib.parse.urlencode({"q": "", "page": page, "sort": "date"})
        listing = get_json(f"{REMOTE_BASE}/api/results/list.json?{query}")

        if page == 0:
            total_pages = max(1, min(MAX_PAGES, int(listing.get("num_pages") or 1)))

        items = listing.get("results") if isinstance(listing.get("results"), list) else []
        page_has_recent = False

        for item in items:
            if not isinstance(item, dict):
                continue
            date = parse_date(str(item.get("date") or ""))
            if date is None:
                continue
            if date >= cutoff:
                page_has_recent = True
            if date < cutoff or str(item.get("session_type") or "").upper() != "RACE":
                continue

            path = str(item.get("results_json_url") or "")
            if not re.fullmatch(r"/results/download/[A-Za-z0-9_.-]+\.json", path):
                continue

            selected[path] = item
            if len(selected) >= MAX_RACES:
                break

        if not page_has_recent or len(selected) >= MAX_RACES:
            break

    cached_by_session = load_cached_races_by_session(OUTPUT)
    races: list[dict[str, Any]] = []
    for path, metadata in selected.items():
        session_stem = Path(path).stem
        cached_race = cached_by_session.get(session_stem)
        if cached_race is not None:
            races.append(cached_race)
            continue
        raw = get_json(f"{REMOTE_BASE}{path}")
        clean = sanitize_race(raw, metadata)
        if clean["Result"]:
            races.append(clean)

    races.sort(
        key=lambda race: parse_date(str(race.get("Date") or ""))
        or datetime.min.replace(tzinfo=timezone.utc),
        reverse=True,
    )
    return races


def content_without_timestamp(payload: dict[str, Any]) -> str:
    comparable = dict(payload)
    comparable.pop("generated_at", None)
    return json.dumps(
        comparable, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def should_update_output(old: dict[str, Any], new: dict[str, Any]) -> bool:
    """Verifica se deve atualizar o arquivo.
    Atualiza se os dados mudaram OU se passaram mais de REFRESH_STALE_HOURS desde o último commit.
    Isso mantém a documentação recente e impede o bloqueio de 60 dias do GitHub Actions por inatividade.
    """
    if content_without_timestamp(old) != content_without_timestamp(new):
        return True
    old_generated = parse_date(str(old.get("generated_at") or ""))
    if old_generated is None:
        return True
    age = datetime.now(timezone.utc) - old_generated
    return age >= timedelta(hours=REFRESH_STALE_HOURS)


def check_output_delay_alert(
    output_path: Path = OUTPUT,
    alert_hours: float = STALE_ALERT_HOURS,
) -> tuple[bool, float | None]:
    """Verifica se o arquivo público está atrasado além de alert_hours."""
    if not output_path.exists():
        return True, None
    try:
        data = json.loads(output_path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return True, None
        generated = parse_date(str(data.get("generated_at") or ""))
        if generated is None:
            return True, None
        age_hours = max(0.0, (datetime.now(timezone.utc) - generated).total_seconds() / 3600.0)
        return age_hours >= alert_hours, round(age_hours, 2)
    except (OSError, json.JSONDecodeError):
        return True, None


def main() -> int:
    started_at = time.monotonic()
    try:
        load_existing_identities()
        races = fetch_recent_races()
        generated_at = datetime.now(timezone.utc).isoformat()

        identity_payload = private_identity_payload(generated_at)
        bundle_text = prepare_identity_bundle_text(identity_payload)

        status = "online" if races else "empty_window"
        payload = {
            "ok": True,
            "status": status,
            "generated_at": generated_at,
            "window_days": DAYS,
            "race_count": len(races),
            "identity_summary": {
                "steam_guid_captured": len(IDENTITIES),
                "name_fallback": len(FALLBACK_DRIVER_IDS),
                "raw_steam_ids_public": False,
            },
            "races": races,
        }

        races_text: str | None = validate_public_payload(payload)
        if OUTPUT.exists():
            try:
                old = json.loads(OUTPUT.read_text(encoding="utf-8"))
                if isinstance(old, dict) and not should_update_output(old, payload):
                    races_text = None
            except (OSError, json.JSONDecodeError):
                pass

        bundle_written, races_written = commit_outputs_with_rollback(bundle_text, races_text)

        if bundle_written:
            print(
                f"Bundle privado atualizado: {IDENTITY_BUNDLE_OUTPUT} "
                f"({len(identity_payload['drivers'])} identidades, conteúdo criptografado)"
            )
        if races_written:
            print(f"Arquivo atualizado: {OUTPUT} ({len(races)} corridas, status: {status})")
        else:
            print("Nenhuma mudança relevante nos resultados nem necessidade de keepalive.")

        delayed, age_hours = check_output_delay_alert(OUTPUT, STALE_ALERT_HOURS)
        duration_ms = int((time.monotonic() - started_at) * 1000)
        if delayed and age_hours is not None:
            delay_msg = (
                f"Alerta de atraso de atualização: carimbo público em {OUTPUT} tem {age_hours:.2f}h "
                f"(limite {STALE_ALERT_HOURS:.1f}h; keepalive configurado em {REFRESH_STALE_HOURS}h)."
            )
            print(delay_msg, file=sys.stderr)
            emit_gh_annotation("warning", delay_msg)

        print(
            f"[SYNC_STATUS] result=ok status={status} races={len(races)} "
            f"identities={len(IDENTITIES)} fallback={len(FALLBACK_DRIVER_IDS)} "
            f"public_updated={races_written} bundle_updated={bundle_written} "
            f"age_hours={age_hours if age_hours is not None else 'n/a'} "
            f"delay_alert={delayed} duration_ms={duration_ms}"
        )
        write_step_summary(
            "### Sincronização Exilados GP\n"
            f"- **Resultado:** sucesso (`{status}`)\n"
            f"- **Corridas na janela ({DAYS}d):** {len(races)}\n"
            f"- **Arquivo público atualizado:** {'sim' if races_written else 'não (sem alteração/keepalive)'}\n"
            f"- **Idade atual de `data/races.json`:** {age_hours if age_hours is not None else 'indisponível'} h\n"
            f"- **Alerta de atraso (> {STALE_ALERT_HOURS:.1f}h):** {'sim' if delayed else 'não'}\n"
        )
        return 0
    except KeyboardInterrupt:
        duration_ms = int((time.monotonic() - started_at) * 1000)
        log_error(
            f"Execução cancelada/interrompida (KeyboardInterrupt) após {duration_ms}ms; "
            "arquivos públicos preservados."
        )
        return 130
    except (SyncError, RuntimeError, ValueError, OSError) as error:
        classification = getattr(error, "classification", "runtime_error")
        safe_err = sanitize_log_text(error)
        delayed, age_hours = check_output_delay_alert(OUTPUT, STALE_ALERT_HOURS)
        duration_ms = int((time.monotonic() - started_at) * 1000)

        log_error(f"Erro [{classification}]: {safe_err}")
        if delayed:
            delay_msg = (
                f"Alerta de atraso de atualização após falha [{classification}]: "
                f"última atualização válida há {age_hours if age_hours is not None else 'indisponível'}h "
                f"(dados anteriores preservados)."
            )
            log_error(delay_msg)
            emit_gh_annotation("warning", delay_msg)
        emit_gh_annotation("error", f"Falha na coleta [{classification}]: {safe_err}")
        log_error(
            f"[SYNC_STATUS] result=error classification={classification} "
            f"age_hours={age_hours if age_hours is not None else 'n/a'} "
            f"delay_alert={delayed} duration_ms={duration_ms}"
        )
        write_step_summary(
            "### Sincronização Exilados GP — FALHA\n"
            f"- **Classificação:** `{classification}`\n"
            f"- **Detalhe sanitizado:** {safe_err}\n"
            f"- **Integridade de `data/races.json`:** preservada (sem sobrescrita)\n"
            f"- **Idade do último dado válido:** {age_hours if age_hours is not None else 'indisponível'} h\n"
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
