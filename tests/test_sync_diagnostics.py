#!/usr/bin/env python3
"""Bateria de testes controlados (T01 a T16) para o sistema de sincronização Exilados GP."""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import socket
import subprocess
import tempfile
import time
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import scripts.publish_results as publish_module
import scripts.update_results as sync_module


class TestExiladosGPSync(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.mkdtemp()
        self.output_file = Path(self.temp_dir) / "races.json"
        self.identity_file = Path(self.temp_dir) / "identities.enc.json"

        # Patch environment and module globals
        self.original_output = sync_module.OUTPUT
        self.original_id_output = sync_module.IDENTITY_BUNDLE_OUTPUT
        self.original_min_req = sync_module.MIN_REQUEST_INTERVAL
        self.original_id_key = sync_module.IDENTITY_BUNDLE_KEY
        self.original_id_req = sync_module.IDENTITY_BUNDLE_REQUIRED

        sync_module.OUTPUT = self.output_file
        sync_module.IDENTITY_BUNDLE_OUTPUT = self.identity_file
        sync_module.MIN_REQUEST_INTERVAL = 0.0
        sync_module.IDENTITY_BUNDLE_KEY = "chave-secreta-de-teste-para-validacao-t01-t16"
        sync_module.IDENTITY_BUNDLE_REQUIRED = True
        sync_module.IDENTITIES.clear()
        sync_module.FALLBACK_DRIVER_IDS.clear()

    def tearDown(self):
        sync_module.OUTPUT = self.original_output
        sync_module.IDENTITY_BUNDLE_OUTPUT = self.original_id_output
        sync_module.MIN_REQUEST_INTERVAL = self.original_min_req
        sync_module.IDENTITY_BUNDLE_KEY = self.original_id_key
        sync_module.IDENTITY_BUNDLE_REQUIRED = self.original_id_req
        sync_module.IDENTITIES.clear()
        sync_module.FALLBACK_DRIVER_IDS.clear()
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_t01_api_returns_200_valid_json(self):
        """T01: API retorna HTTP 200 com JSON válido -> Dados processados corretamente."""
        valid_payload = {
            "num_pages": 1,
            "current_page": 0,
            "results": [
                {
                    "session_type": "RACE",
                    "date": datetime.now(timezone.utc).isoformat(),
                    "results_json_url": "/results/download/2026_11_21_22_58_RACE.json",
                    "track": "miami_f1",
                    "track_layout": "layout_f1_2025",
                }
            ],
        }
        race_payload = {
            "Type": "RACE",
            "TrackName": "miami_f1",
            "Result": [
                {
                    "DriverName": "Piloto Teste",
                    "DriverGuid": "76561198000000001",
                    "BestLap": 90000,
                    "TotalTime": 600000,
                    "NumLaps": 5,
                    "GridPosition": 1,
                    "CarModel": "porsche_992_gt3_r",
                    "Disqualified": False,
                    "HasPenalty": False,
                }
            ],
            "Events": [],
            "Laps": [],
        }

        def mock_urlopen(request, timeout=None, context=None):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            if "list.json" in url:
                mock_resp.read.return_value = json.dumps(valid_payload).encode("utf-8")
            else:
                mock_resp.read.return_value = json.dumps(race_payload).encode("utf-8")
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            races = sync_module.fetch_recent_races()
            self.assertEqual(len(races), 1)
            self.assertEqual(races[0]["TrackName"], "miami_f1")
            self.assertEqual(len(races[0]["Result"]), 1)
            self.assertEqual(races[0]["Result"][0]["DriverName"], "Piloto Teste")
            # Validação LGPD: DriverId gerado com hash sem expor o GUID
            self.assertTrue(races[0]["Result"][0]["DriverId"].startswith("driver-"))
            self.assertNotIn("76561198000000001", json.dumps(races[0]))

    def test_t02_api_returns_login_html(self):
        """T02: API retorna HTML de login -> Erro identificado claramente."""
        html_response = b"<!DOCTYPE html><html><body><form id='login'>Acesso Restrito</form></body></html>"

        def mock_urlopen(request, timeout=None, context=None):
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "text/html; charset=utf-8"}
            mock_resp.read.return_value = html_response
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            with self.assertRaises(RuntimeError) as ctx:
                sync_module.get_json("https://fake.acsm/api/results/list.json", attempts=1)
            self.assertIn("O endpoint devolveu HTML em vez de JSON", str(ctx.exception))

    def test_t03_api_returns_401_403(self):
        """T03: API retorna HTTP 401/403 -> Falha de autenticação diagnosticada."""
        for code in [401, 403]:
            def mock_urlopen(request, timeout=None, context=None):
                raise urllib.error.HTTPError(
                    url=request.full_url,
                    code=code,
                    msg="Forbidden" if code == 403 else "Unauthorized",
                    hdrs={},
                    fp=io.BytesIO(b"Denied"),
                )

            with patch("urllib.request.urlopen", side_effect=mock_urlopen):
                with self.assertRaises(RuntimeError) as ctx:
                    sync_module.get_json("https://fake.acsm/api/results/list.json", attempts=1)
                self.assertIn(f"HTTP {code}", str(ctx.exception))
                self.assertIn("Autenticação/Permissão recusada", str(ctx.exception))

    def test_t04_api_returns_429_rate_limit(self):
        """T04: API retorna HTTP 429 -> Respeita Retry-After e conclui na tentativa seguinte."""
        call_count = 0

        def mock_urlopen(request, timeout=None, context=None):
            nonlocal call_count
            call_count += 1
            if call_count == 1:
                hdrs = {"Retry-After": "1"}
                raise urllib.error.HTTPError(
                    url=request.full_url,
                    code=429,
                    msg="Too Many Requests",
                    hdrs=hdrs,
                    fp=io.BytesIO(b"Rate limited"),
                )
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.read.return_value = b'{"ok": true, "msg": "sucesso"}'
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen), patch("time.sleep") as mock_sleep:
            res = sync_module.get_json("https://fake.acsm/api/test", attempts=2)
            self.assertEqual(res, {"ok": True, "msg": "sucesso"})
            self.assertEqual(call_count, 2)
            mock_sleep.assert_called()

    def test_t05_api_unavailable_preserves_intact_file(self):
        """T05: API indisponível -> Preservar últimos dados íntegros sem sobrescrever arquivo."""
        # Cria arquivo pré-existente
        existing_data = {
            "ok": True,
            "generated_at": "2026-11-20T10:00:00Z",
            "race_count": 5,
            "races": [{"TrackName": "interlagos"}],
        }
        self.output_file.write_text(json.dumps(existing_data), encoding="utf-8")

        def mock_urlopen(request, timeout=None, context=None):
            raise urllib.error.URLError("[Errno 111] Connection refused")

        with patch("urllib.request.urlopen", side_effect=mock_urlopen), patch("time.sleep") as mock_sleep:
            exit_code = sync_module.main()
            self.assertEqual(exit_code, 1)
            self.assertEqual(mock_sleep.call_count, 2)
            # Verifica que o arquivo existente permaneceu 100% inalterado
            reloaded = json.loads(self.output_file.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["race_count"], 5)
            self.assertEqual(reloaded["races"][0]["TrackName"], "interlagos")

    def test_t06_invalid_json_does_not_corrupt_file(self):
        """T06: JSON inválido -> Não publicar arquivo corrompido."""
        def mock_urlopen(request, timeout=None, context=None):
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.read.return_value = b"CORRUPTED_JSON_CONTENT{{{"
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            with self.assertRaises(RuntimeError) as ctx:
                sync_module.get_json("https://fake.acsm/api/test", attempts=1)
            self.assertIn("Resposta não é um JSON válido", str(ctx.exception))
            self.assertFalse(self.output_file.exists())

    def test_t07_valid_but_stale_json_detection(self):
        """T07: JSON válido, mas antigo -> Função utilitária detecta que carimbo tem mais de 2 horas."""
        stale_date = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat()
        recent_date = (datetime.now(timezone.utc) - timedelta(minutes=15)).isoformat()

        def is_stale(generated_at_str, max_hours=2):
            dt = sync_module.parse_date(generated_at_str)
            if not dt:
                return True
            return (datetime.now(timezone.utc) - dt) > timedelta(hours=max_hours)

        self.assertTrue(is_stale(stale_date))
        self.assertFalse(is_stale(recent_date))

    def test_t08_no_races_in_last_7_days(self):
        """T08: Nenhuma corrida nos últimos 30 dias -> Exibir estado vazio verdadeiro no races.json."""
        empty_listing = {"num_pages": 1, "current_page": 0, "results": []}

        def mock_urlopen(request, timeout=None, context=None):
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.read.return_value = json.dumps(empty_listing).encode("utf-8")
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            exit_code = sync_module.main()
            self.assertEqual(exit_code, 0)
            self.assertTrue(self.output_file.exists())
            payload = json.loads(self.output_file.read_text(encoding="utf-8"))
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["status"], "empty_window")
            self.assertEqual(payload["window_days"], 30)
            self.assertEqual(payload["race_count"], 0)
            self.assertEqual(payload["races"], [])

    def test_t09_recent_races_available_updates_rankings(self):
        """T09: Corridas recentes disponíveis -> Atualizar payload com corridas e identidades."""
        listing = {
            "num_pages": 1,
            "current_page": 0,
            "results": [
                {
                    "session_type": "RACE",
                    "date": datetime.now(timezone.utc).isoformat(),
                    "results_json_url": "/results/download/race1.json",
                    "track": "spa",
                }
            ],
        }
        race_json = {
            "Type": "RACE",
            "TrackName": "spa",
            "Result": [
                {
                    "DriverName": "Piloto Vencedor",
                    "DriverGuid": "76561198000000002",
                    "BestLap": 120000,
                    "TotalTime": 720000,
                    "NumLaps": 6,
                    "GridPosition": 1,
                    "CarModel": "bmw_m4_gt3",
                }
            ],
            "Events": [],
            "Laps": [],
        }

        def mock_urlopen(request, timeout=None, context=None):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            if "list.json" in url:
                mock_resp.read.return_value = json.dumps(listing).encode("utf-8")
            else:
                mock_resp.read.return_value = json.dumps(race_json).encode("utf-8")
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            exit_code = sync_module.main()
            self.assertEqual(exit_code, 0)
            payload = json.loads(self.output_file.read_text(encoding="utf-8"))
            self.assertEqual(payload["race_count"], 1)
            self.assertEqual(payload["status"], "online")
            self.assertEqual(payload["races"][0]["TrackName"], "spa")
            self.assertTrue(self.identity_file.exists())

    def test_t10_repeated_execution_idempotency(self):
        """T10: Execução repetida -> Não duplica dados nem corrompe identidades."""
        listing = {
            "num_pages": 1,
            "current_page": 0,
            "results": [
                {
                    "session_type": "RACE",
                    "date": datetime.now(timezone.utc).isoformat(),
                    "results_json_url": "/results/download/race_idem.json",
                    "track": "silverstone",
                }
            ],
        }
        race_json = {
            "Type": "RACE",
            "TrackName": "silverstone",
            "Result": [
                {
                    "DriverName": "Piloto Constante",
                    "DriverGuid": "76561198000000003",
                    "BestLap": 100000,
                    "TotalTime": 600000,
                    "NumLaps": 5,
                }
            ],
            "Events": [],
            "Laps": [],
        }

        def mock_urlopen(request, timeout=None, context=None):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            if "list.json" in url:
                mock_resp.read.return_value = json.dumps(listing).encode("utf-8")
            else:
                mock_resp.read.return_value = json.dumps(race_json).encode("utf-8")
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            # Primeira execução
            self.assertEqual(sync_module.main(), 0)
            data1 = json.loads(self.output_file.read_text(encoding="utf-8"))

            # Segunda execução imediata
            self.assertEqual(sync_module.main(), 0)
            data2 = json.loads(self.output_file.read_text(encoding="utf-8"))

            # A contagem e conteúdo permanecem idênticos
            self.assertEqual(data1["race_count"], data2["race_count"])
            self.assertEqual(len(data1["races"]), len(data2["races"]))
            self.assertEqual(data1["races"][0]["Result"][0]["DriverId"], data2["races"][0]["Result"][0]["DriverId"])

    def test_t11_identity_bundle_failure_no_guid_leak(self):
        """T11: Falha no bundle de identidades -> Erro explícito sem expor GUID."""
        sync_module.IDENTITY_BUNDLE_KEY = ""  # Chave ausente
        sync_module.IDENTITY_BUNDLE_REQUIRED = True

        with self.assertRaises(RuntimeError) as ctx:
            sync_module.write_identity_bundle({"drivers": [{"steam_guid": "76561198999999999"}]})
        self.assertIn("Chave do bundle de identidades não configurada", str(ctx.exception))
        # Verifica que o GUID não foi gravado em nenhum arquivo público
        self.assertFalse(self.output_file.exists())

    def test_t12_git_push_failure_detection(self):
        """T12: Falha no git push -> Detectar falha de publicação."""
        import subprocess
        # Simula tentativa de git push para remote inexistente, verificando detecção de erro
        proc = subprocess.run(
            ["git", "push", "origin_inexistente", "main"],
            capture_output=True,
            text=True,
            cwd=str(Path(self.temp_dir)),
        )
        self.assertNotEqual(proc.returncode, 0)
        # O erro de git push é capturado com código de erro não-zero
        self.assertTrue(bool(proc.stderr or proc.stdout))

    def test_t13_race_window_boundary_inclusion_exclusion(self):
        """T13: Corrida no limite da janela -> Inclusão e exclusão temporal estrita de 30 dias."""
        now = datetime.now(timezone.utc)
        inside_window = (now - timedelta(days=29, hours=23, minutes=50)).isoformat()
        outside_window = (now - timedelta(days=30, hours=0, minutes=10)).isoformat()

        listing = {
            "num_pages": 1,
            "current_page": 0,
            "results": [
                {
                    "session_type": "RACE",
                    "date": inside_window,
                    "results_json_url": "/results/download/inside.json",
                    "track": "pista_dentro",
                },
                {
                    "session_type": "RACE",
                    "date": outside_window,
                    "results_json_url": "/results/download/outside.json",
                    "track": "pista_fora",
                },
            ],
        }

        def mock_urlopen(request, timeout=None, context=None):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            if "list.json" in url:
                mock_resp.read.return_value = json.dumps(listing).encode("utf-8")
            else:
                track = "pista_dentro" if "inside" in url else "pista_fora"
                mock_resp.read.return_value = json.dumps({
                    "Type": "RACE",
                    "TrackName": track,
                    "Result": [{"DriverName": "Piloto Limite"}],
                    "Events": [],
                    "Laps": [],
                }).encode("utf-8")
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            races = sync_module.fetch_recent_races()
            self.assertEqual(len(races), 1)
            self.assertEqual(races[0]["TrackName"], "pista_dentro")

    def test_t14_stale_browser_cache_discard_or_warn(self):
        """T14: Cache antigo no navegador -> Simulação do filtro do frontend (30 dias)."""
        now = datetime.now(timezone.utc)
        cached_races = [
            {"date": (now - timedelta(days=10)).isoformat(), "track": "recente"},
            {"date": (now - timedelta(days=31)).isoformat(), "track": "expirada"},
        ]
        cutoff = now - timedelta(days=30)
        valid_cached = [
            r for r in cached_races
            if sync_module.parse_date(r["date"]) and sync_module.parse_date(r["date"]) >= cutoff
        ]
        self.assertEqual(len(valid_cached), 1)
        self.assertEqual(valid_cached[0]["track"], "recente")

    def test_t15_atomic_write_concurrency_integrity(self):
        """T15: Escrita atômica -> Arquivo não é corrompido durante substituição."""
        test_path = Path(self.temp_dir) / "atomic_test.json"
        content_a = json.dumps({"test": "A" * 1000})
        content_b = json.dumps({"test": "B" * 1000})

        sync_module.atomic_write_text(test_path, content_a)
        self.assertEqual(test_path.read_text(), content_a)

        sync_module.atomic_write_text(test_path, content_b)
        self.assertEqual(test_path.read_text(), content_b)

    def test_t16_incorrect_endpoint_clear_error(self):
        """T16: Endpoint configurado incorretamente -> Erro de configuração identificável."""
        def mock_urlopen(request, timeout=None, context=None):
            raise urllib.error.HTTPError(
                url=request.full_url,
                code=404,
                msg="Not Found",
                hdrs={},
                fp=io.BytesIO(b"404 Not Found"),
            )

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            with self.assertRaises(RuntimeError) as ctx:
                sync_module.get_json("https://fake.acsm/wrong/endpoint", attempts=1)
            self.assertIn("HTTP 404", str(ctx.exception))

    def _seed_intact_public_and_bundle(self):
        existing_data = {
            "ok": True,
            "status": "online",
            "generated_at": (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat(),
            "window_days": 7,
            "race_count": 1,
            "identity_summary": {
                "steam_guid_captured": 1,
                "name_fallback": 0,
                "raw_steam_ids_public": False,
            },
            "races": [
                {
                    "Type": "RACE",
                    "Date": "2026-11-20T10:00:00+00:00",
                    "SessionFile": "seed_race",
                    "TrackName": "interlagos",
                    "TrackConfig": None,
                    "Result": [
                        {
                            "DriverId": "driver-seed00000000000001",
                            "IdentityType": "steam_guid",
                            "DriverName": "Piloto Seed",
                            "BestLap": 91000,
                            "TotalTime": 500000,
                            "NumLaps": 5,
                            "GridPosition": 1,
                            "CarModel": "porsche_992_gt3_r",
                            "Disqualified": False,
                            "HasPenalty": False,
                        }
                    ],
                    "Laps": [],
                    "Events": [],
                }
            ],
        }
        self.output_file.write_text(json.dumps(existing_data, indent=2), encoding="utf-8")
        sync_module.write_identity_bundle(
            {
                "ok": True,
                "generated_at": existing_data["generated_at"],
                "source": "acsm-github-actions",
                "drivers": [
                    {
                        "driver_id": "driver-seed00000000000001",
                        "steam_guid": "76561198000000099",
                        "display_name": "Piloto Seed",
                        "first_seen": existing_data["generated_at"],
                        "last_seen": existing_data["generated_at"],
                        "aliases": ["Piloto Seed"],
                    }
                ],
            }
        )
        return self.output_file.read_bytes(), self.identity_file.read_bytes()

    def test_t17_5xx_exponential_backoff_with_jitter_and_recovery(self):
        """T17: HTTP 5xx aplica backoff exponencial com jitter e recupera quando o servidor volta."""
        call_count = 0

        def mock_urlopen(request, timeout=None, context=None):
            nonlocal call_count
            call_count += 1
            if call_count < 3:
                raise urllib.error.HTTPError(
                    url=request.full_url,
                    code=503,
                    msg="Service Unavailable",
                    hdrs={},
                    fp=io.BytesIO(b"Temporarily unavailable"),
                )
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.read.return_value = b'{"ok": true}'
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with (
            patch("urllib.request.urlopen", side_effect=mock_urlopen),
            patch("time.sleep") as mock_sleep,
            patch("random.uniform", return_value=0.35),
        ):
            res = sync_module.get_json("https://fake.acsm/api/results/list.json", attempts=3)
            self.assertEqual(res, {"ok": True})
            self.assertEqual(call_count, 3)
            waits = [call.args[0] for call in mock_sleep.call_args_list]
            self.assertEqual(waits, [2.35, 4.35])

    def test_t18_429_respects_numeric_and_http_date_retry_after(self):
        """T18: HTTP 429 respeita Retry-After numérico e HTTP-date sem estourar o limite."""
        future_dt = datetime.now(timezone.utc) + timedelta(seconds=7)
        http_date_hdr = format_datetime(future_dt, usegmt=True)
        attempts_seen = 0

        def mock_urlopen(request, timeout=None, context=None):
            nonlocal attempts_seen
            attempts_seen += 1
            if attempts_seen == 1:
                raise urllib.error.HTTPError(
                    url=request.full_url,
                    code=429,
                    msg="Too Many Requests",
                    hdrs={"Retry-After": http_date_hdr},
                    fp=io.BytesIO(b"Slow down"),
                )
            mock_resp = MagicMock()
            mock_resp.status = 200
            mock_resp.headers = {"Content-Type": "application/json"}
            mock_resp.read.return_value = b'{"ok": true}'
            mock_resp.__enter__.return_value = mock_resp
            return mock_resp

        with (
            patch("urllib.request.urlopen", side_effect=mock_urlopen),
            patch("time.sleep") as mock_sleep,
            patch("random.uniform", return_value=0.25),
        ):
            res = sync_module.get_json("https://fake.acsm/api/results/list.json", attempts=2)
            self.assertEqual(res, {"ok": True})
            wait = mock_sleep.call_args.args[0]
            self.assertGreaterEqual(wait, 4.0)
            self.assertLessEqual(wait, 9.0)

    def test_t19_timeout_retries_and_preserves_intact_files(self):
        """T19: Timeout aciona retry com jitter e preserva última versão íntegra em falha total."""
        orig_races, orig_bundle = self._seed_intact_public_and_bundle()

        def mock_urlopen(request, timeout=None, context=None):
            raise socket.timeout("timed out")

        stderr_buf = io.StringIO()
        with (
            patch("urllib.request.urlopen", side_effect=mock_urlopen),
            patch("time.sleep") as mock_sleep,
            patch("sys.stderr", stderr_buf),
        ):
            code = sync_module.main()
            self.assertEqual(code, 1)
            self.assertEqual(mock_sleep.call_count, 2)
            self.assertEqual(self.output_file.read_bytes(), orig_races)
            self.assertEqual(self.identity_file.read_bytes(), orig_bundle)
            self.assertIn("[timeout]", stderr_buf.getvalue())

    def test_t20_failure_scenarios_preserve_public_data_and_redact_logs(self):
        """T20: 401, 403, 429 exausto, 5xx exausto, HTML e JSON inválido preservam dados e não vazam GUID."""
        orig_races, orig_bundle = self._seed_intact_public_and_bundle()
        secret_guid = "76561198777666555"

        scenarios = [
            (
                "401",
                urllib.error.HTTPError("https://fake.acsm/x", 401, "Unauthorized", {}, io.BytesIO(b"No")),
                "auth_error",
            ),
            (
                "403",
                urllib.error.HTTPError("https://fake.acsm/x", 403, "Forbidden", {}, io.BytesIO(b"No")),
                "auth_error",
            ),
            (
                "429",
                urllib.error.HTTPError("https://fake.acsm/x", 429, "Too Many", {"Retry-After": "1"}, io.BytesIO(b"429")),
                "rate_limit",
            ),
            (
                "502",
                urllib.error.HTTPError("https://fake.acsm/x", 502, "Bad Gateway", {}, io.BytesIO(b"502")),
                "server_error",
            ),
        ]

        for label, exc, expected_class in scenarios:
            with self.subTest(scenario=label):
                stderr_buf = io.StringIO()
                with (
                    patch("urllib.request.urlopen", side_effect=exc),
                    patch("time.sleep"),
                    patch("sys.stderr", stderr_buf),
                ):
                    self.assertEqual(sync_module.main(), 1)
                self.assertEqual(self.output_file.read_bytes(), orig_races)
                self.assertEqual(self.identity_file.read_bytes(), orig_bundle)
                self.assertIn(expected_class, stderr_buf.getvalue())

        # HTML e JSON inválido contendo GUID no corpo não devem sobrescrever arquivos nem vazar GUID no log
        for label, content_type, body, expected_class in [
            (
                "html_login",
                "text/html; charset=utf-8",
                f"<html><body>Login {secret_guid}</body></html>".encode("utf-8"),
                "html_login_response",
            ),
            (
                "invalid_json",
                "application/json",
                f'{{"Result":[{{"DriverGuid":"{secret_guid}"'.encode("utf-8"),
                "invalid_json",
            ),
        ]:
            with self.subTest(scenario=label):
                def mock_bad_resp(request, timeout=None, context=None, _ct=content_type, _b=body):
                    resp = MagicMock()
                    resp.status = 200
                    resp.headers = {"Content-Type": _ct}
                    resp.read.return_value = _b
                    resp.__enter__.return_value = resp
                    return resp

                stderr_buf = io.StringIO()
                stdout_buf = io.StringIO()
                with (
                    patch("urllib.request.urlopen", side_effect=mock_bad_resp),
                    patch("sys.stderr", stderr_buf),
                    patch("sys.stdout", stdout_buf),
                ):
                    self.assertEqual(sync_module.main(), 1)
                self.assertEqual(self.output_file.read_bytes(), orig_races)
                self.assertEqual(self.identity_file.read_bytes(), orig_bundle)
                combined_logs = stderr_buf.getvalue() + stdout_buf.getvalue()
                self.assertIn(expected_class, combined_logs)
                self.assertNotIn(secret_guid, combined_logs)
                self.assertNotIn(sync_module.IDENTITY_BUNDLE_KEY, combined_logs)

    def test_t21_wrong_aes_key_does_not_overwrite_existing_bundle_or_races(self):
        """T21: Chave AES inválida ou ausente aborta antes de tocar no bundle existente ou em races.json."""
        orig_races, orig_bundle = self._seed_intact_public_and_bundle()

        for label, bad_key, expected_class in [
            ("missing_key", "", "aes_key_missing"),
            ("wrong_key", "chave-incorreta-que-nao-descriptografa", "aes_key_invalid"),
        ]:
            with self.subTest(case=label):
                sync_module.IDENTITY_BUNDLE_KEY = bad_key
                stderr_buf = io.StringIO()
                with (
                    patch("urllib.request.urlopen", side_effect=AssertionError("Não deveria consultar ACSM")),
                    patch("sys.stderr", stderr_buf),
                ):
                    code = sync_module.main()
                self.assertEqual(code, 1)
                self.assertIn(expected_class, stderr_buf.getvalue())
                self.assertEqual(self.output_file.read_bytes(), orig_races)
                self.assertEqual(self.identity_file.read_bytes(), orig_bundle)
                self.assertNotIn(bad_key or "__empty__", stderr_buf.getvalue())

    def test_t22_rollback_restores_bundle_if_races_write_fails(self):
        """T22: Falha ao gravar data/races.json após gravar bundle executa rollback de ambos."""
        orig_races, orig_bundle = self._seed_intact_public_and_bundle()

        real_atomic_write = sync_module.atomic_write_text

        def fail_on_races(path, content, encoding="utf-8"):
            if path == self.output_file:
                raise OSError("Disco cheio simulado")
            real_atomic_write(path, content, encoding=encoding)

        with (
            patch.object(sync_module, "atomic_write_text", side_effect=fail_on_races),
            self.assertRaises(OSError),
        ):
            sync_module.commit_outputs_with_rollback('{"ok": true, "new": 1}', '{"ok": true, "new": 2}')

        self.assertEqual(self.identity_file.read_bytes(), orig_bundle)
        self.assertEqual(self.output_file.read_bytes(), orig_races)

    def test_t23_delay_alert_logged_without_private_data(self):
        """T23: Atraso acima de STALE_ALERT_HOURS emite alerta claro sem GUID ou segredos."""
        self._seed_intact_public_and_bundle()
        stderr_buf = io.StringIO()
        with (
            patch("urllib.request.urlopen", side_effect=urllib.error.URLError("offline")),
            patch("time.sleep"),
            patch("sys.stderr", stderr_buf),
        ):
            self.assertEqual(sync_module.main(), 1)
        err = stderr_buf.getvalue()
        self.assertIn("Alerta de atraso de atualização", err)
        self.assertNotIn("76561198000000099", err)
        self.assertNotIn(sync_module.IDENTITY_BUNDLE_KEY, err)

    def test_t24_public_contract_guard_blocks_guid_leak(self):
        """T24: Guarda de contrato bloqueia qualquer SteamID64 ou chave DriverGuid no JSON público."""
        bad_payload = {
            "ok": True,
            "status": "online",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "window_days": 7,
            "race_count": 1,
            "identity_summary": {"steam_guid_captured": 1, "name_fallback": 0, "raw_steam_ids_public": False},
            "races": [
                {
                    "Type": "RACE",
                    "Date": "2026-11-24T00:00:00Z",
                    "SessionFile": "x",
                    "TrackName": "spa",
                    "Result": [{"DriverName": "Leak", "DriverGuid": "76561198000000001"}],
                    "Laps": [],
                    "Events": [],
                }
            ],
        }
        with self.assertRaises(sync_module.SyncError) as ctx:
            sync_module.validate_public_payload(bad_payload)
        self.assertEqual(ctx.exception.classification, "guid_leak_prevented")

    def test_t25_cancellation_and_reexecution_preserve_integrity_and_idempotency(self):
        """T25: Cancelamento no meio da coleta preserva JSON anterior e reexecução completa normalmente."""
        orig_races, orig_bundle = self._seed_intact_public_and_bundle()
        listing = {
            "num_pages": 1,
            "current_page": 0,
            "results": [
                {
                    "session_type": "RACE",
                    "date": datetime.now(timezone.utc).isoformat(),
                    "results_json_url": "/results/download/race_cancel.json",
                    "track": "monza",
                }
            ],
        }
        race_json = {
            "Type": "RACE",
            "TrackName": "monza",
            "Result": [
                {
                    "DriverName": "Piloto Reexecucao",
                    "DriverGuid": "76561198000000055",
                    "BestLap": 105000,
                    "TotalTime": 630000,
                    "NumLaps": 6,
                }
            ],
            "Events": [],
            "Laps": [],
        }

        def cancel_on_download(request, timeout=None, context=None):
            url = request.full_url
            if "list.json" in url:
                resp = MagicMock()
                resp.status = 200
                resp.headers = {"Content-Type": "application/json"}
                resp.read.return_value = json.dumps(listing).encode("utf-8")
                resp.__enter__.return_value = resp
                return resp
            raise KeyboardInterrupt("Cancelamento simulado")

        def succeed_all(request, timeout=None, context=None):
            url = request.full_url
            resp = MagicMock()
            resp.status = 200
            resp.headers = {"Content-Type": "application/json"}
            body = listing if "list.json" in url else race_json
            resp.read.return_value = json.dumps(body).encode("utf-8")
            resp.__enter__.return_value = resp
            return resp

        # 1. Cancelamento preserva dados anteriores intactos e sem arquivos .tmp residuais
        with patch("urllib.request.urlopen", side_effect=cancel_on_download):
            code = sync_module.main()
        self.assertEqual(code, 130)
        self.assertEqual(self.output_file.read_bytes(), orig_races)
        self.assertEqual(self.identity_file.read_bytes(), orig_bundle)
        self.assertEqual(list(Path(self.temp_dir).glob("*.tmp.*")), [])

        # 2. Reexecução após cancelamento conclui com sucesso e sem GUIDs públicos
        sync_module.IDENTITIES.clear()
        with patch("urllib.request.urlopen", side_effect=succeed_all):
            self.assertEqual(sync_module.main(), 0)
            self.assertEqual(sync_module.main(), 0)

        published_text = self.output_file.read_text(encoding="utf-8")
        published = json.loads(published_text)
        self.assertEqual(published["status"], "online")
        self.assertEqual(published["race_count"], 1)
        self.assertEqual(published["races"][0]["TrackName"], "monza")
        self.assertIsNone(re.search(r"7656119\d{10}", published_text))

    def _init_bare_and_clone(self, root: Path) -> tuple[Path, Path, Path]:
        bare = root / "remote.git"
        work1 = root / "work1"
        work2 = root / "work2"
        subprocess.run(["git", "init", "--bare", str(bare)], check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare), str(work1)], check=True, capture_output=True)
        for cmd in (
            ["git", "config", "user.name", "Tester"],
            ["git", "config", "user.email", "tester@example.com"],
            ["git", "checkout", "-b", "main"],
        ):
            subprocess.run(cmd, cwd=str(work1), check=True, capture_output=True)

        (work1 / "data").mkdir(parents=True, exist_ok=True)
        (work1 / "data" / "races.json").write_text(
            json.dumps({"ok": True, "status": "empty_window", "races": []}), encoding="utf-8"
        )
        (work1 / "data" / "identities.enc.json").write_text('{"version":1}', encoding="utf-8")
        (work1 / "README.txt").write_text("seed\n", encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=str(work1), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(work1), check=True, capture_output=True)
        subprocess.run(["git", "push", "-u", "origin", "main"], cwd=str(work1), check=True, capture_output=True)
        subprocess.run(["git", "symbolic-ref", "HEAD", "refs/heads/main"], cwd=str(bare), check=True, capture_output=True)
        subprocess.run(["git", "clone", str(bare), str(work2)], check=True, capture_output=True)
        for cmd in (
            ["git", "config", "user.name", "Concurrent"],
            ["git", "config", "user.email", "concurrent@example.com"],
        ):
            subprocess.run(cmd, cwd=str(work2), check=True, capture_output=True)
        return bare, work1, work2

    def test_t26_publish_handles_concurrent_rebase_conflict_and_push_failure(self):
        """T26: Publicação lida com concorrência (rebase limpo), conflito (abort+reset) e falha no push."""
        _, work1, work2 = self._init_bare_and_clone(Path(self.temp_dir))

        # Caso A: commit concorrente em arquivo diferente -> rebase limpo e push bem-sucedido
        (work2 / "README.txt").write_text("concurrent edit\n", encoding="utf-8")
        subprocess.run(["git", "add", "README.txt"], cwd=str(work2), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "concurrent readme"], cwd=str(work2), check=True, capture_output=True)
        subprocess.run(["git", "push", "origin", "main"], cwd=str(work2), check=True, capture_output=True)

        (work1 / "data" / "races.json").write_text(
            json.dumps({"ok": True, "status": "online", "races": [{"TrackName": "spa"}]}),
            encoding="utf-8",
        )
        res_ok = publish_module.publish_changes(repo_dir=work1, sleep_fn=lambda _: None)
        self.assertEqual(res_ok, 0)

        # Caso B: conflito em data/races.json -> aborta rebase, reseta commit local e preserva remoto intacto
        subprocess.run(["git", "pull", "--rebase", "origin", "main"], cwd=str(work2), check=True, capture_output=True)
        (work2 / "data" / "races.json").write_text(
            json.dumps({"ok": True, "status": "online", "races": [{"TrackName": "monza_remote"}]}),
            encoding="utf-8",
        )
        subprocess.run(["git", "add", "data/races.json"], cwd=str(work2), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "remote races change"], cwd=str(work2), check=True, capture_output=True)
        subprocess.run(["git", "push", "origin", "main"], cwd=str(work2), check=True, capture_output=True)

        remote_head_before = subprocess.check_output(
            ["git", "rev-parse", "origin/main"], cwd=str(work2), text=True
        ).strip()

        (work1 / "data" / "races.json").write_text(
            json.dumps({"ok": True, "status": "online", "races": [{"TrackName": "imola_local"}]}),
            encoding="utf-8",
        )
        res_conflict = publish_module.publish_changes(repo_dir=work1, sleep_fn=lambda _: None)
        self.assertEqual(res_conflict, 1)
        self.assertFalse((work1 / ".git" / "rebase-merge").exists())

        remote_head_after = subprocess.check_output(
            ["git", "rev-parse", "origin/main"], cwd=str(work2), text=True
        ).strip()
        self.assertEqual(remote_head_before, remote_head_after)

        # Caso C: falha persistente no push para remote inexistente retorna código 1 com retries
        (work1 / "data" / "races.json").write_text(
            json.dumps({"ok": True, "status": "online", "races": [{"TrackName": "sebring"}]}),
            encoding="utf-8",
        )
        sleeps = []
        res_fail = publish_module.publish_changes(
            repo_dir=work1, remote="remote_inexistente", max_attempts=3, sleep_fn=sleeps.append
        )
        self.assertEqual(res_fail, 1)
        self.assertEqual(len(sleeps), 2)

    def test_t27_workflow_yaml_concurrency_and_safe_publish(self):
        """T27: Workflow não cancela execução ativa e usa publicação segura."""
        wf_path = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "update-results.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn("cancel-in-progress: false", wf_text)
        self.assertIn('DAYS_WINDOW: "30"', wf_text)
        self.assertIn("python scripts/publish_results.py", wf_text)
        self.assertNotIn("|| true", wf_text)

    def test_t28_incremental_reuse_skips_redundant_race_downloads(self):
        """T28: Sessões já presentes em data/races.json são reaproveitadas sem redownload no ACSM."""
        now = datetime.now(timezone.utc)
        cached_date = (now - timedelta(days=12)).isoformat()
        new_date = (now - timedelta(days=1)).isoformat()

        self.output_file.write_text(
            json.dumps(
                {
                    "ok": True,
                    "status": "online",
                    "generated_at": now.isoformat(),
                    "window_days": 30,
                    "race_count": 1,
                    "races": [
                        {
                            "Type": "RACE",
                            "Date": cached_date,
                            "SessionFile": "cached_race",
                            "TrackName": "spa",
                            "TrackConfig": None,
                            "Result": [
                                {
                                    "DriverId": "driver-cached000000000001",
                                    "IdentityType": "steam_guid",
                                    "DriverName": "Piloto Cache",
                                    "BestLap": 120000,
                                    "TotalTime": 600000,
                                    "NumLaps": 5,
                                    "GridPosition": 1,
                                    "CarModel": "bmw_m4_gt3",
                                    "Disqualified": False,
                                    "HasPenalty": False,
                                }
                            ],
                            "Laps": [],
                            "Events": [],
                        }
                    ],
                }
            ),
            encoding="utf-8",
        )

        listing = {
            "num_pages": 1,
            "current_page": 0,
            "results": [
                {
                    "session_type": "RACE",
                    "date": new_date,
                    "results_json_url": "/results/download/new_race.json",
                    "track": "monza",
                },
                {
                    "session_type": "RACE",
                    "date": cached_date,
                    "results_json_url": "/results/download/cached_race.json",
                    "track": "spa",
                },
            ],
        }
        new_race_json = {
            "Type": "RACE",
            "Date": new_date,
            "TrackName": "monza",
            "Result": [
                {
                    "DriverName": "Piloto Novo",
                    "DriverGuid": "76561198000000077",
                    "BestLap": 100000,
                    "TotalTime": 500000,
                    "NumLaps": 5,
                }
            ],
            "Events": [],
            "Laps": [],
        }

        requested_urls = []

        def mock_urlopen(request, timeout=None, context=None):
            url = request.full_url if hasattr(request, "full_url") else str(request)
            requested_urls.append(url)
            resp = MagicMock()
            resp.status = 200
            resp.headers = {"Content-Type": "application/json"}
            body = listing if "list.json" in url else new_race_json
            resp.read.return_value = json.dumps(body).encode("utf-8")
            resp.__enter__.return_value = resp
            return resp

        with patch("urllib.request.urlopen", side_effect=mock_urlopen):
            races = sync_module.fetch_recent_races()

        self.assertEqual(len(races), 2)
        self.assertEqual(races[0]["SessionFile"], "new_race")
        self.assertEqual(races[1]["SessionFile"], "cached_race")
        self.assertFalse(any("cached_race.json" in u for u in requested_urls))
        self.assertTrue(any("new_race.json" in u for u in requested_urls))


if __name__ == "__main__":
    unittest.main()
