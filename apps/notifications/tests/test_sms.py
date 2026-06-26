"""
Tests pour apps/notifications/sms.py.

On valide les 3 backends :
  - ConsoleSmsBackend : journalise sans appel réseau.
  - InMemorySmsBackend : stocke les envois en mémoire (test double).
  - TwilioSmsBackend : appelle l'API mockée.

Et la sélection automatique par ``get_sms_backend()``.
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from django.test import override_settings

from apps.notifications.sms import (
    ConsoleSmsBackend, InMemorySmsBackend, TwilioSmsBackend,
    _masquer_numero, _twilio_credentials_valides,
    envoyer_sms, get_sms_backend,
)

# Skip les tests Twilio si la lib n'est pas installée (cas dev minimal).
try:
    import twilio  # noqa: F401
    TWILIO_INSTALLE = True
except ImportError:
    TWILIO_INSTALLE = False

skip_si_pas_de_twilio = pytest.mark.skipif(
    not TWILIO_INSTALLE,
    reason="paquet 'twilio' non installé — pip install twilio",
)


# ──────────────────────────────────────────────────────────────────────────────
# ConsoleSmsBackend
# ──────────────────────────────────────────────────────────────────────────────

class TestConsoleSmsBackend:
    def test_envoyer_retourne_true(self):
        backend = ConsoleSmsBackend()
        assert backend.envoyer(destinataire="+221770000000", corps="Hello") is True

    def test_envoyer_long_corps_tronque_dans_log(self, caplog):
        backend = ConsoleSmsBackend()
        long_corps = "A" * 200
        with caplog.at_level("INFO", logger="votesafe.notifications.sms"):
            backend.envoyer(destinataire="+221770000000", corps=long_corps)
        # Le log doit contenir une ellipse marquant la troncature.
        assert any("…" in r.message for r in caplog.records)


# ──────────────────────────────────────────────────────────────────────────────
# InMemorySmsBackend (test double)
# ──────────────────────────────────────────────────────────────────────────────

class TestInMemorySmsBackend:
    def test_envoyer_stocke_le_message(self):
        backend = InMemorySmsBackend()
        backend.envoyer(destinataire="+221770000000", corps="Test message")
        assert backend.envois == [{"to": "+221770000000", "body": "Test message"}]

    def test_envoyer_plusieurs_accumule(self):
        backend = InMemorySmsBackend()
        backend.envoyer(destinataire="+221770000001", corps="m1")
        backend.envoyer(destinataire="+221770000002", corps="m2")
        assert len(backend.envois) == 2


# ──────────────────────────────────────────────────────────────────────────────
# TwilioSmsBackend (mocké — aucun appel réseau réel)
# ──────────────────────────────────────────────────────────────────────────────

@skip_si_pas_de_twilio
class TestTwilioSmsBackend:
    def test_envoyer_appelle_twilio_api(self):
        backend = TwilioSmsBackend()
        with patch("twilio.rest.Client") as MockClient:
            mock_message = MagicMock()
            mock_message.sid = "SM_TEST_SID"
            MockClient.return_value.messages.create.return_value = mock_message

            ok = backend.envoyer(destinataire="+221770000000", corps="Hello")

            assert ok is True
            MockClient.return_value.messages.create.assert_called_once()

    def test_envoyer_gere_erreur_twilio(self):
        from twilio.base.exceptions import TwilioException

        backend = TwilioSmsBackend()
        with patch("twilio.rest.Client") as MockClient:
            MockClient.return_value.messages.create.side_effect = TwilioException(
                "Test failure"
            )
            ok = backend.envoyer(destinataire="+221770000000", corps="Hello")
            assert ok is False


# ──────────────────────────────────────────────────────────────────────────────
# Auto-détection
# ──────────────────────────────────────────────────────────────────────────────

class TestAutoDetection:

    @override_settings(
        SMS_BACKEND="",
        TWILIO_ACCOUNT_SID="", TWILIO_AUTH_TOKEN="", TWILIO_FROM_NUMBER="",
    )
    def test_sans_creds_choisit_console(self):
        assert _twilio_credentials_valides() is False
        assert isinstance(get_sms_backend(), ConsoleSmsBackend)

    @skip_si_pas_de_twilio
    @override_settings(
        SMS_BACKEND="",
        TWILIO_ACCOUNT_SID="AC" + "0" * 32,  # 34 chars, commence par AC
        TWILIO_AUTH_TOKEN="real-token-not-test",
        TWILIO_FROM_NUMBER="+15551234567",
    )
    def test_avec_creds_valides_choisit_twilio(self):
        assert _twilio_credentials_valides() is True
        assert isinstance(get_sms_backend(), TwilioSmsBackend)

    @override_settings(
        SMS_BACKEND="",
        TWILIO_ACCOUNT_SID="AC" + "0" * 32,
        TWILIO_AUTH_TOKEN="test-token",  # valeur sandbox-bidon du conftest
        TWILIO_FROM_NUMBER="+15551234567",
    )
    def test_token_test_invalide_choisit_console(self):
        assert _twilio_credentials_valides() is False
        assert isinstance(get_sms_backend(), ConsoleSmsBackend)

    @override_settings(SMS_BACKEND="console")
    def test_explicite_console(self):
        assert isinstance(get_sms_backend(), ConsoleSmsBackend)

    @override_settings(SMS_BACKEND="memory")
    def test_explicite_memory(self):
        assert isinstance(get_sms_backend(), InMemorySmsBackend)

    @skip_si_pas_de_twilio
    @override_settings(SMS_BACKEND="twilio")
    def test_explicite_twilio(self):
        assert isinstance(get_sms_backend(), TwilioSmsBackend)


# ──────────────────────────────────────────────────────────────────────────────
# Façade envoyer_sms
# ──────────────────────────────────────────────────────────────────────────────

class TestFaçadeEnvoyerSms:

    @override_settings(SMS_BACKEND="memory")
    def test_envoyer_sms_passe_par_backend_courant(self):
        # On vide le backend en mémoire entre tests.
        from apps.notifications import sms as sms_module
        sms_module._in_memory_instance = None

        ok = envoyer_sms(destinataire="+221770000000", corps="Hello")
        assert ok is True
        backend = get_sms_backend()
        assert any(e["to"] == "+221770000000" for e in backend.envois)


# ──────────────────────────────────────────────────────────────────────────────
# Masquage des numéros dans les logs
# ──────────────────────────────────────────────────────────────────────────────

class TestMasquerNumero:
    def test_numero_long_masque(self):
        assert _masquer_numero("+221770000000") == "+221*****0000"

    def test_numero_court_completement_masque(self):
        assert _masquer_numero("123") == "***"
