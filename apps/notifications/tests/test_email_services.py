"""
Tests pour apps/notifications/email.py et services.notifier_inscription.
"""
from __future__ import annotations

import pytest
from django.core import mail

from apps.notifications.email import _masquer_email, envoyer_email
from apps.notifications.services import notifier_inscription
from core.crypto import chiffrer


# Backend test Django : capture les emails au lieu de les envoyer.
EMAIL_TEST_BACKEND = "django.core.mail.backends.locmem.EmailBackend"


@pytest.fixture(autouse=True)
def _email_backend_memoire(settings):
    """Force locmem email + memory SMS + ACTIVE l'envoi SMS pour les tests.

    En dev, NOTIFICATIONS_SMS_ENABLED=False par defaut (cf. settings/base.py).
    Pour tester la stack SMS, on l'active explicitement ici.
    """
    settings.EMAIL_BACKEND = EMAIL_TEST_BACKEND
    settings.SMS_BACKEND = "memory"
    settings.NOTIFICATIONS_SMS_ENABLED = True
    from apps.notifications import sms as sms_module
    sms_module._in_memory_instance = None
    yield


# ──────────────────────────────────────────────────────────────────────────────
# envoyer_email
# ──────────────────────────────────────────────────────────────────────────────

class TestEnvoyerEmail:

    def test_envoi_simple_txt(self):
        mail.outbox = []
        ok = envoyer_email(
            destinataire="alice@example.com",
            sujet="Bienvenue",
            template_txt="notifications/email/inscription.txt",
            contexte={"prenom": "Alice", "nom_bureau": "Ecole Medina"},
        )
        assert ok is True
        assert len(mail.outbox) == 1
        msg = mail.outbox[0]
        assert msg.to == ["alice@example.com"]
        assert msg.subject == "Bienvenue"
        assert "Alice" in msg.body
        assert "Ecole Medina" in msg.body

    def test_envoi_avec_alternative_html(self):
        mail.outbox = []
        ok = envoyer_email(
            destinataire="bob@example.com",
            sujet="Test",
            template_txt="notifications/email/inscription.txt",
            template_html="notifications/email/inscription.html",
            contexte={"prenom": "Bob", "nom_bureau": "Bureau X"},
        )
        assert ok is True
        msg = mail.outbox[0]
        # Le corps texte est attaché ; le HTML est en alternative.
        alternatives = dict(msg.alternatives) if msg.alternatives else {}
        assert any("text/html" in mime for mime in alternatives.values())

    def test_template_inexistant_retourne_false(self):
        mail.outbox = []
        ok = envoyer_email(
            destinataire="x@example.com",
            sujet="X",
            template_txt="notifications/email/inexistant.txt",
        )
        assert ok is False
        assert mail.outbox == []


# ──────────────────────────────────────────────────────────────────────────────
# Masquage de l'email dans les logs
# ──────────────────────────────────────────────────────────────────────────────

class TestMasquerEmail:
    def test_email_normal_masque(self):
        assert _masquer_email("john.doe@example.com") == "j*******@example.com"

    def test_email_court_partiellement(self):
        assert _masquer_email("a@x.com") == "*@x.com"

    def test_chaine_sans_arobase(self):
        assert _masquer_email("pas-un-email") == "***"


# ──────────────────────────────────────────────────────────────────────────────
# notifier_inscription : déchiffre, envoie, supprime
# ──────────────────────────────────────────────────────────────────────────────

class TestNotifierInscription:

    def test_email_envoye_avec_prenom_dechiffre(self):
        from apps.notifications import sms as sms_module
        sms_module._in_memory_instance = None
        mail.outbox = []

        result = notifier_inscription(
            email_chiffre=chiffrer("alice@example.com"),
            telephone_chiffre=chiffrer("+221770000000"),
            prenom_chiffre=chiffrer("Alice"),
            nom_bureau="Ecole Medina",
        )

        assert result["email"] is True
        assert len(mail.outbox) == 1
        assert "Alice" in mail.outbox[0].body
        assert "Ecole Medina" in mail.outbox[0].body

    def test_sms_envoye(self):
        from apps.notifications import sms as sms_module
        sms_module._in_memory_instance = None
        mail.outbox = []

        result = notifier_inscription(
            email_chiffre=chiffrer("bob@example.com"),
            telephone_chiffre=chiffrer("+221770000001"),
            prenom_chiffre=chiffrer("Bob"),
            nom_bureau="Bureau X",
        )

        assert result["sms"] is True
        backend = sms_module.get_sms_backend()
        assert any("Bob" in e["body"] for e in backend.envois)
        assert any(e["to"] == "+221770000001" for e in backend.envois)

    def test_sms_non_envoye_si_desactive(self, settings):
        """Quand NOTIFICATIONS_SMS_ENABLED=False, aucun SMS n'est tente."""
        settings.NOTIFICATIONS_SMS_ENABLED = False
        from apps.notifications import sms as sms_module
        sms_module._in_memory_instance = None
        mail.outbox = []

        result = notifier_inscription(
            email_chiffre=chiffrer("alice@example.com"),
            telephone_chiffre=chiffrer("+221770000000"),
            prenom_chiffre=chiffrer("Alice"),
            nom_bureau="Bureau X",
        )

        # Email envoye (canal principal), SMS skip.
        assert result["email"] is True
        assert result["sms"] is False
        # Aucun SMS n'a meme ete tente -> backend vide.
        backend = sms_module.get_sms_backend()
        assert backend.envois == []

    def test_pas_de_nin_dans_email(self):
        """Aucun email ne doit contenir le NIN ou d'autres PII directes."""
        from apps.notifications import sms as sms_module
        sms_module._in_memory_instance = None
        mail.outbox = []

        notifier_inscription(
            email_chiffre=chiffrer("alice@example.com"),
            telephone_chiffre=chiffrer("+221770000000"),
            prenom_chiffre=chiffrer("Alice"),
            nom_bureau="Ecole Medina",
        )

        msg = mail.outbox[0]
        # Pas de NIN, pas de date de naissance, pas de numero electeur.
        assert "1234567890" not in msg.body
        # Pas non plus le nom complet — seulement le prenom.
        assert "@example.com" not in msg.body  # email du destinataire pas reaffiche dans le corps
