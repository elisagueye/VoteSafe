"""
core/crypto.py — Module cryptographique central de VoteSafe.

CONTRAINTE D'ARCHITECTURE (règle non-négociable n°6) :
    TOUTE primitive cryptographique du projet passe par ce module.
    Aucun autre fichier ne doit importer directement `hashlib`, `hmac`,
    `secrets`, `bcrypt`, ou `cryptography.fernet`. Cela garantit :
      - Un point unique d'audit (une seule cible pour Bandit, pour la revue
        manuelle, et pour la rotation de clés).
      - L'impossibilité d'introduire silencieusement un algorithme faible
        ailleurs dans le code (SHA-1, MD5, secrets prévisibles, `==`
        sur des tokens, etc.).

Propriétés cryptographiques garanties par ce module :
    - Pseudonymisation NIN : irréversibilité computationnelle (HMAC-SHA256).
    - Chiffrement des champs : confidentialité + intégrité (AES-128-CBC + HMAC
      via Fernet, clé dérivée et authentifiée par la lib `cryptography`).
    - Mots de passe : résistance brute-force (bcrypt, rounds≥12).
    - Tokens et MAC : comparaison à temps constant (`hmac.compare_digest`).
    - Commitment scheme : `hiding` (nonce 256 bits) + `binding` (SHA-256).
    - Audit log : immuabilité par chaînage SHA-256 (toute modification d'un
      log antérieur rompt la chaîne — détecté par vérification).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from typing import List

import bcrypt
from cryptography.fernet import Fernet

# =============================================================================
# Chargement des clés depuis l'environnement
# -----------------------------------------------------------------------------
# Règle non-négociable n°2 : aucun secret en dur. Toute clé est chargée depuis
# une variable d'environnement (en dev via python-dotenv, en prod via Vault).
# L'absence d'une clé est une erreur FATALE — on échoue à l'import plutôt que
# de laisser le service démarrer dans un état non sécurisé.
# =============================================================================

_BCRYPT_ROUNDS = 12  # Minimum imposé par la spec (règle n°7).


def _load_key(name: str) -> bytes:
    """Charge une clé sensible depuis l'environnement, ou lève RuntimeError.

    On échoue à l'import (et donc au démarrage du processus) si une clé
    manque. C'est volontaire : un démarrage silencieux avec clé manquante
    serait pire qu'un crash visible.
    """
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(
            f"Variable d'environnement {name} manquante. "
            "Exécutez scripts/generate_keys.ps1 pour générer un .env de dev, "
            "ou configurez Vault en production."
        )
    return value.encode()


# Clés chargées au premier import du module. Si l'une manque → RuntimeError.
PSEUDO_KEY: bytes = _load_key("VOTESAFE_PSEUDO_KEY")
SESSION_KEY: bytes = _load_key("VOTESAFE_SESSION_KEY")

# Fernet attend une clé base64url de 44 caractères ; on délègue la validation
# de format à la bibliothèque `cryptography` (elle lèvera une erreur explicite
# si la clé est mal formée).
_FIELD_KEY_RAW: bytes = _load_key("VOTESAFE_FIELD_KEY")
FIELD_CIPHER: Fernet = Fernet(_FIELD_KEY_RAW)


# =============================================================================
# 1. Pseudonymisation (HMAC-SHA256)
# -----------------------------------------------------------------------------
# Propriété garantie : irréversibilité computationnelle.
# Sans PSEUDO_KEY, un attaquant qui dérobe la base ne peut pas remonter
# du pseudonyme vers le NIN par force brute (l'espace des NIN à 17 chiffres
# est trop grand sans la clé, et avec la clé il faudrait calculer 10^17 HMAC).
# Déterminisme : même NIN → même pseudo (indispensable pour la jointure
# Electeur ↔ Participation sans révéler l'identité).
# =============================================================================

def pseudonymiser(nin: str) -> str:
    """Transforme un NIN (17 chiffres) en pseudonyme irréversible.

    NIN → HMAC-SHA256(PSEUDO_KEY, NIN) → 64 caractères hexadécimaux.

    Règle non-négociable n°4 : appelée IMMÉDIATEMENT à réception du NIN.
    Le NIN en clair ne doit jamais survivre au-delà de l'appel à cette
    fonction.
    """
    if not isinstance(nin, str) or not nin:
        raise ValueError("Le NIN doit être une chaîne non vide.")
    return hmac.new(PSEUDO_KEY, nin.encode("utf-8"), hashlib.sha256).hexdigest()


# =============================================================================
# 2. Chiffrement des champs sensibles (Fernet = AES-128-CBC + HMAC-SHA256)
# -----------------------------------------------------------------------------
# Propriétés garanties : confidentialité + authenticité.
# Fernet ajoute un MAC à chaque token chiffré : toute modification d'un
# champ chiffré en base est détectée à la lecture (`InvalidToken`).
# Les IV sont générés aléatoirement à chaque chiffrement → deux appels
# successifs avec la même valeur produisent deux tokens différents (semantic
# security).
# =============================================================================

def chiffrer(valeur: str) -> str:
    """Chiffre un champ sensible (NIN chiffré, nom, téléphone, etc.).

    Le ciphertext retourné est un token Fernet base64url, stockable dans
    une colonne TextField PostgreSQL. Authentifié — toute altération sera
    détectée au déchiffrement.
    """
    if not isinstance(valeur, str):
        raise TypeError("Seules les chaînes peuvent être chiffrées par cette API.")
    return FIELD_CIPHER.encrypt(valeur.encode("utf-8")).decode("ascii")


def dechiffrer(val_chiffree: str) -> str:
    """Déchiffre un champ chiffré par `chiffrer`.

    Lève `cryptography.fernet.InvalidToken` si :
      - le ciphertext a été altéré (MAC invalide),
      - la clé `VOTESAFE_FIELD_KEY` ne correspond pas à celle utilisée
        pour le chiffrement (rotation de clé en cours, par exemple).
    L'appelant DOIT laisser remonter cette exception : la masquer
    cacherait une tentative d'altération de la base.
    """
    if not isinstance(val_chiffree, str):
        raise TypeError("Le ciphertext doit être une chaîne.")
    return FIELD_CIPHER.decrypt(val_chiffree.encode("ascii")).decode("utf-8")


# =============================================================================
# 3. Mots de passe (bcrypt, rounds=12)
# -----------------------------------------------------------------------------
# Propriété garantie : résistance au brute-force par fonction lente.
# bcrypt rounds=12 ≈ 250ms par tentative sur un CPU moderne → 14 jours
# pour 5 millions de tentatives → infaisable face à un dictionnaire.
# Sel intégré au hash, géré par la lib.
# =============================================================================

def hash_password(mdp: str) -> str:
    """Hache un mot de passe avec bcrypt (rounds=12 minimum, règle n°7).

    Retourne une chaîne de 60 caractères stockable telle quelle dans la
    colonne `password_hash` (CharField(max_length=60)).
    """
    if not isinstance(mdp, str) or not mdp:
        raise ValueError("Le mot de passe doit être une chaîne non vide.")
    return bcrypt.hashpw(
        mdp.encode("utf-8"), bcrypt.gensalt(rounds=_BCRYPT_ROUNDS)
    ).decode("ascii")


def verify_password(mdp: str, hash_stocke: str) -> bool:
    """Vérifie un mot de passe contre son hash bcrypt.

    bcrypt.checkpw effectue déjà une comparaison à temps constant en
    interne — pas besoin de hmac.compare_digest ici.
    """
    if not isinstance(mdp, str) or not isinstance(hash_stocke, str):
        return False
    try:
        return bcrypt.checkpw(mdp.encode("utf-8"), hash_stocke.encode("ascii"))
    except ValueError:
        # Hash mal formé en base — on traite comme un échec d'authentification
        # plutôt que de lever, pour ne pas leaker d'info à l'attaquant.
        return False


# =============================================================================
# 4. Commitment scheme (vote anonyme)
# -----------------------------------------------------------------------------
# Schéma : c = SHA-256(candidat ∥ nonce), avec nonce 256 bits aléatoire.
# Propriétés garanties :
#   - HIDING : sans le nonce, c ne révèle rien sur le candidat choisi
#     (entropie du nonce >> entropie du candidat).
#   - BINDING : trouver (candidat', nonce') ≠ (candidat, nonce) tel que
#     SHA-256(candidat'∥nonce') = c demande ~2^128 opérations.
#
# RÈGLE NON-NÉGOCIABLE N°9 : le nonce DOIT être généré côté client.
# Si le serveur le génère, il connaît la pré-image et peut désanonymiser
# tous les votes → hiding cassé. La fonction `generate_nonce` est exposée
# UNIQUEMENT pour les tests et pour le code JavaScript côté client (via
# une API de bootstrap), JAMAIS pour la vue serveur de soumission de vote.
# =============================================================================

def generate_nonce() -> str:
    """Génère un nonce cryptographiquement sûr de 256 bits (64 hex).

    Utilise `secrets.token_hex` (CSPRNG du système d'exploitation).
    NE PAS appeler depuis la vue de soumission de vote — le nonce doit
    venir du client (règle n°9). Réservé aux tests et au bootstrap client.
    """
    return secrets.token_hex(32)


def generate_commitment(candidat: str, nonce: str) -> str:
    """Calcule un commitment c = SHA-256(candidat ∥ nonce).

    Format de sortie : 64 caractères hexadécimaux.
    Le séparateur explicite n'est pas nécessaire ici car le nonce a une
    longueur fixe de 64 caractères → pas d'ambiguïté de parsing.
    """
    if not isinstance(candidat, str) or not isinstance(nonce, str):
        raise TypeError("candidat et nonce doivent être des chaînes.")
    return hashlib.sha256(f"{candidat}{nonce}".encode("utf-8")).hexdigest()


def verify_commitment(candidat: str, nonce: str, commitment: str) -> bool:
    """Vérifie qu'un (candidat, nonce) correspond à un commitment.

    Comparaison à temps constant (règle n°8) — empêche un attaquant de
    déduire le candidat caché par chronométrage des réponses.
    """
    expected = generate_commitment(candidat, nonce)
    return hmac.compare_digest(expected.encode("ascii"), commitment.encode("ascii"))


# =============================================================================
# 5. Tokens de session HMAC
# -----------------------------------------------------------------------------
# Propriété garantie : authenticité (un attaquant ne peut pas forger un token
# sans SESSION_KEY). Le token lui-même est stocké en Redis avec TTL ; cette
# signature HMAC sert de défense en profondeur si Redis est compromis.
# =============================================================================

def sign_session_token(user_pseudo: str, timestamp: str) -> str:
    """Signe un couple (pseudonyme, timestamp) → token HMAC-SHA256.

    Le timestamp permet la rotation : un même utilisateur a un token
    différent à chaque connexion.
    """
    if not isinstance(user_pseudo, str) or not isinstance(timestamp, str):
        raise TypeError("user_pseudo et timestamp doivent être des chaînes.")
    payload = f"{user_pseudo}:{timestamp}".encode("utf-8")
    return hmac.new(SESSION_KEY, payload, hashlib.sha256).hexdigest()


def verify_session_token(user_pseudo: str, timestamp: str, token: str) -> bool:
    """Vérifie un token de session — comparaison à temps constant."""
    expected = sign_session_token(user_pseudo, timestamp)
    return hmac.compare_digest(expected.encode("ascii"), token.encode("ascii"))


# =============================================================================
# 6. Hash-chaining (immutabilité du journal d'audit)
# -----------------------------------------------------------------------------
# Chaque entrée du AuditLog inclut hash(données_entrée ∥ hash_précédent).
# Modifier rétroactivement une entrée N invalide les hashes de toutes les
# entrées > N → la rupture est détectée par `verifier_chaine` (Sprint 1).
# Combiné avec la RLS PostgreSQL INSERT-only (règle n°10), donne une
# immutabilité défense-en-profondeur (logique + moteur).
# =============================================================================

def hash_chain_entry(data: str, prev_hash: str) -> str:
    """Calcule le hash chaîné d'une entrée d'audit.

    Première entrée : prev_hash = "" (chaîne vide), ce qui donne un hash
    déterministe servant de "genesis block".
    """
    if not isinstance(data, str) or not isinstance(prev_hash, str):
        raise TypeError("data et prev_hash doivent être des chaînes.")
    return hashlib.sha256(f"{data}{prev_hash}".encode("utf-8")).hexdigest()


# =============================================================================
# 7. Merkle tree (intégrité du fichier électoral importé)
# -----------------------------------------------------------------------------
# À l'import du fichier électoral (Sprint 2), on calcule la racine de Merkle
# sur les pseudonymes éligibles. Cette racine est journalisée dans AuditLog
# → toute modification ultérieure du fichier électoral peut être détectée
# en recalculant la racine et en la comparant à celle journalisée.
# =============================================================================

def merkle_root(hashes: List[str]) -> str:
    """Calcule la racine d'un arbre de Merkle binaire.

    Cas limites traités explicitement :
      - liste vide → "" (sentinel, pas d'arbre vide légal).
      - 1 élément → cet élément (singleton est sa propre racine).
      - nombre impair de feuilles à un niveau → la dernière est dupliquée
        (convention Bitcoin, simple et bien spécifiée).

    La fonction ne modifie pas la liste d'entrée (copie défensive).
    """
    if not isinstance(hashes, list):
        raise TypeError("hashes doit être une liste de chaînes hex.")
    if not hashes:
        return ""
    # Copie défensive — ne pas muter l'argument de l'appelant.
    level = list(hashes)
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256((level[i] + level[i + 1]).encode("utf-8")).hexdigest()
            for i in range(0, len(level), 2)
        ]
    return level[0]


# =============================================================================
# 8. Empreinte de fichier + comparaison à temps constant
# -----------------------------------------------------------------------------
# Utilisés pour la vérification d'intégrité du fichier électoral à l'upload :
# on recalcule le SHA-256 des octets reçus et on le compare au hash officiel
# fourni par la CENA. La comparaison est à temps constant (règle n°8) pour ne
# pas révéler par chronométrage à partir de quel caractère les hashes diffèrent.
# =============================================================================

def hash_fichier(donnees: bytes) -> str:
    """Calcule le SHA-256 (hex) d'un contenu binaire (fichier téléversé).

    Opère sur les octets BRUTS — avant tout décodage — pour refléter
    exactement le fichier tel qu'il a été livré.
    """
    if not isinstance(donnees, (bytes, bytearray)):
        raise TypeError("hash_fichier attend des octets (bytes).")
    return hashlib.sha256(donnees).hexdigest()


def comparer_hash(a: str, b: str) -> bool:
    """Compare deux empreintes hexadécimales en temps constant.

    Garantit qu'un attaquant ne peut pas déduire le hash attendu caractère
    par caractère via une attaque par chronométrage (timing attack).
    """
    if not isinstance(a, str) or not isinstance(b, str):
        return False
    return hmac.compare_digest(a.encode("ascii", "ignore"),
                               b.encode("ascii", "ignore"))
