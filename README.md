# VoteSafe

> **Système de vote électronique sécurisé** — élection présidentielle.
> Projet académique DevSecOps — Master 1 SSI, École Supérieure Polytechnique (UCAD).


VoteSafe permet d'organiser des élections numériques **honnêtes, secrètes et vérifiables**.
Sa mission : garantir simultanément **l'anonymat du vote** et **la résistance à la
falsification** — aucun acteur, pas même l'administrateur, ne peut relier un bulletin
à l'identité de son auteur.

---

## 🔐 Éléments de sécurité

| Élément | Mise en œuvre |
|--------|----------------|
| **Autorisation** | Contrôle d'accès discrétionnaire (DAC) par décorateurs ; refus journalisés ; 2FA pour admin/auditeur |
| **Authentification** | Mot de passe **bcrypt** (coût 12) + session **HMAC** (Redis) ; **2FA TOTP** (admin/auditeur) ; anti-force-brute |
| **Audit** | Journal **enchaîné par hachage**, rendu immuable au niveau PostgreSQL (**triggers + RLS**, INSERT-only) |
| **Confidentialité** | NIN → **HMAC-SHA256** (irréversible) ; données personnelles chiffrées **Fernet** ; anonymat **structurel** (table `Vote` sans lien vers `Electeur`) |
| **Intégrité** | Engagement cryptographique (commitment) ; **SHA-256 + Merkle** sur le fichier électoral ; ORM paramétré (anti-injection) |

---

## 🧰 Pile technique

- **Python 3.11+**, **Django 5.2** (vues classiques, sans framework REST sur la logique sensible)
- **PostgreSQL 15** (RLS pour l'immuabilité de l'audit), **Redis 7** (sessions, limitation de débit)
- `cryptography` (Fernet), `bcrypt`, `django-otp` (2FA), `django-axes` (anti-force-brute)
- Tests : `pytest`, `pytest-django`, `pytest-cov` — Sécurité : `bandit`, `safety`, `flake8`

---

## 🚀 Installation (développement local)

### Prérequis
- **Python 3.11+** — `python --version`
- **Docker Desktop** (PostgreSQL 15 + Redis 7)
- **Git**

### 1. Environnement Python
```powershell
cd votesafe
python -m venv .venv
.\.venv\Scripts\Activate.ps1          # Windows
# source .venv/bin/activate           # Linux/macOS
pip install -r requirements/test.txt
```

### 2. Générer les clés et le fichier `.env`
```powershell
.\scripts\generate_keys.ps1           # Windows
# python scripts/generate_keys.py     # multiplateforme
```
Produit un `.env` contenant `DJANGO_SECRET_KEY`, `VOTESAFE_PSEUDO_KEY` (HMAC),
`VOTESAFE_FIELD_KEY` (Fernet), `VOTESAFE_SESSION_KEY` (HMAC) et `POSTGRES_PASSWORD`.



### 3. Démarrer la base et le cache
```powershell
docker compose up -d
docker compose ps        # postgres + redis = running/healthy
```

### 4. Migrer et initialiser les données de démonstration
```powershell
python manage.py migrate
python manage.py reset_demo --yes     # crée groupes + comptes admin/auditeur
python manage.py runserver
```
Vérifier : http://localhost:8000/healthz/ → `{"status":"ok"}`

---

## 👤 Comptes de démonstration

| Rôle | Identifiant | Mot de passe | Console |
|------|-------------|--------------|---------|
| Administrateur | `admin_cena` | `AdminCena2026!` | http://localhost:8000/administration/ |
| Auditeur | `auditeur_cena` | `AuditeurCena2026!` | http://localhost:8000/auditeurs/ |

> À la **première connexion** admin/auditeur, le système impose l'enrôlement **2FA** :
> scannez le QR code avec une application d'authentification (Google Authenticator,
> Authy, FreeOTP…) puis saisissez le code à 6 chiffres.

---



## ✅ Vérification (tests & sécurité)

```powershell
# Suite complète (333 tests)
python -m pytest core/ apps/

# Couverture (globale 87 %, modules critiques 91–100 %)
python -m pytest --cov=core --cov=apps --cov-report=term-missing

# Analyse statique de sécurité (0 issue)
python -m bandit -r core apps config -c bandit.yaml

# Vulnérabilités des dépendances
safety check --file requirements/base.txt

# Banc d'essai de détection d'altération (non destructif)
python manage.py tester_integrite

# Démonstration : falsification du journal détectée par la chaîne
python manage.py audit_demo_rupture        # ⚠️ casse la chaîne — relancer reset_demo ensuite
```

---

## 📐 Cœur cryptographique

Toutes les primitives sont dans **`core/crypto.py`** — aucun autre module n'importe
directement `hashlib`, `hmac`, `secrets`, `bcrypt` ou `cryptography.fernet`.

| Fonction | Usage | Propriété |
|----------|-------|-----------|
| `pseudonymiser` | N° CNI → pseudonyme HMAC-SHA256 | Irréversibilité |
| `chiffrer` / `dechiffrer` | Données personnelles (Fernet) | Confidentialité + intégrité |
| `hash_password` / `verify_password` | Mots de passe bcrypt (coût 12) | Résistance force brute, temps constant |
| `generate_commitment` / `verify_commitment` | Vote anonyme | Hiding + binding |
| `sign_session_token` / `verify_session_token` | Sessions HMAC | Authenticité, `compare_digest` |
| `hash_chain_entry` | Chaînage du journal d'audit | Immuabilité détectable |
| `merkle_root` / `hash_fichier` / `comparer_hash` | Intégrité du fichier électoral | Intégrité globale |

---



## 🔒 Règles de sécurité non-négociables

1. Aucun secret en dur — tout via `.env` (dev) / variables d'environnement (prod).
2. N° CNI immédiatement pseudonymisé (HMAC-SHA256) ; jamais stocké en clair.
3. Données personnelles chiffrées (Fernet) ; aucune PII dans les journaux.
4. `Vote` n'a **aucun** lien vers `Electeur` (anonymat structurel).
5. Toute primitive cryptographique passe par `core/crypto.py`.
6. Mots de passe : bcrypt (coût 12) — jamais SHA-256 seul.
7. Comparaison de jetons : `hmac.compare_digest()`.
8. Nonce du commitment : généré **côté client**.
9. `AuditLog` en insertion seule (triggers + RLS PostgreSQL).
10. Bandit (MEDIUM/HIGH) bloquant en CI ; couverture ≥ 80 %.

---
