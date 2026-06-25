# =============================================================================
# generate_keys.ps1 — Génère les clés cryptographiques pour le développement.
# -----------------------------------------------------------------------------
# Usage :
#   .\scripts\generate_keys.ps1                 # produit un .env neuf
#   .\scripts\generate_keys.ps1 -Force          # écrase un .env existant
#
# Les clés générées sont STRICTEMENT pour le développement local.
# En production, les clés viennent de HashiCorp Vault ou d'un KMS.
# =============================================================================

[CmdletBinding()]
param(
    [switch]$Force
)

$ErrorActionPreference = "Stop"

$envPath = Join-Path $PSScriptRoot ".." ".env"
$envExamplePath = Join-Path $PSScriptRoot ".." ".env.example"

if ((Test-Path $envPath) -and (-not $Force)) {
    Write-Host "Le fichier .env existe deja. Utilisez -Force pour l'ecraser." -ForegroundColor Yellow
    exit 1
}

# Verifier que python est disponible.
$python = Get-Command python -ErrorAction SilentlyContinue
if (-not $python) {
    Write-Host "Python introuvable dans le PATH. Activez d'abord votre venv." -ForegroundColor Red
    exit 1
}

Write-Host "Generation des cles cryptographiques..." -ForegroundColor Cyan

# Verifier que `cryptography` est disponible (necessaire pour Fernet).
$cryptoCheck = & python -c "import cryptography" 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "Le paquet 'cryptography' n'est pas installe dans ce venv." -ForegroundColor Red
    Write-Host "Lancez d'abord : pip install -r requirements/test.txt" -ForegroundColor Yellow
    exit 1
}

# Cle Fernet (44 chars base64url).
$fernetKey = & python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"

# Cles HMAC (64 chars hex = 32 octets = 256 bits).
# On utilise `secrets` (CSPRNG OS) et JAMAIS `random` (regle non-negociable).
$pseudoKey = & python -c "import secrets; print(secrets.token_hex(32))"
$sessionKey = & python -c "import secrets; print(secrets.token_hex(32))"

# Django SECRET_KEY (50 chars urlsafe ; equivalent a get_random_secret_key
# mais sans depender de Django, ce qui permet d'executer ce script avant
# que `pip install` ne soit termine si necessaire).
$djangoKey = & python -c "import secrets; print(secrets.token_urlsafe(50))"

# Mot de passe Postgres dev (24 chars urlsafe).
$pgPassword = & python -c "import secrets; print(secrets.token_urlsafe(24))"

# Lire le template .env.example et substituer les valeurs.
$content = Get-Content $envExamplePath -Raw

$content = $content -replace "DJANGO_SECRET_KEY=.*", "DJANGO_SECRET_KEY=$djangoKey"
$content = $content -replace "POSTGRES_PASSWORD=.*", "POSTGRES_PASSWORD=$pgPassword"
$content = $content -replace "VOTESAFE_PSEUDO_KEY=.*", "VOTESAFE_PSEUDO_KEY=$pseudoKey"
$content = $content -replace "VOTESAFE_FIELD_KEY=.*", "VOTESAFE_FIELD_KEY=$fernetKey"
$content = $content -replace "VOTESAFE_SESSION_KEY=.*", "VOTESAFE_SESSION_KEY=$sessionKey"

Set-Content -Path $envPath -Value $content -Encoding utf8

Write-Host "OK : .env genere avec succes." -ForegroundColor Green
Write-Host "Verifiez que .env est bien dans .gitignore avant tout commit." -ForegroundColor Yellow
