/**
 * apps/voting/static/voting/commitment.js
 * ===================================================================
 * Vote anonyme — calcul CÔTÉ NAVIGATEUR (commitment scheme).
 *
 * RÈGLE NON-NÉGOCIABLE N°9 :
 *   Le code de preuve (nonce) est généré dans le navigateur et n'est
 *   JAMAIS envoyé au serveur. Seule l'empreinte SHA-256 (commitment)
 *   transite. Cela garantit l'anonymat (le serveur ne peut pas relier
 *   le vote au candidat tant que l'électeur n'a pas révélé son code).
 *
 * SIMPLIFICATION UX :
 *   - Le code de preuve est sauvegardé automatiquement dans le navigateur
 *     (localStorage). Lors de la révélation, candidat + code sont
 *     pré-remplis : l'électeur n'a plus rien à ressaisir.
 *   - Un récépissé est téléchargé automatiquement (filet de sécurité).
 *   - Ces données restent 100% locales — elles ne transitent jamais.
 * ===================================================================
 */

(function () {
    "use strict";

    // ─── SHA-256 en JS pur (repli) ──────────────────────────────────────
    // window.crypto.subtle n'est disponible QUE dans un contexte sécurisé
    // (HTTPS, ou http://localhost / http://127.0.0.1). Si la plateforme est
    // servie via une IP LAN en HTTP (démo sur un autre appareil), subtle est
    // indisponible — on utilise alors cette implémentation. Elle produit un
    // hash IDENTIQUE à hashlib.sha256 côté Python (vérifié sur vecteurs).
    function sha256Hex(bytes) {
        function rrot(x, n) { return (x >>> n) | (x << (32 - n)); }
        const K = [
            0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
            0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
            0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
            0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
            0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
            0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
            0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
            0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
        let H = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
        const l = bytes.length, bitLen = l * 8, withOne = l + 1;
        const k = (56 - withOne % 64 + 64) % 64, total = withOne + k + 8;
        const m = new Uint8Array(total); m.set(bytes); m[l] = 0x80;
        const dv = new DataView(m.buffer);
        dv.setUint32(total - 4, bitLen >>> 0, false);
        dv.setUint32(total - 8, Math.floor(bitLen / 0x100000000), false);
        const w = new Uint32Array(64);
        for (let i = 0; i < total; i += 64) {
            for (let t = 0; t < 16; t++) w[t] = dv.getUint32(i + t * 4, false);
            for (let t = 16; t < 64; t++) {
                const s0 = rrot(w[t-15],7) ^ rrot(w[t-15],18) ^ (w[t-15] >>> 3);
                const s1 = rrot(w[t-2],17) ^ rrot(w[t-2],19) ^ (w[t-2] >>> 10);
                w[t] = (w[t-16] + s0 + w[t-7] + s1) >>> 0;
            }
            let a=H[0],b=H[1],c=H[2],d=H[3],e=H[4],f=H[5],g=H[6],h=H[7];
            for (let t = 0; t < 64; t++) {
                const S1 = rrot(e,6) ^ rrot(e,11) ^ rrot(e,25);
                const ch = (e & f) ^ (~e & g);
                const t1 = (h + S1 + ch + K[t] + w[t]) >>> 0;
                const S0 = rrot(a,2) ^ rrot(a,13) ^ rrot(a,22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) >>> 0;
                h=g; g=f; f=e; e=(d+t1)>>>0; d=c; c=b; b=a; a=(t1+t2)>>>0;
            }
            H[0]=(H[0]+a)>>>0;H[1]=(H[1]+b)>>>0;H[2]=(H[2]+c)>>>0;H[3]=(H[3]+d)>>>0;
            H[4]=(H[4]+e)>>>0;H[5]=(H[5]+f)>>>0;H[6]=(H[6]+g)>>>0;H[7]=(H[7]+h)>>>0;
        }
        return H.map(x => (x >>> 0).toString(16).padStart(8, "0")).join("");
    }

    // Clé localStorage par élection.
    function storageKey(electionId) {
        return "votesafe_preuve_election_" + electionId;
    }

    function bytesToHex(buf) {
        return Array.from(new Uint8Array(buf))
            .map(b => b.toString(16).padStart(2, "0"))
            .join("");
    }

    // Génère un code de preuve de 256 bits (CSPRNG du système).
    // crypto.getRandomValues est disponible même hors contexte sécurisé.
    function genererCode() {
        const bytes = new Uint8Array(32);
        if (!window.crypto || !window.crypto.getRandomValues) {
            throw new Error("Générateur aléatoire sécurisé indisponible.");
        }
        window.crypto.getRandomValues(bytes);
        return bytesToHex(bytes.buffer);
    }

    // commitment = SHA-256(candidat ∥ code) — identique au Python
    // core/crypto.generate_commitment. Utilise Web Crypto si disponible
    // (contexte sécurisé), sinon le repli JS pur (LAN/HTTP).
    async function genererCommitment(candidat, code) {
        const data = new TextEncoder().encode(String(candidat) + String(code));
        if (window.crypto && window.crypto.subtle) {
            try {
                const hash = await window.crypto.subtle.digest("SHA-256", data);
                return bytesToHex(hash);
            } catch (e) {
                // Repli si subtle existe mais échoue (rare).
                return sha256Hex(data);
            }
        }
        return sha256Hex(data);
    }

    // Telecharge un recepisse de vote stylé en .txt (filet de securite).
    function telechargerRecepisse(electionId, electionTitre, candidatNom, code) {
        const date = new Date().toLocaleString("fr-FR");
        const content =
            "╔═══════════════════════════════════════════════════════╗\n" +
            "║          VOTESAFE — RÉCÉPISSÉ DE VOTE                  ║\n" +
            "║          République du Sénégal · CENA                  ║\n" +
            "╚═══════════════════════════════════════════════════════╝\n\n" +
            "Élection      : " + electionTitre + "\n" +
            "Date du vote  : " + date + "\n" +
            "Candidat      : " + candidatNom + "\n\n" +
            "─────────────────────────────────────────────────────────\n" +
            "VOTRE CODE DE PREUVE (à conserver précieusement) :\n\n" +
            "   " + code + "\n\n" +
            "─────────────────────────────────────────────────────────\n\n" +
            "À QUOI SERT CE CODE ?\n" +
            "Après la clôture du scrutin, ce code permettra de révéler\n" +
            "et comptabiliser votre vote. Il est votre preuve unique.\n\n" +
            "BONNE NOUVELLE : votre code est aussi sauvegardé dans ce\n" +
            "navigateur. Si vous révélez votre vote depuis le même\n" +
            "appareil, tout sera pré-rempli automatiquement.\n\n" +
            "Ce fichier est une sauvegarde de secours. Gardez-le en lieu\n" +
            "sûr et ne le partagez avec personne.\n";
        const blob = new Blob([content], {type: "text/plain;charset=utf-8"});
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = "votesafe-recepisse-election-" + electionId + ".txt";
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
    }

    document.addEventListener("DOMContentLoaded", function () {
        const form = document.getElementById("vote-form");
        if (!form) return;

        const electionId = form.dataset.electionId;
        const electionTitre = form.dataset.electionTitre || "Élection";
        const endpoint = form.dataset.endpoint;
        const csrfToken = form.querySelector('input[name="csrfmiddlewaretoken"]').value;
        const errorBox = document.getElementById("vote-error");

        // Modal de confirmation (Bootstrap).
        const confirmModalEl = document.getElementById("confirm-modal");
        const confirmModal = confirmModalEl ? new bootstrap.Modal(confirmModalEl) : null;
        const confirmNomEl = document.getElementById("confirm-candidat-nom");
        const confirmBtn = document.getElementById("confirm-vote-btn");

        // Modal de succès (récépissé).
        const successModalEl = document.getElementById("success-modal");
        const successModal = successModalEl ? new bootstrap.Modal(successModalEl) : null;
        const codeAfficheEl = document.getElementById("code-affiche");

        let candidatChoisi = null;
        let nomChoisi = null;

        // Selection du code au clic (remplace l'attribut inline onclick,
        // interdit par la CSP stricte).
        if (codeAfficheEl) {
            codeAfficheEl.addEventListener("click", function () {
                codeAfficheEl.select();
            });
        }

        // Étape 1 : clic "Voter" → ouvre la modal de confirmation.
        form.addEventListener("submit", function (e) {
            e.preventDefault();
            errorBox.classList.add("d-none");

            const radio = form.querySelector('input[name="candidat"]:checked');
            if (!radio) {
                errorBox.textContent = "Veuillez choisir un candidat avant de voter.";
                errorBox.classList.remove("d-none");
                return;
            }
            candidatChoisi = radio.value;
            nomChoisi = radio.dataset.nom || candidatChoisi;
            if (confirmNomEl) confirmNomEl.textContent = nomChoisi;
            if (confirmModal) confirmModal.show();
        });

        // Étape 2 : confirmation → génère code + commitment, envoie au serveur.
        if (confirmBtn) {
            confirmBtn.addEventListener("click", async function () {
                confirmBtn.disabled = true;
                confirmBtn.innerHTML =
                    '<span class="spinner-border spinner-border-sm"></span> Vote en cours...';

                try {
                    const code = genererCode();
                    const commitment = await genererCommitment(candidatChoisi, code);

                    const resp = await fetch(endpoint, {
                        method: "POST",
                        headers: {
                            "Content-Type": "application/json",
                            "Accept": "application/json",
                            "X-CSRFToken": csrfToken,
                        },
                        body: JSON.stringify({commitment: commitment}),
                        credentials: "same-origin",
                    });
                    const data = await resp.json();

                    if (!resp.ok) {
                        if (confirmModal) confirmModal.hide();
                        errorBox.textContent = data.error || "Erreur lors de l'envoi du vote.";
                        errorBox.classList.remove("d-none");
                        confirmBtn.disabled = false;
                        confirmBtn.textContent = "Oui, je confirme mon vote";
                        return;
                    }

                    // ─── Sauvegarde LOCALE (jamais envoyée au serveur) ───
                    try {
                        localStorage.setItem(storageKey(electionId), JSON.stringify({
                            candidat: candidatChoisi,
                            nom: nomChoisi,
                            code: code,
                            date: new Date().toISOString(),
                        }));
                    } catch (_) {/* localStorage indispo (navigation privée) : on a le fichier */}

                    // ─── Récépissé téléchargé automatiquement ───
                    telechargerRecepisse(electionId, electionTitre, nomChoisi, code);

                    // ─── Affiche la modal de succès avec le code ───
                    if (confirmModal) confirmModal.hide();
                    if (codeAfficheEl) codeAfficheEl.value = code;
                    if (successModal) {
                        successModal.show();
                    } else {
                        window.location.href = data.redirect;
                    }

                    // Bouton "Continuer" de la modal succès.
                    const continueBtn = document.getElementById("continue-btn");
                    if (continueBtn) {
                        continueBtn.addEventListener("click", function () {
                            window.location.href = data.redirect;
                        });
                    }
                } catch (err) {
                    console.error("VoteSafe vote error:", err);
                    if (confirmModal) confirmModal.hide();
                    errorBox.textContent =
                        "Une erreur est survenue lors de l'envoi du vote. "
                        + "Vérifiez votre connexion et réessayez.";
                    errorBox.classList.remove("d-none");
                    confirmBtn.disabled = false;
                    confirmBtn.textContent = "Oui, je confirme mon vote";
                }
            });
        }

        // Re-téléchargement du récépissé depuis la modal succès.
        const redownloadBtn = document.getElementById("redownload-btn");
        if (redownloadBtn) {
            redownloadBtn.addEventListener("click", function () {
                const code = codeAfficheEl ? codeAfficheEl.value : "";
                if (code) telechargerRecepisse(electionId, electionTitre, nomChoisi, code);
            });
        }
    });

    window.VoteSafeCommitment = {genererCode, genererCommitment};
})();
