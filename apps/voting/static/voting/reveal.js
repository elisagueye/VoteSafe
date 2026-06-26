/**
 * apps/voting/static/voting/reveal.js
 * ===================================================================
 * Pré-remplissage automatique de la révélation depuis localStorage.
 *
 * Si l'électeur révèle son vote depuis le MÊME navigateur que celui
 * utilisé pour voter, son candidat et son code de preuve sont
 * pré-remplis automatiquement — il n'a qu'à cliquer « Révéler ».
 *
 * Ces données sont 100% locales (jamais envoyées au serveur lors du vote).
 * Si elles sont absentes (autre appareil, cache vidé), l'électeur saisit
 * son code depuis le récépissé téléchargé.
 * ===================================================================
 */
(function () {
    "use strict";

    function storageKey(electionId) {
        return "votesafe_preuve_election_" + electionId;
    }

    document.addEventListener("DOMContentLoaded", function () {
        const form = document.getElementById("reveal-form");
        if (!form) return;

        const electionId = form.dataset.electionId;
        const codeField = document.getElementById("nonce");
        const infoBox = document.getElementById("autofill-info");
        const manualBox = document.getElementById("manual-info");

        let saved = null;
        try {
            const raw = localStorage.getItem(storageKey(electionId));
            if (raw) saved = JSON.parse(raw);
        } catch (_) {/* localStorage indispo */}

        if (saved && saved.code && saved.candidat) {
            // Pré-remplit le code.
            if (codeField) codeField.value = saved.code;

            // Pré-sélectionne le candidat.
            const radio = form.querySelector(
                'input[name="candidat_id"][data-numero="' + saved.candidat + '"]'
            );
            if (radio) radio.checked = true;

            if (infoBox) {
                infoBox.classList.remove("d-none");
                const nomEl = document.getElementById("autofill-nom");
                if (nomEl) nomEl.textContent = saved.nom || ("candidat n°" + saved.candidat);
            }
            if (manualBox) manualBox.classList.add("d-none");
        } else {
            // Pas de données locales : on guide vers la saisie manuelle.
            if (manualBox) manualBox.classList.remove("d-none");
        }

        // Après révélation réussie, on nettoie le localStorage (vote consommé).
        form.addEventListener("submit", function () {
            try {
                localStorage.removeItem(storageKey(electionId));
            } catch (_) {/* ignore */}
        });
    });
})();
