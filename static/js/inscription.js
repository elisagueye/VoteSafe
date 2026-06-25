/**
 * static/js/inscription.js — Assistant d'inscription en 3 étapes.
 *
 * Purement UX : tous les champs restent dans un seul <form> soumis d'un coup.
 * La validation serveur (apps/identity/services.inscrire_electeur) reste
 * l'autorité ; ce script ne fait qu'améliorer l'ergonomie côté navigateur.
 *
 * Externalisé (pas de script inline) pour respecter la CSP stricte.
 */
(function () {
    "use strict";

    document.addEventListener("DOMContentLoaded", function () {
        const form = document.getElementById("inscription-form");
        if (!form) return;

        const etapes = Array.from(form.querySelectorAll("[data-etape]"));
        const barre = document.getElementById("progress-bar");
        const indicateur = document.getElementById("etape-indicateur");
        let courante = 0;

        // ─── Auto-formatage N° CNI : 17 chiffres + auto-sélection sexe ──────
        const cni = document.getElementById("id_num_cni");
        const sexe = document.getElementById("id_sexe");
        if (cni) {
            cni.addEventListener("input", function () {
                cni.value = cni.value.replace(/\D/g, "").slice(0, 17);
                // Auto-selection du sexe selon le 1er chiffre (1=M, 2=F).
                const c = cni.value.charAt(0);
                if (sexe) {
                    if (c === "1") sexe.value = "M";
                    else if (c === "2") sexe.value = "F";
                }
            });
        }

        // ─── Auto-formatage carte d'électeur : 9 chiffres ──────────────────
        const carte = document.getElementById("id_num_carte_electeur");
        if (carte) {
            carte.addEventListener("input", function () {
                carte.value = carte.value.replace(/\D/g, "").slice(0, 9);
            });
        }

        // ─── Téléphone : garantit le préfixe +221 ──────────────────────────
        const tel = document.getElementById("id_telephone");
        if (tel) {
            if (!tel.value.trim()) tel.value = "+221 ";
            tel.addEventListener("focus", function () {
                if (!tel.value.trim()) tel.value = "+221 ";
            });
        }

        // ─── Navigation entre étapes ────────────────────────────────────────
        function afficher(idx) {
            etapes.forEach((e, i) => e.classList.toggle("d-none", i !== idx));
            const pct = Math.round(((idx + 1) / etapes.length) * 100);
            if (barre) {
                barre.style.width = pct + "%";
                barre.setAttribute("aria-valuenow", pct);
            }
            if (indicateur) {
                indicateur.textContent = "Étape " + (idx + 1) + " sur " + etapes.length;
            }
            courante = idx;
            window.scrollTo({top: 0, behavior: "smooth"});
        }

        // Valide les champs HTML5 de l'étape courante avant d'avancer.
        function etapeValide(idx) {
            const champs = etapes[idx].querySelectorAll("input, select");
            for (const champ of champs) {
                if (!champ.checkValidity()) {
                    champ.reportValidity();
                    return false;
                }
            }
            return true;
        }

        form.querySelectorAll("[data-suivant]").forEach(btn => {
            btn.addEventListener("click", function () {
                if (etapeValide(courante) && courante < etapes.length - 1) {
                    afficher(courante + 1);
                }
            });
        });

        form.querySelectorAll("[data-precedent]").forEach(btn => {
            btn.addEventListener("click", function () {
                if (courante > 0) afficher(courante - 1);
            });
        });

        // ─── Vérification mot de passe en direct ───────────────────────────
        const mdp = document.getElementById("id_mot_de_passe");
        const mdp2 = document.getElementById("id_mot_de_passe_confirmation");
        const aide = document.getElementById("mdp-aide");
        function verifierMdp() {
            if (!mdp || !mdp2 || !aide) return;
            if (mdp2.value && mdp.value !== mdp2.value) {
                aide.textContent = "Les mots de passe ne correspondent pas.";
                aide.className = "form-text small text-danger";
                mdp2.setCustomValidity("Les mots de passe ne correspondent pas.");
            } else if (mdp.value && mdp.value.length < 12) {
                aide.textContent = "Au moins 12 caractères requis.";
                aide.className = "form-text small text-warning";
                mdp2.setCustomValidity("");
            } else {
                aide.textContent = mdp2.value ? "Les mots de passe correspondent." : "";
                aide.className = "form-text small text-success";
                mdp2.setCustomValidity("");
            }
        }
        if (mdp) mdp.addEventListener("input", verifierMdp);
        if (mdp2) mdp2.addEventListener("input", verifierMdp);

        // Démarre à l'étape 1 — sauf si le serveur a renvoyé une erreur de
        // champ : on saute alors directement à la première étape concernée.
        let etapeDepart = 0;
        for (let i = 0; i < etapes.length; i++) {
            if (etapes[i].querySelector(".invalid-feedback")) {
                etapeDepart = i;
                break;
            }
        }
        afficher(etapeDepart);
    });
})();
