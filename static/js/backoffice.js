/**
 * static/js/backoffice.js — Helpers UI du backoffice auditeur.
 *
 * Externalise les gestionnaires d'événements pour respecter la CSP stricte
 * (aucun handler inline type onclick="..." n'est autorisé).
 */
(function () {
    "use strict";
    document.addEventListener("DOMContentLoaded", function () {
        // Toggle de la sidebar sur mobile.
        const toggle = document.querySelector("[data-toggle-sidebar]");
        const sidebar = document.getElementById("sidebar");
        if (toggle && sidebar) {
            toggle.addEventListener("click", function () {
                sidebar.classList.toggle("open");
            });
        }
    });
})();
