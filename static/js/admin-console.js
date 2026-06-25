/**
 * static/js/admin-console.js — Interactions de la console admin.
 * Externalisé (CSP stricte : aucun handler inline).
 */
(function () {
    "use strict";
    document.addEventListener("DOMContentLoaded", function () {
        const sidebar = document.getElementById("sidebar");
        const burger = document.getElementById("burger");
        const backdrop = document.getElementById("backdrop");

        function toggle() {
            if (!sidebar) return;
            sidebar.classList.toggle("open");
            if (backdrop) backdrop.classList.toggle("show");
        }
        if (burger) burger.addEventListener("click", toggle);
        if (backdrop) backdrop.addEventListener("click", toggle);

        // Confirmation des actions sensibles — modale maison (CSP-safe,
        // aucun handler inline, aucune dépendance JS externe).
        function confirmer(message, onOk) {
            const overlay = document.createElement("div");
            overlay.style.cssText =
                "position:fixed;inset:0;background:rgba(15,23,42,.55);z-index:2000;" +
                "display:flex;align-items:center;justify-content:center;padding:1rem;" +
                "animation:vsFade .15s ease-out;";

            const card = document.createElement("div");
            card.style.cssText =
                "background:#fff;border-radius:16px;max-width:440px;width:100%;overflow:hidden;" +
                "box-shadow:0 24px 60px rgba(0,0,0,.32);" +
                "font-family:'Segoe UI',system-ui,-apple-system,sans-serif;";

            const head = document.createElement("div");
            head.style.cssText =
                "background:linear-gradient(135deg,#00853f,#006a32);color:#fff;" +
                "padding:1rem 1.25rem;font-weight:700;font-size:1.05rem;" +
                "display:flex;align-items:center;gap:.55rem;";
            const icon = document.createElement("span");
            icon.textContent = "⚠️"; // ⚠️
            const title = document.createElement("span");
            title.textContent = "Confirmation requise";
            head.appendChild(icon);
            head.appendChild(title);

            const body = document.createElement("div");
            body.style.cssText = "padding:1.4rem 1.25rem;color:#2c3038;line-height:1.5;";
            body.textContent = message; // textContent : aucune injection HTML

            const foot = document.createElement("div");
            foot.style.cssText =
                "display:flex;justify-content:flex-end;gap:.6rem;" +
                "padding:0 1.25rem 1.2rem;";

            const btnCancel = document.createElement("button");
            btnCancel.type = "button";
            btnCancel.textContent = "Annuler";
            btnCancel.style.cssText =
                "padding:.5rem 1.1rem;border-radius:10px;border:1px solid #cbd2da;" +
                "background:#fff;color:#475569;font-weight:600;cursor:pointer;";

            const btnOk = document.createElement("button");
            btnOk.type = "button";
            btnOk.textContent = "Confirmer";
            btnOk.style.cssText =
                "padding:.5rem 1.2rem;border-radius:10px;border:none;" +
                "background:#00853f;color:#fff;font-weight:700;cursor:pointer;";

            foot.appendChild(btnCancel);
            foot.appendChild(btnOk);
            card.appendChild(head);
            card.appendChild(body);
            card.appendChild(foot);
            overlay.appendChild(card);
            document.body.appendChild(overlay);
            btnOk.focus();

            function close() {
                overlay.remove();
                document.removeEventListener("keydown", onKey);
            }
            function onKey(ev) {
                if (ev.key === "Escape") close();
                else if (ev.key === "Enter") { close(); onOk(); }
            }
            btnCancel.addEventListener("click", close);
            overlay.addEventListener("click", function (ev) { if (ev.target === overlay) close(); });
            btnOk.addEventListener("click", function () { close(); onOk(); });
            document.addEventListener("keydown", onKey);
        }

        document.querySelectorAll("form[data-confirm]").forEach(function (form) {
            form.addEventListener("submit", function (e) {
                if (form.dataset.confirmed === "1") return; // déjà confirmé
                e.preventDefault();
                confirmer(form.getAttribute("data-confirm"), function () {
                    form.dataset.confirmed = "1";
                    form.submit();
                });
            });
        });
    });
})();
