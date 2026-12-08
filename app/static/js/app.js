/* ForenSight client-side progressive enhancement (local-only, zero telemetry). */

document.addEventListener("DOMContentLoaded", function () {
  // Attach CSRF header to HTMX requests automatically
  document.body.addEventListener("htmx:configRequest", function (evt) {
    const meta = document.querySelector('meta[name="csrf-token"]');
    if (meta) {
      evt.detail.headers["X-CSRF-Token"] = meta.getAttribute("content") || "";
    }
  });

  // Finding evidence drill-down buttons
  document.querySelectorAll("[data-drill-url]").forEach(function (btn) {
    btn.addEventListener("click", async function () {
      const targetId = btn.getAttribute("data-target");
      const container = targetId ? document.getElementById(targetId) : null;
      if (!container) return;

      if (!container.hasAttribute("hidden") && container.dataset.loaded === "1") {
        container.setAttribute("hidden", "");
        return;
      }

      container.removeAttribute("hidden");
      if (container.dataset.loaded === "1") return;

      container.textContent = "Loading linked evidence events...";
      try {
        const resp = await fetch(btn.getAttribute("data-drill-url"), {
          credentials: "same-origin",
        });
        if (!resp.ok) {
          container.textContent = "Unable to load events (" + resp.status + ").";
          return;
        }
        const events = await resp.json();
        if (!events.length) {
          container.textContent = "No underlying events attached.";
          container.dataset.loaded = "1";
          return;
        }
        const table = document.createElement("table");
        const thead = document.createElement("thead");
        thead.innerHTML =
          "<tr><th>Timestamp (UTC)</th><th>Source</th><th>User</th><th>Src IP</th><th>Action</th><th>Status</th><th>Ref</th></tr>";
        table.appendChild(thead);
        const tbody = document.createElement("tbody");
        events.forEach(function (ev) {
          const tr = document.createElement("tr");
          [ev.timestamp, ev.source, ev.user || "-", ev.src_ip || "-", ev.action, ev.status, ev.raw_ref].forEach(
            function (val) {
              const td = document.createElement("td");
              td.textContent = String(val);
              tr.appendChild(td);
            }
          );
          tbody.appendChild(tr);
        });
        table.appendChild(tbody);
        container.innerHTML = "";
        container.appendChild(table);
        container.dataset.loaded = "1";
      } catch (_err) {
        container.textContent = "Error loading evidence events.";
      }
    });
  });

  // Confirm delete actions without inline JS handlers (CSP compliant)
  document.querySelectorAll("[data-confirm]").forEach(function (el) {
    el.addEventListener("submit", function (evt) {
      const msg = el.getAttribute("data-confirm") || "Are you sure?";
      if (!window.confirm(msg)) {
        evt.preventDefault();
      }
    });
  });
});
