// Signing in with Tailscale, and approving and removing machines. The server decides
// everything: these only send the request and show what came back.

async function sendJson(method, url, body) {
  return fetch(url, {
    method,
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

function show(id, message) {
  const element = document.getElementById(id);
  if (element) {
    element.textContent = message;
    element.hidden = false;
  }
}

for (const button of document.querySelectorAll("[data-tailscale-sign-in]")) {
  button.addEventListener("click", async () => {
    const returnTo = document.getElementById("returnTo");
    try {
      const response = await sendJson("POST", "/api/auth/tailscale", {
        returnTo: returnTo ? returnTo.value : null,
      });
      if (response.ok) {
        window.location.href = (await response.json()).returnTo || "/";
      } else if (response.status === 401) {
        show(
          "tailscale-error",
          "This machine is not approved. Sign in another way, then approve it from your account page.",
        );
      } else {
        show("tailscale-error", "Signing in with Tailscale did not work.");
      }
    } catch (error) {
      show("tailscale-error", "Signing in with Tailscale did not work.");
    }
  });
}

for (const button of document.querySelectorAll("[data-tailscale-approve]")) {
  button.addEventListener("click", async () => {
    const response = await sendJson("POST", button.dataset.tailscaleApprove, {});
    if (response.ok) {
      window.location.reload();
    } else if (response.status === 401) {
      show(
        "tailscale-section-error",
        "This machine is not on an allowed tailnet. Open this page from one that is.",
      );
    } else {
      const body = await response.json().catch(() => ({}));
      show(
        "tailscale-section-error",
        body.error_description || "Approving this machine did not work.",
      );
    }
  });
}

for (const button of document.querySelectorAll("[data-tailscale-remove]")) {
  button.addEventListener("click", async () => {
    const response = await sendJson("DELETE", button.dataset.tailscaleRemove);
    if (response.ok) {
      window.location.reload();
    } else {
      show("tailscale-section-error", "Removing it did not work.");
    }
  });
}
