// Signing in with Tailscale, and linking and unlinking identities. The server decides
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
          "This device is not linked to an account. Sign in another way, then link it from your account page.",
        );
      } else {
        show("tailscale-error", "Signing in with Tailscale did not work.");
      }
    } catch (error) {
      show("tailscale-error", "Signing in with Tailscale did not work.");
    }
  });
}

for (const button of document.querySelectorAll("[data-tailscale-link]")) {
  button.addEventListener("click", async () => {
    const response = await sendJson("POST", button.dataset.tailscaleLink, {});
    if (response.ok) {
      window.location.reload();
    } else if (response.status === 401) {
      show(
        "tailscale-link-error",
        "This device is not on an allowed tailnet. Open this page from a device that is.",
      );
    } else {
      const body = await response.json().catch(() => ({}));
      show(
        "tailscale-link-error",
        body.error_description || "Linking this device did not work.",
      );
    }
  });
}

for (const button of document.querySelectorAll("[data-tailscale-unlink]")) {
  button.addEventListener("click", async () => {
    const response = await sendJson("DELETE", button.dataset.tailscaleUnlink);
    if (response.ok) {
      window.location.reload();
    } else {
      show("tailscale-link-error", "Unlinking did not work.");
    }
  });
}
