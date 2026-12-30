const loginForm = document.getElementById("loginForm");
let conditionalRequest = null;

// The server reads binary fields as unpadded base64url strings.
function base64url(buffer) {
  return Base64.fromUint8Array(new Uint8Array(buffer), true);
}

function credentialPayload(credential) {
  return {
    id: credential.id,
    rawId: base64url(credential.rawId),
    response: {
      authenticatorData: base64url(credential.response.authenticatorData),
      clientDataJSON: base64url(credential.response.clientDataJSON),
      signature: base64url(credential.response.signature),
      userHandle: credential.response.userHandle
        ? base64url(credential.response.userHandle)
        : null,
    },
    type: credential.type,
  };
}

// Ask the server for a challenge. Without an email, it is for any passkey the
// browser holds for this site.
async function begin(email) {
  const returnTo = document.getElementById("returnTo");
  const response = await fetch("/api/auth/begin", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      email: email || null,
      returnTo: returnTo ? returnTo.value : null,
    }),
    credentials: "same-origin",
  });
  if (!response.ok) {
    throw new Error("Failed to start authentication");
  }
  const { options, sessionId } = await response.json();
  options.publicKey.challenge = Base64.toUint8Array(options.publicKey.challenge);
  options.publicKey.allowCredentials?.forEach(function (listItem) {
    listItem.id = Base64.toUint8Array(listItem.id);
  });
  return { options, sessionId };
}

// Send the credential to the server and go on to the page the person wanted.
async function finish(sessionId, credential) {
  const response = await fetch("/api/auth/finish", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    credentials: "same-origin",
    body: JSON.stringify({
      sessionId,
      credential: credentialPayload(credential),
    }),
  });
  if (!response.ok) {
    throw new Error("Authentication failed");
  }
  const returnTo = (await response.json()).returnTo;
  window.location.href = returnTo ? returnTo : "/";
}

// Offer the passkeys the browser holds in the email field's autofill, so a
// person can sign in without typing an email. This waits until one is chosen,
// and is cancelled if the person signs in another way.
async function startConditionalSignIn() {
  if (
    !window.PublicKeyCredential ||
    !PublicKeyCredential.isConditionalMediationAvailable ||
    !(await PublicKeyCredential.isConditionalMediationAvailable())
  ) {
    return;
  }

  const controller = new AbortController();
  conditionalRequest = controller;
  try {
    const { options, sessionId } = await begin(null);
    const credential = await navigator.credentials.get({
      publicKey: options.publicKey,
      mediation: "conditional",
      signal: controller.signal,
    });
    await finish(sessionId, credential);
  } catch (err) {
    // Cancelled because the person chose another way, or the browser could not
    // offer passkeys. The form still works.
    if (err.name !== "AbortError" && err.name !== "NotAllowedError") {
      console.warn("Passkey autofill failed", err);
    }
  } finally {
    if (conditionalRequest === controller) {
      conditionalRequest = null;
    }
  }
}

loginForm.addEventListener("submit", async (e) => {
  // The recovery buttons post to /forgot, which takes no password, so the form
  // submits as it is. The autofill request is no longer wanted.
  if (
    e.submitter &&
    e.submitter.name === "via" &&
    (e.submitter.value === "forgot-password" || e.submitter.value === "forgot-passkey")
  ) {
    if (conditionalRequest) {
      conditionalRequest.abort();
      conditionalRequest = null;
    }
    return;
  }

  if (e.submitter && e.submitter.name === "via" && e.submitter.value !== "passkey") {
    const password = document.getElementById("password");
    if (password && password.value) {
      return;
    }
  }

  e.preventDefault();

  if (conditionalRequest) {
    conditionalRequest.abort();
    conditionalRequest = null;
  }

  const email = document.getElementById("email");
  try {
    const { options, sessionId } = await begin(email ? email.value : null);
    const credential = await navigator.credentials.get({
      publicKey: options.publicKey,
    });
    await finish(sessionId, credential);
  } catch (err) {
    alert("Authentication failed: " + err.message);
  }
});

startConditionalSignIn();
