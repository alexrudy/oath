document.getElementById("loginForm").addEventListener("submit", async (e) => {
  if (e.submitter.name === "via" && e.submitter.value !== "passkey") {
    const password = document.getElementById("password");
    if (password) {
      const passwordValue = password.value;
      if (passwordValue) {
        return;
      }
    }
  }

  e.preventDefault();


  const email = document.getElementById("email");
  const returnTo = document.getElementById("returnTo");
  try {
    // Request authentication challenge
    const challengeResponse = await fetch("/api/auth/begin", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: email ? email.value : null, returnTo: returnTo ? returnTo.value : null }),
      credentials: "same-origin",
    });

    if (!challengeResponse.ok) {
      throw new Error("Failed to start authentication");
    }

    const { options, sessionId } = await challengeResponse.json();

    options.publicKey.challenge = Base64.toUint8Array(
      options.publicKey.challenge,
    );
    options.publicKey.allowCredentials?.forEach(function (listItem) {
      listItem.id = Base64.toUint8Array(listItem.id);
    });

    // Use WebAuthn to authenticate
    const credential = await navigator.credentials.get({
      publicKey: options.publicKey,
    });

    // Send credential to server
    const verifyResponse = await fetch("/api/auth/finish", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      credentials: "same-origin",
      body: JSON.stringify({
        sessionId,
        credential: {
          id: credential.id,
          rawId: Array.from(new Uint8Array(credential.rawId)),
          response: {
            authenticatorData: Array.from(
              new Uint8Array(credential.response.authenticatorData),
            ),
            clientDataJSON: Array.from(
              new Uint8Array(credential.response.clientDataJSON),
            ),
            signature: Array.from(
              new Uint8Array(credential.response.signature),
            ),
            userHandle: credential.response.userHandle
              ? Array.from(new Uint8Array(credential.response.userHandle))
              : null,
          },
          type: credential.type,
        },
      }),
    });

    if (verifyResponse.ok) {
      console.log("Authentication success");
      const returnTo = (await verifyResponse.json()).returnTo;
      if (returnTo) {
        window.location.href = returnTo;
      } else {
        window.location.href = "/";
      }
    } else {
      throw new Error("Authentication failed");
    }
  } catch (err) {
    alert("Authentication failed: " + err.message);
  }
});
