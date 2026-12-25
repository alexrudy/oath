// The server reads binary fields as unpadded base64url strings.
function base64url(buffer) {
  return Base64.fromUint8Array(new Uint8Array(buffer), true);
}

document
  .getElementById("registerForm")
  .addEventListener("submit", async (e) => {
    if (e.submitter.name === "via" && e.submitter.value === "password") {
      return;
    }
    e.preventDefault();
    const token = document.getElementById("token").value;
    // Only present when the link needs a registration code. Adding a passkey
    // to an existing account doesn't.
    const code = document.getElementById("registration-code")?.value;
    const passkey = document.getElementById("passkey").value;
    const returnTo = document.getElementById("returnTo").value;

    try {
      // Request registration challenge
      const challengeResponse = await fetch("/api/register/begin", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token, code, passkey, returnTo }),
      });

      if (!challengeResponse.ok) {
        const error = await challengeResponse.json();
        throw new Error(
          error.error_description || "Failed to start registration",
        );
      }

      const challenge = await challengeResponse.json();

      challenge.options.publicKey.challenge = Base64.toUint8Array(
        challenge.options.publicKey.challenge,
      );
      challenge.options.publicKey.user.id = Base64.toUint8Array(
        challenge.options.publicKey.user.id,
      );
      challenge.options.publicKey.excludeCredentials?.forEach(
        function (listItem) {
          listItem.id = Base64.toUint8Array(listItem.id);
        },
      );

      // Use WebAuthn to create credential
      const credential = await navigator.credentials.create({
        publicKey: challenge.options.publicKey,
      });

      // Send credential to server
      const verifyResponse = await fetch("/api/register/finish", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token,
          credential: {
            id: credential.id,
            rawId: base64url(credential.rawId),
            response: {
              attestationObject: base64url(
                credential.response.attestationObject,
              ),
              clientDataJSON: base64url(credential.response.clientDataJSON),
            },
            type: credential.type,
          },
        }),
      });

      if (verifyResponse.ok) {
        console.log("Registration success");
        const returnTo = (await verifyResponse.json()).returnTo;
        window.location.href = returnTo;
      } else {
        const error = await verifyResponse.json();
        throw new Error(error.error_description || "Registration failed");
      }
    } catch (err) {
      alert("Registration failed: " + err.message);
    }
  });
