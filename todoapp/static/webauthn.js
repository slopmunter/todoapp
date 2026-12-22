(() => {
  "use strict";

  const csrfMeta = document.querySelector('meta[name="csrf-token"]');
  const csrfToken = csrfMeta ? csrfMeta.content : "";

  function b64urlToBuffer(value) {
    const padding = "=".repeat((4 - (value.length % 4)) % 4);
    const base64 = (value + padding).replace(/-/g, "+").replace(/_/g, "/");
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes.buffer;
  }

  function bufferToB64url(value) {
    const bytes = new Uint8Array(value);
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary)
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/, "");
  }

  async function postJson(url, payload) {
    const response = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "X-CSRF-Token": csrfToken,
        Accept: "application/json",
      },
      body: JSON.stringify(payload || {}),
    });
    const data = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(data.error || "The request failed.");
    }
    return data;
  }

  function setStatus(element, message, isError = false) {
    if (!element) {
      return;
    }
    element.textContent = message;
    element.classList.toggle("error-text", isError);
  }

  function registrationCredentialToJson(credential) {
    let transports = [];
    if (typeof credential.response.getTransports === "function") {
      try {
        transports = credential.response.getTransports();
      } catch (_error) {
        transports = [];
      }
    }
    const result = {
      id: credential.id,
      rawId: bufferToB64url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
        attestationObject: bufferToB64url(credential.response.attestationObject),
        transports,
      },
    };
    if (credential.authenticatorAttachment) {
      result.authenticatorAttachment = credential.authenticatorAttachment;
    }
    return result;
  }

  function authenticationCredentialToJson(credential) {
    const result = {
      id: credential.id,
      rawId: bufferToB64url(credential.rawId),
      type: credential.type,
      response: {
        clientDataJSON: bufferToB64url(credential.response.clientDataJSON),
        authenticatorData: bufferToB64url(credential.response.authenticatorData),
        signature: bufferToB64url(credential.response.signature),
        userHandle: credential.response.userHandle
          ? bufferToB64url(credential.response.userHandle)
          : null,
      },
    };
    if (credential.authenticatorAttachment) {
      result.authenticatorAttachment = credential.authenticatorAttachment;
    }
    return result;
  }

  function passkeysSupported() {
    return Boolean(
      window.isSecureContext &&
        window.PublicKeyCredential &&
        navigator.credentials,
    );
  }

  const registerButton = document.getElementById("add-passkey");
  const registerStatus = document.getElementById("passkey-status");
  if (registerButton) {
    if (!passkeysSupported()) {
      registerButton.disabled = true;
      setStatus(
        registerStatus,
        "Passkeys need HTTPS (or localhost) and a browser with WebAuthn support.",
        true,
      );
    } else {
      registerButton.addEventListener("click", async () => {
        registerButton.disabled = true;
        setStatus(registerStatus, "Waiting for your authenticator…");
        try {
          const options = await postJson("/account/passkeys/options", {});
          options.challenge = b64urlToBuffer(options.challenge);
          options.user.id = b64urlToBuffer(options.user.id);
          if (Array.isArray(options.excludeCredentials)) {
            options.excludeCredentials = options.excludeCredentials.map(
              (descriptor) => ({
                ...descriptor,
                id: b64urlToBuffer(descriptor.id),
              }),
            );
          }

          const credential = await navigator.credentials.create({
            publicKey: options,
          });
          if (!credential) {
            throw new Error("No passkey was created.");
          }
          const nameInput = document.getElementById("passkey-name");
          await postJson("/account/passkeys/verify", {
            credential: registrationCredentialToJson(credential),
            name: nameInput ? nameInput.value.trim() : "",
          });
          window.location.reload();
        } catch (error) {
          const message =
            error.name === "NotAllowedError"
              ? "Passkey setup was cancelled."
              : error.message || "Could not add the passkey.";
          setStatus(registerStatus, message, true);
          registerButton.disabled = false;
        }
      });
    }
  }

  const loginButton = document.getElementById("use-passkey");
  const loginStatus = document.getElementById("passkey-status");
  if (loginButton) {
    if (!passkeysSupported()) {
      loginButton.disabled = true;
      setStatus(
        loginStatus,
        "Passkeys need HTTPS (or localhost) and a browser with WebAuthn support.",
        true,
      );
    } else {
      loginButton.addEventListener("click", async () => {
        loginButton.disabled = true;
        setStatus(loginStatus, "Waiting for your passkey…");
        try {
          const options = await postJson("/login/passkey/options", {});
          options.challenge = b64urlToBuffer(options.challenge);
          if (Array.isArray(options.allowCredentials)) {
            options.allowCredentials = options.allowCredentials.map(
              (descriptor) => ({
                ...descriptor,
                id: b64urlToBuffer(descriptor.id),
              }),
            );
          }

          const credential = await navigator.credentials.get({
            publicKey: options,
          });
          if (!credential) {
            throw new Error("No passkey was returned.");
          }
          const result = await postJson("/login/passkey/verify", {
            credential: authenticationCredentialToJson(credential),
          });
          window.location.assign(result.redirect || "/");
        } catch (error) {
          const message =
            error.name === "NotAllowedError"
              ? "Passkey prompt was cancelled."
              : error.message || "Could not verify the passkey.";
          setStatus(loginStatus, message, true);
          loginButton.disabled = false;
        }
      });
    }
  }
})();
