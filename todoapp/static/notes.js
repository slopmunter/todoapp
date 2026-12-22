(() => {
  "use strict";

  const PBKDF2_ITERATIONS = 600000;
  // Kept stable so vaults created by earlier versions still unlock.
  const VAULT_CHECK = "todothing notes vault check v1";
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  const vault = document.getElementById("notes-vault");
  if (!vault) {
    return;
  }

  const userId = vault.dataset.userId;
  const keyStorage = `todothing:notes-key:${userId}`;
  const stateEl = document.getElementById("vault-state");
  const statusEl = document.getElementById("vault-status");
  const createForm = document.getElementById("vault-create-form");
  const unlockForm = document.getElementById("vault-unlock-form");
  const lockButton = document.getElementById("vault-lock");
  const newPassphrase = document.getElementById("vault-new-passphrase");
  const confirmPassphrase = document.getElementById("vault-confirm-passphrase");
  const unlockPassphrase = document.getElementById("vault-passphrase");

  let vaultConfigured = vault.dataset.configured === "1";
  let salt = vault.dataset.salt ? b64ToBytes(vault.dataset.salt) : null;
  let checkNonce = vault.dataset.checkNonce || "";
  let checkCiphertext = vault.dataset.checkCiphertext || "";
  let vaultKey = null;
  let cryptographyAvailable = false;

  function bytesToB64(bytes) {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary);
  }

  function b64ToBytes(text) {
    if (!text) {
      return new Uint8Array();
    }
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
  }

  function checkAad() {
    return `todothing/notes-check/v1/${userId}`;
  }

  function contentAad(todoId) {
    return `todothing/content/v1/${userId}/${todoId}`;
  }

  function legacyNoteAad(todoId) {
    return `todothing/note/v1/${userId}/${todoId}`;
  }

  function setStatus(message, isError = false) {
    statusEl.textContent = message;
    statusEl.classList.toggle("error-text", isError);
  }

  function csrfToken() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  }

  async function deriveKey(passphrase, saltBytes) {
    const material = await crypto.subtle.importKey(
      "raw",
      encoder.encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256",
      },
      material,
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"],
    );
  }

  async function importKey(rawB64) {
    return crypto.subtle.importKey(
      "raw",
      b64ToBytes(rawB64),
      { name: "AES-GCM" },
      false,
      ["encrypt", "decrypt"],
    );
  }

  async function exportKey(key) {
    return bytesToB64(new Uint8Array(await crypto.subtle.exportKey("raw", key)));
  }

  async function encryptText(key, text, aad) {
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: nonce,
        additionalData: encoder.encode(aad),
        tagLength: 128,
      },
      key,
      encoder.encode(text),
    );
    return {
      nonce: bytesToB64(nonce),
      ciphertext: bytesToB64(new Uint8Array(ciphertext)),
    };
  }

  async function decryptText(key, nonceB64, ciphertextB64, aad) {
    if (!nonceB64 || !ciphertextB64) {
      return "";
    }
    const plaintext = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: b64ToBytes(nonceB64),
        additionalData: encoder.encode(aad),
        tagLength: 128,
      },
      key,
      b64ToBytes(ciphertextB64),
    );
    return decoder.decode(plaintext);
  }

  async function verifyCheck(key) {
    if (!checkNonce || !checkCiphertext) {
      return false;
    }
    try {
      return (
        (await decryptText(key, checkNonce, checkCiphertext, checkAad())) ===
        VAULT_CHECK
      );
    } catch (_error) {
      return false;
    }
  }

  function setUnlockedUi() {
    createForm.hidden = true;
    unlockForm.hidden = true;
    lockButton.hidden = false;
    stateEl.textContent = "Unlocked";
    stateEl.classList.add("lock-badge-open");
  }

  function setLockedUi() {
    createForm.hidden = vaultConfigured;
    unlockForm.hidden = !vaultConfigured;
    lockButton.hidden = true;
    stateEl.textContent = vaultConfigured ? "Locked" : "Not set up";
    stateEl.classList.remove("lock-badge-open");
  }

  function enableCreateForm() {
    const form = document.getElementById("create-todo-form");
    if (!form) {
      return;
    }
    form.querySelectorAll(".title-editor, .note-editor").forEach((element) => {
      element.disabled = false;
    });
    const button = form.querySelector(".vault-action");
    if (button) {
      button.disabled = false;
    }
  }

  function enableTodoEditor(todo) {
    todo.querySelectorAll(".title-editor, .note-editor").forEach((element) => {
      element.disabled = false;
    });
    const button = todo.querySelector(".vault-action");
    if (button) {
      button.disabled = false;
    }
  }

  async function decryptTodoList() {
    const notesByTodo = new Map();
    const failedNotes = new Set();
    const ready = [];

    for (const todo of document.querySelectorAll("li.todo[data-todo-id]")) {
      const todoId = todo.dataset.todoId;
      const titleDisplay = todo.querySelector(".title-display");
      const noteDisplay = todo.querySelector(".note-display");
      const titleEditor = todo.querySelector(".title-editor");
      const noteEditor = todo.querySelector(".note-editor");
      const contentCiphertext = todo.dataset.contentCiphertext;

      if (contentCiphertext) {
        try {
          const plaintext = await decryptText(
            vaultKey,
            todo.dataset.contentNonce,
            contentCiphertext,
            contentAad(todoId),
          );
          const content = JSON.parse(plaintext);
          const title = typeof content.title === "string" ? content.title : "";
          const notes = typeof content.notes === "string" ? content.notes : "";

          titleDisplay.textContent = title || "(untitled)";
          titleDisplay.classList.remove("locked-note");
          noteDisplay.textContent = notes;
          noteDisplay.hidden = !notes;
          noteDisplay.classList.remove("locked-note");
          if (titleEditor) {
            titleEditor.value = title;
          }
          if (noteEditor) {
            noteEditor.value = notes;
          }
          notesByTodo.set(todoId, notes);
          ready.push(todo);
        } catch (_error) {
          titleDisplay.textContent = "Title could not be decrypted.";
          titleDisplay.classList.add("error-text");
        }
        continue;
      }

      const legacyNoteCiphertext = todo.dataset.noteCiphertext;
      if (legacyNoteCiphertext) {
        try {
          const notes = await decryptText(
            vaultKey,
            todo.dataset.noteNonce,
            legacyNoteCiphertext,
            legacyNoteAad(todoId),
          );
          noteDisplay.textContent = notes;
          noteDisplay.hidden = !notes;
          noteDisplay.classList.remove("locked-note");
          notesByTodo.set(todoId, notes);
        } catch (_error) {
          noteDisplay.textContent = "Note could not be decrypted.";
          noteDisplay.classList.add("error-text");
          failedNotes.add(todoId);
        }
      }
    }

    return { notesByTodo, failedNotes, ready };
  }

  async function migrateLegacyContent(notesByTodo, failedNotes) {
    let response;
    try {
      response = await fetch("/api/legacy-content", {
        headers: { Accept: "application/json" },
      });
    } catch (_error) {
      setStatus("Vault unlocked, but legacy content could not be checked.", true);
      return false;
    }
    if (!response.ok) {
      setStatus("Vault unlocked for this tab.");
      return false;
    }

    const data = await response.json();
    const items = Array.isArray(data.items) ? data.items : [];
    if (items.length === 0) {
      setStatus("Vault unlocked for this tab.");
      return false;
    }

    setStatus(`Migrating ${items.length} legacy todo(s) into the private vault…`);
    let migrated = 0;
    for (const item of items) {
      if (failedNotes.has(item.id) && !notesByTodo.has(item.id)) {
        continue;
      }
      const title = item.title || "Untitled";
      const notes = notesByTodo.has(item.id)
        ? notesByTodo.get(item.id)
        : item.notes || "";
      try {
        const encrypted = await encryptText(
          vaultKey,
          JSON.stringify({ title, notes }),
          contentAad(item.id),
        );
        const result = await fetch(
          `/api/todos/${encodeURIComponent(item.id)}/migrate-content`,
          {
            method: "POST",
            headers: {
              "Content-Type": "application/json",
              "X-CSRF-Token": csrfToken(),
              Accept: "application/json",
            },
            body: JSON.stringify({
              content_nonce: encrypted.nonce,
              content_ciphertext: encrypted.ciphertext,
            }),
          },
        );
        if (result.ok) {
          migrated += 1;
        }
      } catch (_error) {
        // Keep trying the rest; unmigrated todos remain available.
      }
    }

    if (migrated > 0) {
      setStatus(`Migrated ${migrated} todo(s). Reloading…`);
      window.location.reload();
      return true;
    }
    setStatus("Vault unlocked, but legacy todos could not be migrated.", true);
    return false;
  }

  async function unlockVault() {
    setUnlockedUi();
    const { notesByTodo, failedNotes, ready } = await decryptTodoList();
    const reloading = await migrateLegacyContent(notesByTodo, failedNotes);
    if (reloading) {
      return;
    }
    ready.forEach(enableTodoEditor);
    enableCreateForm();
  }

  async function init() {
    if (!window.crypto || !window.crypto.subtle) {
      setLockedUi();
      createForm.hidden = true;
      unlockForm.hidden = true;
      lockButton.hidden = true;
      stateEl.textContent = "Unavailable";
      setStatus(
        "This encryption needs a secure browser context. Open this app over HTTPS, or use localhost, instead of a plain-HTTP LAN address.",
        true,
      );
      return;
    }

    cryptographyAvailable = true;
    setLockedUi();
    const storedKey = sessionStorage.getItem(keyStorage);
    if (vaultConfigured && storedKey) {
      try {
        vaultKey = await importKey(storedKey);
        if (await verifyCheck(vaultKey)) {
          await unlockVault();
          return;
        }
      } catch (_error) {
        // Fall through and ask for the passphrase again.
      }
      sessionStorage.removeItem(keyStorage);
      vaultKey = null;
    }

    if (vaultConfigured) {
      setStatus("Enter your vault passphrase to unlock titles and notes in this tab.");
    } else {
      setStatus("Create a vault passphrase to start encrypting titles and notes.");
    }
  }

  createForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!cryptographyAvailable) {
      return;
    }
    const passphrase = newPassphrase.value;
    if (passphrase.length < 12) {
      setStatus("Vault passphrase must be at least 12 characters.", true);
      return;
    }
    if (passphrase !== confirmPassphrase.value) {
      setStatus("Vault passphrases do not match.", true);
      return;
    }

    try {
      setStatus("Creating private vault…");
      const saltBytes = crypto.getRandomValues(new Uint8Array(16));
      const key = await deriveKey(passphrase, saltBytes);
      const check = await encryptText(key, VAULT_CHECK, checkAad());
      const response = await fetch("/api/notes-vault", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-CSRF-Token": csrfToken(),
          Accept: "application/json",
        },
        body: JSON.stringify({
          salt: bytesToB64(saltBytes),
          check_nonce: check.nonce,
          check_ciphertext: check.ciphertext,
        }),
      });
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(data.error || "Could not create the private vault.");
      }

      salt = saltBytes;
      checkNonce = check.nonce;
      checkCiphertext = check.ciphertext;
      vaultConfigured = true;
      vaultKey = key;
      sessionStorage.setItem(keyStorage, await exportKey(key));
      newPassphrase.value = "";
      confirmPassphrase.value = "";
      await unlockVault();
    } catch (error) {
      setStatus(error.message || "Could not create the private vault.", true);
    }
  });

  unlockForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!cryptographyAvailable) {
      return;
    }
    if (!salt) {
      setStatus("The private vault salt is missing.", true);
      return;
    }
    try {
      setStatus("Unlocking the private vault…");
      const key = await deriveKey(unlockPassphrase.value, salt);
      if (!(await verifyCheck(key))) {
        setStatus("Wrong vault passphrase.", true);
        return;
      }
      vaultKey = key;
      sessionStorage.setItem(keyStorage, await exportKey(key));
      unlockPassphrase.value = "";
      await unlockVault();
    } catch (error) {
      setStatus(error.message || "Could not unlock the private vault.", true);
    }
  });

  lockButton.addEventListener("click", () => {
    sessionStorage.removeItem(keyStorage);
    window.location.reload();
  });

  document.addEventListener("submit", async (event) => {
    const form = event.target;
    if (!(form instanceof HTMLFormElement)) {
      return;
    }
    const titleEditor = form.querySelector(".title-editor");
    const noteEditor = form.querySelector(".note-editor");
    if (!titleEditor || !noteEditor) {
      return;
    }

    event.preventDefault();
    if (!vaultKey) {
      setStatus("Unlock the private vault first.", true);
      return;
    }
    if (titleEditor.disabled || noteEditor.disabled) {
      setStatus("Unlock the private vault to edit this todo.", true);
      return;
    }

    const title = titleEditor.value.trim();
    if (!title) {
      setStatus("A todo needs a title.", true);
      return;
    }

    const contentNonce = form.querySelector(".content-nonce");
    const contentCiphertext = form.querySelector(".content-ciphertext");
    if (!contentNonce || !contentCiphertext) {
      return;
    }
    const todoId =
      form.dataset.todoId || form.closest("li.todo")?.dataset.todoId;
    if (!todoId) {
      setStatus("Could not determine the todo id.", true);
      return;
    }

    try {
      const encrypted = await encryptText(
        vaultKey,
        JSON.stringify({ title, notes: noteEditor.value }),
        contentAad(todoId),
      );
      contentNonce.value = encrypted.nonce;
      contentCiphertext.value = encrypted.ciphertext;
      contentNonce.disabled = false;
      contentCiphertext.disabled = false;
      form.submit();
    } catch (_error) {
      setStatus("Could not encrypt the todo. Nothing was saved.", true);
    }
  });

  window.addEventListener("pageshow", (event) => {
    if (event.persisted) {
      window.location.reload();
    }
  });

  init();
})();
