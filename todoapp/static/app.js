function clearNotesKeys() {
  for (const key of Object.keys(sessionStorage)) {
    if (key.startsWith("todothing:notes-key:")) {
      sessionStorage.removeItem(key);
    }
  }
}

if (["/login", "/register"].includes(window.location.pathname)) {
  clearNotesKeys();
}

window.addEventListener("pageshow", (event) => {
  if (event.persisted) {
    window.location.reload();
  }
});

document.addEventListener("submit", (event) => {
  const form = event.target;
  if (!(form instanceof HTMLFormElement)) {
    return;
  }
  const message = form.dataset.confirm;
  if (message && !window.confirm(message)) {
    event.preventDefault();
    return;
  }
  if (new URL(form.action, window.location.href).pathname.endsWith("/logout")) {
    clearNotesKeys();
  }
});
