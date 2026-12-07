"use strict";

for (const input of document.querySelectorAll("[data-secret-bytes]")) {
  input.addEventListener("input", () => {
    const bytes = new TextEncoder().encode(input.value).length;
    input.setCustomValidity(bytes > 8192 ? "Значение должно занимать до 8192 байт UTF-8." : "");
  });
}

for (const form of document.querySelectorAll('form[method="post"]')) {
  form.addEventListener("submit", (event) => {
    const button = event.submitter;
    if (button) {
      button.disabled = true;
      button.textContent = "Выполняется…";
    }
  });
}

window.addEventListener("pageshow", ({ persisted }) => {
  if (persisted) {
    location.reload();
  }
});
