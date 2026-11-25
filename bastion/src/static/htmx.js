htmx.on("htmx:configRequest", (e) => {
  const csrf = document.querySelector("meta[name=csrf]").content;
  if (csrf) {
    e.detail.headers["X-CSRF-Token"] = csrf;
  }
});
