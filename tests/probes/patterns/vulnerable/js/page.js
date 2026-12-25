window.addEventListener("message", (event) => { // expect: SAST-WEB-001
  document.title = event.data;
});
function go() {
  window.location = new URLSearchParams(location.search).get("next"); // expect: SAST-REDIR-001
}
