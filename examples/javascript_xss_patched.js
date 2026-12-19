// Patched example: untrusted data is inserted as text, not HTML. Review and test before use.
const params = new URLSearchParams(window.location.search);
document.getElementById("greeting").textContent = "Hello, " + params.get("name");
