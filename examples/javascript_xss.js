// Intentionally vulnerable example: DOM XSS (CWE-79). Do not use in production.
const params = new URLSearchParams(window.location.search);
document.getElementById("greeting").innerHTML = "Hello, " + params.get("name");
