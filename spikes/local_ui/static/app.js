// Ask the local service for its status and show it on the page.
const statusElement = document.getElementById("status");

fetch("/api/health")
  .then((response) => response.json())
  .then((body) => {
    statusElement.textContent = body.status === "ok" ? "running locally" : "unexpected reply";
  })
  .catch(() => {
    statusElement.textContent = "not reachable";
  });
