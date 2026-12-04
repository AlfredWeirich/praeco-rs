export async function loadPortalOrders() {
  const target = document.getElementById("portal-output");
  if (!target) return;
  try {
    const resp = await fetch("/api/orders?tenant=acme");
    const data = await resp.json();
    target.textContent = JSON.stringify(data, null, 2);
  } catch (err) {
    target.textContent = `Error: ${err}`;
  }
}

if (typeof document !== "undefined") {
  loadPortalOrders();
}
