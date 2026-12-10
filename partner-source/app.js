import { listServices } from "./service-engine.mjs";

const { services } = listServices();

document.querySelector("#total").textContent =
  services.length;

document.querySelector("#operational").textContent =
  services.filter(service =>
    service.status === "operational"
  ).length;

document.querySelector("#degraded").textContent =
  services.filter(service =>
    service.status === "degraded"
  ).length;

const table = document.querySelector("#services");

for (const service of services) {
  const row = document.createElement("tr");
  const name = document.createElement("td");
  const status = document.createElement("td");

  name.textContent = service.name;
  status.textContent = service.status;
  status.className = service.status;

  row.append(name, status);
  table.append(row);
}
