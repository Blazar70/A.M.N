import { test, expect } from "@playwright/test";

test("opens on the dashboard and contacts no other site", async ({ page }) => {
  const outside = [];
  page.on("request", (r) => { if (new URL(r.url()).hostname !== "localhost") outside.push(r.url()); });
  await page.goto("/");
  await expect(page).toHaveURL(/\/dashboard$/);
  await expect(page.locator(".dash-title")).toHaveText("A.M.N");
  await expect(page.locator(".dash-subtitle")).toHaveText("Advanced Monitoring for Networks");
  await expect(page.locator("#devCount")).not.toHaveText("—");
  for (const p of ["network", "scanning", "vulnerabilities", "alerts", "reports", "settings"]) {
    await page.goto("/" + p);
    await expect(page.locator("h1").first()).toBeVisible();
  }
  expect(outside).toEqual([]);
});

// One workflow so parallel workers cannot read inventory before the scan finishes.
// Run against a temporary local database with the Compose lab already running.
test("simulated scan, inventory, findings, alerts and printable report", async ({ page }) => {
  await page.goto("/");
  await page.locator('[data-route="/scanning"]').click();
  await expect(page.locator('[data-mode="sim"]')).toHaveClass(/active/);
  await page.locator("#scanBtn").click();
  await expect(page.locator(".dcard")).toHaveCount(4, { timeout: 30000 });
  await expect(page.locator("#stOnline")).toHaveText("4");
  await expect(page.locator(".dcard").filter({ hasText: "(Simulated)" })).toHaveCount(4);
  await expect(page.locator(".port-chip").filter({ hasText: /^1883$/ })).toBeVisible();

  await page.goto("/devices");
  await expect(page).toHaveURL(/\/network$/);
  const camera = page.locator(".dev-row").filter({ hasText: "192.0.2.10" });
  await camera.locator('[data-action="edit"]').click();
  const label = 'Lab <b>camera</b> "A" & B';
  await page.locator("#editLabelInput").fill(label);
  await page.locator("#editSaveBtn").click();
  await expect(camera.locator(".dev-row-name")).toHaveText(label);
  await page.reload();
  await expect(camera.locator(".dev-row-name")).toHaveText(label);
  await camera.locator('[data-action="view"]').click();
  await expect(page.locator("#vTitle")).toContainText(label);

  await page.goto("/vulnerabilities");
  await expect(page.locator(".vulncard").filter({ hasText: label }).first()).toBeVisible();
  await expect(page.locator(".vulncard .sev").first()).toBeVisible();
  await page.goto("/alerts");
  await expect(page.locator(".alertcard").first()).toBeVisible();

  await page.goto("/reports");
  const popup = page.waitForEvent("popup");
  await page.locator("[data-report-id]").filter({ hasText: "Simulated Lab Scan" }).first().click();
  const report = await popup;
  await expect(report.locator(".brand")).toContainText("A.M.N");
  await expect(report.locator("body")).toContainText(label);
  await report.close();

  await page.goto("/settings");
  await page.locator(".switch").click();
  await expect(page.locator("body")).toHaveAttribute("data-theme", "light");
  await page.goto("/dashboard");
  await expect(page.locator("body")).toHaveAttribute("data-theme", "light");
});
