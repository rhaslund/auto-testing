import { expect, test } from "../fixtures";
import {
  localSite,
  mockSiteReplication,
  remoteSite,
} from "../helpers/console-mocks";
import { SiteReplicationPage } from "../pages/site-replication-page";

test.describe("Site replication", { tag: ["@console", "@environment:local"] }, () => {
  test("CONSOLE-SITE-001 shows the setup state and validates required remote-site fields", async ({
    consolePage,
  }) => {
    await mockSiteReplication(consolePage, { enabled: false });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    await expect(consolePage.getByText("Not configured", { exact: true })).toBeVisible();
    await expect(
      consolePage.getByText(/add a remote site to initialize site replication/i).first(),
    ).toBeVisible();

    const dialog = await siteReplicationPage.openAddDialog();
    await expect(dialog.getByRole("heading", { name: /set up site replication/i })).toBeVisible();

    await siteReplicationPage.save(dialog);
    await expect(dialog.getByText("Endpoint is required")).toBeVisible();
    await expect(dialog.getByText("Access Key is required")).toBeVisible();
    await expect(dialog.getByText("Secret Key is required")).toBeVisible();
    await expect(dialog).toBeVisible();
  });

  test("CONSOLE-SITE-002 adds a remote site with ILM expiry replication enabled", async ({ consolePage }) => {
    const state = await mockSiteReplication(consolePage, { enabled: false });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    const dialog = await siteReplicationPage.openAddDialog();
    await siteReplicationPage.fillRemoteSite(dialog, {
      name: "remote-c",
      endpoint: "http://127.0.0.1:9200",
      accessKey: "rustfsadmin",
      secretKey: "rustfsadmin",
    });

    const ilmExpirySwitch = dialog.getByRole("switch", { name: /replicate ilm expiry/i });
    await expect(ilmExpirySwitch).toHaveAttribute("aria-checked", "false");
    await ilmExpirySwitch.click();
    await expect(ilmExpirySwitch).toHaveAttribute("aria-checked", "true");

    await siteReplicationPage.save(dialog);

    await expect.poll(() => state.addPayloads.length).toBe(1);
    expect(state.addQueries[0]).toContain("replicateILMExpiry=true");
    expect(state.addPayloads[0]).toEqual([
      {
        name: "remote-c",
        endpoints: "http://127.0.0.1:9200",
        accessKey: "rustfsadmin",
        secretKey: "rustfsadmin",
        skipTlsVerify: false,
        caCertPem: "",
      },
    ]);
    await expect(consolePage.locator("body")).toContainText(/site replication configuration saved/i);
    await expect(consolePage.getByRole("dialog")).toHaveCount(0);
  });

  test("CONSOLE-SITE-003 shows configured peers, health, and replication controls", async ({ consolePage }) => {
    await mockSiteReplication(consolePage, {
      enabled: true,
      sites: [localSite(), remoteSite()],
    });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    await expect(consolePage.getByRole("heading", { name: "Site Replication", exact: true })).toBeVisible();
    await expect(consolePage.getByRole("heading", { name: "Replication Health" })).toBeVisible();
    await expect(consolePage.getByRole("heading", { name: "Replicated Scope" })).toBeVisible();
    await expect(consolePage.getByRole("heading", { name: "Replication Controls" })).toBeVisible();
    await expect(consolePage.getByText("remote-site", { exact: true }).first()).toBeVisible();
    await expect(consolePage.getByText("Current Site", { exact: true }).first()).toBeVisible();
    await expect(consolePage.getByRole("button", { name: /^add site$/i }).first()).toBeVisible();
    await expect(consolePage.getByRole("button", { name: /remove all sites/i })).toBeVisible();
  });

  test("CONSOLE-SITE-004 validates and submits a peer endpoint change", async ({ consolePage }) => {
    const state = await mockSiteReplication(consolePage, {
      enabled: true,
      sites: [localSite(), remoteSite()],
    });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    await siteReplicationPage.openPeerActions("remote-site");
    await consolePage.getByRole("menuitem", { name: /edit site/i }).click();

    const dialog = consolePage.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /edit site/i })).toBeVisible();

    await dialog.locator("#site-edit-endpoint").fill("");
    await dialog.getByRole("button", { name: /^save$/i }).click();
    await expect(dialog.getByText("Endpoint is required")).toBeVisible();

    await dialog.locator("#site-edit-endpoint").fill("http://127.0.0.1:9300");
    await dialog.getByRole("button", { name: /^save$/i }).click();

    await expect.poll(() => state.editPayloads.length).toBe(1);
    expect(state.editPayloads[0]).toMatchObject({
      endpoint: "http://127.0.0.1:9300",
      name: "remote-site",
      deploymentID: "deploy-remote",
      sync: "enable",
    });
    await expect(consolePage.locator("body")).toContainText(/save success/i);
    await expect(consolePage.getByText(/resync recommended/i).first()).toBeVisible();
  });

  test("CONSOLE-SITE-005 confirms before removing a peer site", async ({ consolePage }) => {
    const state = await mockSiteReplication(consolePage, {
      enabled: true,
      sites: [localSite(), remoteSite()],
    });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    await siteReplicationPage.openPeerActions("remote-site");
    await consolePage.getByRole("menuitem", { name: /remove site/i }).click();

    const confirmation = consolePage
      .getByRole("alertdialog")
      .filter({ hasText: /are you sure you want to remove this site/i });
    await expect(confirmation).toBeVisible();
    expect(state.removePayloads).toHaveLength(0);

    await confirmation.getByRole("button", { name: /^confirm$/i }).click();

    await expect.poll(() => state.removePayloads.length).toBe(1);
    expect(state.removePayloads[0]).toEqual({ sites: ["remote-site"], all: false });
    await expect(consolePage.locator("body")).toContainText(/delete success/i);
  });

  test("CONSOLE-SITE-006 starts resync for a remote peer", async ({ consolePage }) => {
    const state = await mockSiteReplication(consolePage, {
      enabled: true,
      sites: [localSite(), remoteSite()],
    });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    await siteReplicationPage.openPeerActions("remote-site");
    await consolePage.getByRole("menuitem", { name: /start resync/i }).click();

    await expect.poll(() => state.resyncUrls.length).toBe(1);
    expect(state.resyncUrls[0]).toContain("operation=start");
    await expect(consolePage.locator("body")).toContainText(/resync request started successfully/i);
  });

  test("CONSOLE-SITE-007 confirms before disabling group-wide ILM expiry replication", async ({ consolePage }) => {
    const state = await mockSiteReplication(consolePage, {
      enabled: true,
      sites: [localSite(), remoteSite()],
    });
    const siteReplicationPage = new SiteReplicationPage(consolePage);
    await siteReplicationPage.open();

    await consolePage.getByRole("button", { name: /disable ilm expiry/i }).click();
    const confirmation = consolePage
      .getByRole("alertdialog")
      .filter({ hasText: /disable ilm expiry rule replication for every site/i });
    await expect(confirmation).toBeVisible();

    await confirmation.getByRole("button", { name: /^confirm$/i }).click();

    await expect.poll(() => state.editQueries.length).toBe(1);
    expect(state.editQueries[0]).toContain("disableILMExpiryReplication=true");
    await expect(consolePage.locator("body")).toContainText(/save success/i);
  });
});
