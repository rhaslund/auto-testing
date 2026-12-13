import { expect, Locator, Page } from "@playwright/test";
import { consolePath } from "../console-path";

export interface RemoteSiteInput {
  name?: string;
  endpoint: string;
  accessKey: string;
  secretKey: string;
}

export class SiteReplicationPage {
  constructor(private readonly page: Page) {}

  async open(): Promise<void> {
    await this.page.goto(consolePath("site-replication/"), { waitUntil: "domcontentloaded" });
    await expect(this.page.getByRole("heading", { name: "Site Replication", exact: true })).toBeVisible();
  }

  get addSiteButton(): Locator {
    return this.page.getByRole("button", { name: /^add site$/i }).first();
  }

  async openAddDialog(): Promise<Locator> {
    await expect(this.addSiteButton).toBeVisible();
    await this.addSiteButton.click();

    const dialog = this.page.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /add site|set up site replication/i })).toBeVisible();
    return dialog;
  }

  async fillRemoteSite(dialog: Locator, site: RemoteSiteInput): Promise<void> {
    if (site.name !== undefined) {
      await dialog.locator("#site-name-0").fill(site.name);
    }
    await dialog.locator("#site-endpoint-0").fill(site.endpoint);
    await dialog.locator("#site-access-0").fill(site.accessKey);
    await dialog.locator("#site-secret-0").fill(site.secretKey);
  }

  async save(dialog: Locator): Promise<void> {
    await dialog.getByRole("button", { name: /^save$/i }).click();
  }

  peerRow(name: string): Locator {
    return this.page.getByRole("row").filter({ hasText: name }).first();
  }

  async openPeerActions(name: string): Promise<void> {
    await this.peerRow(name).getByRole("button", { name: /actions/i }).click();
  }
}
