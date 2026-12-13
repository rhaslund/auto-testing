import { expect, Locator, Page } from "@playwright/test";
import { consolePath } from "../console-path";

export interface S3TierInput {
  name: string;
  endpoint: string;
  accessKey: string;
  secretKey: string;
  bucket: string;
  prefix: string;
  region: string;
  storageClass?: string;
}

export class TiersPage {
  constructor(private readonly page: Page) {}

  async open(): Promise<void> {
    await this.page.goto(consolePath("tiers/"), { waitUntil: "domcontentloaded" });
    await expect(this.page.getByRole("heading", { name: "Tiers", exact: true })).toBeVisible();
  }

  get addTierButton(): Locator {
    return this.page.getByRole("button", { name: /^add tier$/i }).first();
  }

  async openAddDialog(): Promise<Locator> {
    await expect(this.addTierButton).toBeEnabled({ timeout: 20_000 });
    await this.addTierButton.click();

    const dialog = this.page.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /^add tier$/i })).toBeVisible();
    return dialog;
  }

  async selectProvider(dialog: Locator, provider: string): Promise<void> {
    await dialog.getByRole("button", { name: new RegExp(provider, "i") }).first().click();
    await expect(dialog.getByText(/selected type/i)).toBeVisible();
  }

  async fillS3Tier(dialog: Locator, tier: S3TierInput): Promise<void> {
    await dialog.locator("#tier-name").fill(tier.name);
    await dialog.locator("#tier-endpoint").fill(tier.endpoint);
    await dialog.locator("#tier-access-key").fill(tier.accessKey);
    await dialog.locator("#tier-secret-key").fill(tier.secretKey);
    await dialog.locator("#tier-bucket").fill(tier.bucket);
    await dialog.locator("#tier-prefix").fill(tier.prefix);
    await dialog.locator("#tier-region").fill(tier.region);
    if (tier.storageClass) {
      await dialog.locator("#tier-storage-class").fill(tier.storageClass);
    }
  }

  async fillGcsTier(dialog: Locator, tier: Omit<S3TierInput, "accessKey" | "secretKey">, credentials: string) {
    await dialog.locator("#tier-name").fill(tier.name);
    await dialog.locator("#tier-endpoint").fill(tier.endpoint);
    await dialog.locator("#tier-bucket").fill(tier.bucket);
    await dialog.locator("#tier-prefix").fill(tier.prefix);
    await dialog.locator("#tier-region").fill(tier.region);
    await dialog.locator("#tier-credentials").fill(credentials);
  }

  tierRow(name: string): Locator {
    return this.page.getByRole("row").filter({ hasText: name }).first();
  }

  async openUpdateKey(name: string): Promise<Locator> {
    await this.tierRow(name).getByRole("button", { name: /update key/i }).click();
    const dialog = this.page.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /update key/i })).toBeVisible();
    return dialog;
  }
}
