import { expect, Locator, Page } from "@playwright/test";
import { consolePath } from "../console-path";

export class BucketSettingsPage {
  constructor(private readonly page: Page) {}

  get versioningSwitch(): Locator {
    return this.page.getByRole("switch", { name: /versioning/i });
  }

  async open(bucketName: string): Promise<void> {
    await this.page.goto(consolePath(`buckets/?bucket=${encodeURIComponent(bucketName)}`), {
      waitUntil: "domcontentloaded",
    });
    await expect(
      this.page.getByRole("navigation", { name: "Bucket navigation" }).getByRole("link", { name: "Bucket Settings" }),
    ).toBeVisible();
  }

  async openCustomPolicyEditor(): Promise<Locator> {
    await this.page.getByRole("button", { name: /edit access policy/i }).click();
    const dialog = this.page.getByRole("dialog").first();
    await expect(dialog.getByRole("heading", { name: /set policy/i })).toBeVisible();
    await dialog.getByRole("combobox").click();
    await this.page.getByRole("option", { name: /^custom$/i }).click();
    return dialog;
  }
}
