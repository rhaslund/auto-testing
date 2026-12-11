import { expect, Page } from "@playwright/test";
import { consolePath } from "../console-path";

const accessKey = process.env.RUSTFS_ACCESS_KEY || "rustfs@test";
const secretKey = process.env.RUSTFS_SECRET_KEY || "rustfs@test";

export class LoginPage {
  constructor(private readonly page: Page) {}

  async login(): Promise<void> {
    await this.page.addInitScript(() => {
      window.localStorage.setItem("i18nextLng", "en");
      window.localStorage.setItem("locale", "en");
    });

    await this.page.goto(consolePath("auth/login/"), { waitUntil: "domcontentloaded" });

    const accessKeyInput = this.page.locator("#accessKey");
    const secretKeyInput = this.page.locator("#secretKey");
    await expect(accessKeyInput).toBeVisible({ timeout: 30_000 });
    await accessKeyInput.fill(accessKey);
    await secretKeyInput.fill(secretKey);
    await this.page.locator('button[type="submit"]').click();

    await expect(this.page).not.toHaveURL(/\/auth\/login/, { timeout: 30_000 });
  }
}
