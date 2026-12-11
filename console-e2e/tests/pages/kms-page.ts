import { expect, Page } from "@playwright/test";
import { consolePath } from "../console-path";

export class KmsPage {
  constructor(private readonly page: Page) {}

  async open(): Promise<void> {
    await this.page.goto(consolePath("sse/"), { waitUntil: "domcontentloaded" });
  }

  async configureLocalBackend(keyDir: string): Promise<void> {
    const backendCombo = this.page.getByRole("combobox", { name: /kms backend/i });
    await expect(backendCombo).toBeVisible();
    await backendCombo.click();
    await this.page.getByRole("option", { name: /local/i }).click();

    const keyDirInput = this.page.getByRole("textbox", { name: /key dir|directory|path/i }).first();
    await expect(keyDirInput).toBeVisible();
    await keyDirInput.fill(keyDir);

    const saveButton = this.page.getByRole("button", { name: /save configuration|reconfigure kms/i }).first();
    await expect(saveButton).toBeEnabled();
    await saveButton.click();
  }

  async startIfStopped(): Promise<void> {
    const startButton = this.page.getByRole("button", { name: /start kms/i }).first();
    await expect(startButton).toBeVisible({ timeout: 20_000 });
    await startButton.click();

    const confirmDialog = this.page.locator('[role="alertdialog"], [role="dialog"]').first();
    if (await confirmDialog.isVisible({ timeout: 5_000 }).catch(() => false)) {
      const confirmButton = confirmDialog.getByRole("button", { name: /confirm|start|continue/i }).last();
      await expect(confirmButton).toBeVisible();
      await confirmButton.click();
    }
  }

  async createKey(name: string): Promise<void> {
    const createKeyButton = this.page.getByRole("button", { name: /create key/i }).first();
    await expect(createKeyButton).toBeEnabled({ timeout: 30_000 });
    await createKeyButton.click();

    await this.page.locator("#kms-key-name").fill(name);
    const dialog = this.page.getByRole("dialog");
    await dialog.getByRole("button", { name: /create|save|confirm|submit/i }).last().click();

    await expect(
      this.page.locator("#kms-keys").getByText(name, { exact: false }).locator("visible=true").first(),
    ).toBeVisible({ timeout: 20_000 });
  }
}
