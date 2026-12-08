import { expect, test } from "@playwright/test";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { consolePath, loginToConsole } from "./helpers";

const runSuffix = Date.now().toString(36).slice(-6);
const bucketName = `e2e-console-${runSuffix}`;
const objectFileName = `hello-${runSuffix}.txt`;
const iamUsername = `e2euser${runSuffix}`;
const iamPassword = `RustFS@E2E#${runSuffix}!`;
const kmsKeyDir = process.env.RUSTFS_KMS_KEY_DIR || "/data/.kms";
const kmsKeyName = `e2e-key-${runSuffix}`;

test.describe.serial("RustFS Console E2E", () => {
  test("1. create bucket and upload object via Console", async ({ page }) => {
    await loginToConsole(page);

    // Navigate to Buckets (/browser/) and create a bucket
    await page.goto(consolePath("browser/"), { waitUntil: "domcontentloaded" });

    const createBucketBtn = page.getByRole("button", { name: /create bucket|new bucket/i }).first();
    await expect(createBucketBtn).toBeVisible();
    await createBucketBtn.click();

    const bucketInput = page.locator("#bucket-name");
    await expect(bucketInput).toBeVisible();
    await bucketInput.fill(bucketName);

    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /create|confirm|submit|save/i }).last().click();

    // Verify bucket appears in list
    await expect(page.getByText(bucketName, { exact: true }).first()).toBeVisible({ timeout: 20_000 });

    // Open the bucket in Object Browser and upload a test file
    await page.goto(consolePath(`browser/?bucket=${encodeURIComponent(bucketName)}`), {
      waitUntil: "domcontentloaded",
    });

    const tmpFile = path.join(os.tmpdir(), objectFileName);
    fs.writeFileSync(tmpFile, `rustfs console e2e payload ${runSuffix}\n`, "utf8");

    try {
      const uploadBtn = page.getByRole("button", { name: /upload/i }).first();
      await expect(uploadBtn).toBeVisible();
      await uploadBtn.click();

      // Upload modal contains a file input
      const fileInput = page.locator('input[type="file"]').first();
      await fileInput.setInputFiles(tmpFile);

      // Click Upload / Start Upload inside the dialog if a confirmation button is shown
      const uploadDialog = page.getByRole("dialog");
      if (await uploadDialog.isVisible()) {
        const startBtn = uploadDialog.getByRole("button", { name: /upload|start|confirm|submit/i }).last();
        if (await startBtn.isVisible()) {
          await startBtn.click();
        }
      }

      // Verify uploaded object appears in the browser list
      await expect(page.getByText(objectFileName, { exact: false }).first()).toBeVisible({ timeout: 30_000 });
    } finally {
      fs.rmSync(tmpFile, { force: true });
    }
  });

  test("2. create IAM user via Console", async ({ page }) => {
    await loginToConsole(page);

    await page.goto(consolePath("users/"), { waitUntil: "domcontentloaded" });

    const addUserBtn = page.getByRole("button", { name: /add user|create user|new user|add/i }).first();
    await expect(addUserBtn).toBeVisible();
    await addUserBtn.click();

    await expect(page.locator("#new-user-access-key")).toBeVisible();
    await page.locator("#new-user-access-key").fill(iamUsername);
    await page.locator("#new-user-password").fill(iamPassword);

    const dialog = page.getByRole("dialog");
    await dialog.getByRole("button", { name: /submit|create|save|confirm/i }).last().click();

    await expect(page.getByText(iamUsername, { exact: true }).first()).toBeVisible({ timeout: 20_000 });
  });

  test("3. configure Local KMS, start service, and create KMS key via Console", async ({ page }) => {
    await loginToConsole(page);

    await page.goto(consolePath("sse/"), { waitUntil: "domcontentloaded" });

    // Switch KMS Backend combobox from default Vault to Local filesystem
    const backendCombo = page.getByRole("combobox", { name: /kms backend/i });
    await expect(backendCombo).toBeVisible();
    await backendCombo.click();
    await page.getByRole("option", { name: /local/i }).click();

    // Fill local key directory path
    const keyDirInput = page.getByRole("textbox", { name: /key dir|directory|path/i }).first();
    await expect(keyDirInput).toBeVisible();
    await keyDirInput.fill(kmsKeyDir);

    const saveBtn = page.getByRole("button", { name: /save configuration|reconfigure kms/i }).first();
    await expect(saveBtn).toBeEnabled();
    await saveBtn.click();

    // Start KMS if not yet running
    const startBtn = page.getByRole("button", { name: /start kms/i }).first();
    await expect(startBtn).toBeVisible({ timeout: 20_000 });
    await startBtn.click();

    // Handle confirmation alertdialog/dialog when starting KMS
    const confirmDialog = page.locator('[role="alertdialog"], [role="dialog"]').first();
    if (await confirmDialog.isVisible({ timeout: 5_000 }).catch(() => false)) {
      const confirmBtn = confirmDialog.getByRole("button", { name: /confirm|start|continue/i }).last();
      await expect(confirmBtn).toBeVisible();
      await confirmBtn.click();
    }

    // Wait for KMS to enter Running state and Create Key button to become enabled
    const createKeyBtn = page.getByRole("button", { name: /create key/i }).first();
    await expect(createKeyBtn).toBeEnabled({ timeout: 30_000 });
    await createKeyBtn.click();

    await expect(page.locator("#kms-key-name")).toBeVisible();
    await page.locator("#kms-key-name").fill(kmsKeyName);

    const keyDialog = page.getByRole("dialog");
    await keyDialog.getByRole("button", { name: /create|save|confirm|submit/i }).last().click();

    // Responsive layout renders both a hidden mobile card and a visible desktop table row
    await expect(
      page.locator("#kms-keys").getByText(kmsKeyName, { exact: false }).locator("visible=true").first(),
    ).toBeVisible({ timeout: 20_000 });
  });
});
