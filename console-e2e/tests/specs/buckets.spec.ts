import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { test, expect } from "../fixtures";
import { BucketsPage } from "../pages/buckets-page";
import { BucketSettingsPage } from "../pages/bucket-settings-page";
import { createTestData } from "../test-data";

test.describe("Bucket management", { tag: ["@console", "@environment:local"] }, () => {
  test("CONSOLE-BKT-001 creates a bucket and uploads an object", async ({ consolePage }) => {
    const { bucketName, objectFileName, suffix } = createTestData();
    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.open();
    await bucketsPage.createBucket(bucketName);
    await bucketsPage.openBucket(bucketName);

    const tmpFile = path.join(os.tmpdir(), objectFileName);
    fs.writeFileSync(tmpFile, `rustfs console e2e payload ${suffix}\n`, "utf8");

    try {
      const uploadButton = consolePage.getByRole("button", { name: /upload/i }).first();
      await expect(uploadButton).toBeVisible();
      await uploadButton.click();

      await consolePage.locator('input[type="file"]').first().setInputFiles(tmpFile);
      const uploadDialog = consolePage.getByRole("dialog");
      if (await uploadDialog.isVisible()) {
        const startButton = uploadDialog.getByRole("button", { name: /upload|start|confirm|submit/i }).last();
        if (await startButton.isVisible()) {
          await startButton.click();
        }
      }

      await expect(consolePage.getByText(objectFileName, { exact: false }).first()).toBeVisible({
        timeout: 30_000,
      });
    } finally {
      fs.rmSync(tmpFile, { force: true });
    }
  });

  test("CONSOLE-BKT-002 rejects a bucket name shorter than three characters", async ({ consolePage }) => {
    const bucketsPage = new BucketsPage(consolePage);
    await bucketsPage.open();
    const dialog = await bucketsPage.openCreateDialog();
    const bucketInput = dialog.locator("#bucket-name");
    await bucketInput.fill("ab");

    const createButton = dialog.getByRole("button", { name: /create|confirm|submit|save/i }).last();
    await expect(createButton).toBeDisabled();
    await expect(dialog.getByText(/at least 3|minimum.*3|3 characters/i)).toBeVisible();
    await expect(dialog).toBeVisible();
  });

  test("CONSOLE-BKT-003 creates a bucket with versioning enabled and verifies the setting", async ({
    consolePage,
  }) => {
    const { bucketName } = createTestData();
    const bucketsPage = new BucketsPage(consolePage);
    const bucketSettingsPage = new BucketSettingsPage(consolePage);
    await bucketsPage.open();
    await bucketsPage.createBucket(bucketName, true);

    await bucketSettingsPage.open(bucketName);
    await expect(bucketSettingsPage.versioningSwitch).toHaveAttribute("aria-checked", "true");
  });

  test("P0-BKT-001 preserves bucket policy input when saving fails", async ({ consolePage }) => {
    const { bucketName } = createTestData();
    const bucketsPage = new BucketsPage(consolePage);
    const bucketSettingsPage = new BucketSettingsPage(consolePage);
    const policyText = JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Principal: { AWS: ["*"] },
            Action: ["s3:GetObject"],
            Resource: [`arn:aws:s3:::${bucketName}/*`],
          },
        ],
      },
      null,
      2,
    );
    let policySaveCount = 0;

    await consolePage.route("**/*", async (route) => {
      const request = route.request();
      const url = request.url();
      if (
        request.method() === "PUT" &&
        url.includes(`/${bucketName}`) &&
        /[?&]policy(?:=|&|$)/.test(url)
      ) {
        policySaveCount += 1;
        await route.fulfill({
          status: 500,
          contentType: "application/xml",
          body: "<Error><Message>forced policy save failure</Message></Error>",
        });
        return;
      }
      await route.fallback();
    });

    await bucketsPage.open();
    await bucketsPage.createBucket(bucketName);
    await bucketSettingsPage.open(bucketName);
    const dialog = await bucketSettingsPage.openCustomPolicyEditor();
    const policyInput = dialog.locator("textarea");
    await policyInput.fill(policyText);
    await dialog.getByRole("button", { name: /save policy/i }).click();

    await expect.poll(() => policySaveCount).toBe(1);
    await expect(dialog).toBeVisible();
    await expect(policyInput).toHaveValue(policyText);
    await expect(consolePage.locator("body")).toContainText(/forced policy save failure|edit failed|failed/i);
  });
});
