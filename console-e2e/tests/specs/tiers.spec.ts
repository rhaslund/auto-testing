import { expect, test } from "../fixtures";
import { mockTiers } from "../helpers/console-mocks";
import { TiersPage } from "../pages/tiers-page";

const tierRows = [
  {
    type: "s3",
    s3: {
      name: "ARCHIVE_A",
      endpoint: "https://s3.example.com",
      bucket: "archive-a",
      prefix: "logs/",
      region: "us-east-1",
    },
  },
  {
    type: "gcs",
    gcs: {
      name: "GCS_A",
      endpoint: "https://storage.googleapis.com",
      bucket: "gcs-a",
      prefix: "cold/",
      region: "us-central1",
    },
  },
];

test.describe("Tiered storage", { tag: ["@console", "@environment:local"] }, () => {
  test("CONSOLE-TIER-001 renders the empty state and toolbar actions", async ({ consolePage }) => {
    await mockTiers(consolePage, { tiers: [] });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    await expect(consolePage.getByRole("button", { name: /^add tier$/i })).toBeVisible();
    await expect(consolePage.getByRole("button", { name: /^refresh$/i })).toBeVisible();
    await expect(consolePage.getByText("No Tiers", { exact: true })).toBeVisible();
    await expect(consolePage.getByText(/add tiers to configure remote storage destinations/i)).toBeVisible();
  });

  test("CONSOLE-TIER-002 lists tiers and refreshes the configuration request", async ({ consolePage }) => {
    const state = await mockTiers(consolePage, { tiers: tierRows });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    const archiveRow = tiersPage.tierRow("ARCHIVE_A");
    await expect(archiveRow).toContainText("AWS S3");
    await expect(archiveRow).toContainText("s3.example.com");
    await expect(archiveRow).toContainText("archive-a");
    await expect(archiveRow).toContainText("logs/");
    await expect(archiveRow).toContainText("us-east-1");

    const gcsRow = tiersPage.tierRow("GCS_A");
    await expect(gcsRow).toContainText("Google Cloud Storage");
    await expect(gcsRow).toContainText("gcs-a");
    await expect(gcsRow).toContainText("cold/");

    await consolePage.getByRole("button", { name: /^refresh$/i }).click();
    await expect.poll(() => state.listHits).toBe(2);
  });

  test("CONSOLE-TIER-003 validates the tier name and creates an S3 tier", async ({ consolePage }) => {
    const state = await mockTiers(consolePage, { tiers: tierRows });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    const dialog = await tiersPage.openAddDialog();
    const saveButton = dialog.getByRole("button", { name: /^save$/i });
    await expect(saveButton).toBeDisabled();
    await expect(dialog.getByRole("button", { name: /aws s3/i })).toBeVisible();
    await expect(dialog.getByRole("button", { name: /google cloud storage/i })).toBeVisible();

    await tiersPage.selectProvider(dialog, "aws s3");
    await expect(dialog.getByText("Selected Type")).toBeVisible();
    await expect(saveButton).toBeEnabled();

    await saveButton.click();
    await expect(dialog.getByText("Please enter rule name")).toBeVisible();

    await tiersPage.fillS3Tier(dialog, {
      name: "archive-demo",
      endpoint: "https://s3.us-east-1.amazonaws.com",
      accessKey: "AKIADEMO",
      secretKey: "secret-demo",
      bucket: "demo-bucket",
      prefix: "archive/",
      region: "us-east-1",
      storageClass: "STANDARD_IA",
    });
    await saveButton.click();

    await expect.poll(() => state.createPayloads.length).toBe(1);
    expect(state.createPayloads[0]).toEqual({
      type: "s3",
      s3: {
        name: "ARCHIVEDEMO",
        endpoint: "https://s3.us-east-1.amazonaws.com",
        bucket: "demo-bucket",
        prefix: "archive/",
        region: "us-east-1",
        storageClass: "STANDARD_IA",
        accessKey: "AKIADEMO",
        secretKey: "secret-demo",
      },
    });
    await expect(consolePage.locator("body")).toContainText(/create success/i);
    await expect(consolePage.getByRole("dialog")).toHaveCount(0);
  });

  test("CONSOLE-TIER-004 creates a GCS tier from the credentials JSON variant", async ({ consolePage }) => {
    const state = await mockTiers(consolePage, { tiers: [] });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    const dialog = await tiersPage.openAddDialog();
    await tiersPage.selectProvider(dialog, "google cloud storage");

    await expect(dialog.locator("#tier-credentials")).toBeVisible();
    await expect(dialog.locator("#tier-access-key")).toHaveCount(0);
    await expect(dialog.locator("#tier-secret-key")).toHaveCount(0);

    const credentials = '{"type":"service_account","project_id":"demo"}';
    await tiersPage.fillGcsTier(
      dialog,
      {
        name: "gcs_archive",
        endpoint: "https://storage.googleapis.com",
        bucket: "gcs-demo",
        prefix: "cold/",
        region: "us-central1",
      },
      credentials,
    );
    await dialog.getByRole("button", { name: /^save$/i }).click();

    await expect.poll(() => state.createPayloads.length).toBe(1);
    expect(state.createPayloads[0]).toEqual({
      type: "gcs",
      gcs: {
        name: "GCS_ARCHIVE",
        endpoint: "https://storage.googleapis.com",
        bucket: "gcs-demo",
        prefix: "cold/",
        region: "us-central1",
        storageClass: "STANDARD",
        creds: credentials,
      },
    });
    await expect(consolePage.locator("body")).toContainText(/create success/i);
  });

  test("CONSOLE-TIER-005 keeps the tier form open and shows the backend creation error", async ({
    consolePage,
  }) => {
    await mockTiers(consolePage, {
      tiers: tierRows,
      createStatus: 400,
      createBody: { message: "target bucket must be empty before adding tier" },
    });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    const dialog = await tiersPage.openAddDialog();
    await tiersPage.selectProvider(dialog, "aws s3");
    await tiersPage.fillS3Tier(dialog, {
      name: "non-empty-bucket",
      endpoint: "https://s3.us-east-1.amazonaws.com",
      accessKey: "AKIADEMO",
      secretKey: "secret-demo",
      bucket: "bucket-with-objects",
      prefix: "archive/",
      region: "us-east-1",
      storageClass: "STANDARD_IA",
    });
    await dialog.getByRole("button", { name: /^save$/i }).click();

    await expect(dialog.getByText("Create Failed")).toBeVisible();
    await expect(dialog.getByText(/target bucket must be empty before adding tier/i)).toBeVisible();
    await expect(dialog.locator("#tier-name")).toHaveValue("NONEMPTYBUCKET");
    await expect(consolePage.getByRole("dialog")).toHaveCount(1);
  });

  test("CONSOLE-TIER-006 validates and submits a tier key update", async ({ consolePage }) => {
    const state = await mockTiers(consolePage, { tiers: tierRows });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    const dialog = await tiersPage.openUpdateKey("ARCHIVE_A");
    await dialog.getByRole("button", { name: /^submit$/i }).click();
    await expect(consolePage.locator("body")).toContainText(/please fill in the correct format/i);
    expect(state.updatePayloads).toHaveLength(0);

    await dialog.locator("#tier-change-access-key").fill("NEWACCESS");
    await dialog.locator("#tier-change-secret-key").fill("NEWSECRET");
    await dialog.getByRole("button", { name: /^submit$/i }).click();

    await expect.poll(() => state.updatePayloads.length).toBe(1);
    expect(state.updatePayloads[0]).toEqual({ accessKey: "NEWACCESS", secretKey: "NEWSECRET" });
    expect(state.updateUrls[0]).toMatch(/\/tier\/ARCHIVE_A$/);
    await expect(consolePage.locator("body")).toContainText(/update success/i);
  });

  test("CONSOLE-TIER-007 confirms before deleting a tier", async ({ consolePage }) => {
    const state = await mockTiers(consolePage, { tiers: tierRows });
    const tiersPage = new TiersPage(consolePage);
    await tiersPage.open();

    await tiersPage.tierRow("ARCHIVE_A").getByRole("button", { name: /^delete$/i }).click();
    const confirmation = consolePage
      .getByRole("alertdialog")
      .filter({ hasText: /are you sure you want to delete this tier/i });
    await expect(confirmation).toBeVisible();
    expect(state.deleteUrls).toHaveLength(0);

    await confirmation.getByRole("button", { name: /^confirm$/i }).click();

    await expect.poll(() => state.deleteUrls.length).toBe(1);
    expect(state.deleteUrls[0]).toMatch(/\/tier\/ARCHIVE_A\?force=false$/);
    await expect(consolePage.locator("body")).toContainText(/delete success/i);
  });
});
