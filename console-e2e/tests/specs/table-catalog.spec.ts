import { expect, test } from "../fixtures";
import { mockTableCatalog } from "../helpers/console-mocks";
import { TableCatalogPage } from "../pages/table-catalog-page";

const bucketName = "e2e-table-bucket";

test.describe("S3 Tables catalog", { tag: ["@console", "@environment:local"] }, () => {
  test("CONSOLE-TABLE-001 renders the empty state when no buckets exist", async ({ consolePage }) => {
    await mockTableCatalog(consolePage, { bucketNames: [] });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    await expect(consolePage.getByText("No S3 buckets", { exact: true })).toBeVisible();
    await expect(
      consolePage.getByText(/create a bucket first, then enable it as a table bucket/i),
    ).toBeVisible();
    const createBucketAction = consolePage
      .getByRole("button", { name: /create bucket/i })
      .or(consolePage.getByRole("link", { name: /create bucket/i }));
    await expect(createBucketAction.first()).toBeVisible();
  });

  test("CONSOLE-TABLE-002 enables an existing bucket as a table bucket", async ({ consolePage }) => {
    const state = await mockTableCatalog(consolePage, {
      bucketNames: [bucketName],
      bucketEnabled: false,
    });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    const bucketButton = tableCatalogPage.bucketButton(bucketName);
    await expect(bucketButton).toBeVisible({ timeout: 20_000 });
    await expect(bucketButton).toContainText("S3 bucket");
    await expect(consolePage.getByText("This bucket is not table-enabled")).toBeVisible();

    const enableButton = tableCatalogPage.enableTableBucketButton;
    await expect(enableButton).toBeEnabled({ timeout: 20_000 });
    await enableButton.click();

    const confirmation = consolePage
      .getByRole("alertdialog")
      .filter({ hasText: /register the existing bucket as an iceberg table bucket/i });
    await expect(confirmation).toBeVisible();
    await confirmation.getByRole("button", { name: /^enable$/i }).click();

    await expect.poll(() => state.enableCalls).toBe(1);
    await expect(consolePage.locator("body")).toContainText(/table bucket enabled/i);
    await expect(consolePage.getByText("Ready", { exact: true }).first()).toBeVisible();
    await expect(consolePage.getByRole("button", { name: /disable table bucket/i })).toBeVisible();
  });

  test("CONSOLE-TABLE-003 creates a namespace in an enabled table bucket", async ({ consolePage }) => {
    const state = await mockTableCatalog(consolePage, {
      bucketNames: [bucketName],
      bucketEnabled: true,
      namespaces: [],
    });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    await expect(tableCatalogPage.bucketButton(bucketName)).toBeVisible({ timeout: 20_000 });
    const dialog = await tableCatalogPage.openCreateNamespaceDialog();
    await dialog.locator("#table-catalog-namespace").fill("analytics");
    await dialog.getByRole("button", { name: /^create namespace$/i }).click();

    await expect.poll(() => state.namespacePayloads.length).toBe(1);
    expect(state.namespacePayloads[0]).toEqual({ namespace: ["analytics"] });
    await expect(consolePage.locator("body")).toContainText(/namespace created/i);
    await expect(consolePage.locator("#table-catalog-namespace-select")).toHaveValue("analytics");
  });

  test("CONSOLE-TABLE-004 creates a table in the selected namespace", async ({ consolePage }) => {
    const state = await mockTableCatalog(consolePage, {
      bucketNames: [bucketName],
      bucketEnabled: true,
      namespaces: [["analytics"]],
      tables: [],
    });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    await expect(consolePage.locator("#table-catalog-namespace-select")).toHaveValue("analytics", {
      timeout: 20_000,
    });

    const dialog = await tableCatalogPage.openCreateTableDialog();
    await dialog.locator("#table-catalog-table-name").fill("events");
    const createButton = dialog.getByRole("button", { name: /^create table$/i });
    await expect(createButton).toBeEnabled({ timeout: 20_000 });
    await createButton.click();

    await expect.poll(() => state.tablePayloads.length).toBe(1);
    expect(state.tablePayloads[0]).toMatchObject({
      name: "events",
      schema: { type: "struct" },
    });
    await expect(consolePage.locator("body")).toContainText(/table created/i);
    await expect(tableCatalogPage.tableRow("events")).toBeVisible();
  });

  test("CONSOLE-TABLE-005 creates a view in the selected namespace", async ({ consolePage }) => {
    const state = await mockTableCatalog(consolePage, {
      bucketNames: [bucketName],
      bucketEnabled: true,
      namespaces: [["analytics"]],
      views: [],
    });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    await expect(consolePage.locator("#table-catalog-namespace-select")).toHaveValue("analytics", {
      timeout: 20_000,
    });
    await tableCatalogPage.openViewsTab();

    const dialog = await tableCatalogPage.openCreateViewDialog();
    await dialog.locator("#table-catalog-view-name").fill("recent_events");
    const createButton = dialog.getByRole("button", { name: /^create view$/i });
    await expect(createButton).toBeEnabled({ timeout: 20_000 });
    await createButton.click();

    await expect.poll(() => state.viewPayloads.length).toBe(1);
    expect(state.viewPayloads[0]).toMatchObject({
      name: "recent_events",
      schema: { type: "struct" },
      "view-version": { "version-id": 1 },
    });
    await expect(consolePage.locator("body")).toContainText(/view created/i);
    await expect(tableCatalogPage.tableRow("recent_events")).toBeVisible();
  });

  test("CONSOLE-TABLE-006 reports a table catalog configuration failure", async ({ consolePage }) => {
    await mockTableCatalog(consolePage, {
      bucketNames: [bucketName],
      configError: "catalog backend unavailable",
    });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    await expect(consolePage.getByText("The table catalog could not be loaded.")).toBeVisible({
      timeout: 20_000,
    });
    await expect(consolePage.getByRole("button", { name: /^retry$/i }).first()).toBeVisible();
  });

  test("CONSOLE-TABLE-007 confirms and drops a table from the detail view", async ({ consolePage }) => {
    const state = await mockTableCatalog(consolePage, {
      bucketNames: [bucketName],
      bucketEnabled: true,
      namespaces: [["analytics"]],
      tables: [{ namespace: ["analytics"], name: "events" }],
    });
    const tableCatalogPage = new TableCatalogPage(consolePage);
    await tableCatalogPage.open();

    const tableRow = tableCatalogPage.tableRow("events");
    await expect(tableRow).toBeVisible({ timeout: 20_000 });
    await tableRow.getByRole("button", { name: /events/i }).click();

    const detailDialog = consolePage.getByRole("dialog").last();
    const dropButton = detailDialog.getByRole("button", { name: /^drop table$/i });
    await expect(dropButton).toBeEnabled({ timeout: 20_000 });
    await dropButton.click();

    const confirmation = consolePage
      .getByRole("alertdialog")
      .filter({ hasText: /removes the catalog entry/i });
    await expect(confirmation).toBeVisible();
    await confirmation.getByRole("button", { name: /^drop table$/i }).click();

    await expect.poll(() => state.droppedTables.length).toBe(1);
    expect(state.droppedTables[0]).toBe("analytics.events");
    await expect(consolePage.locator("body")).toContainText(/table dropped/i);
    await expect(tableCatalogPage.tableRow("events")).toHaveCount(0);
  });
});
