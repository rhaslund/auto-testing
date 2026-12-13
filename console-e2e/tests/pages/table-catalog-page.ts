import { expect, Locator, Page } from "@playwright/test";
import { consolePath } from "../console-path";

export class TableCatalogPage {
  constructor(private readonly page: Page) {}

  async open(): Promise<void> {
    await this.page.goto(consolePath("table-catalog/"), { waitUntil: "domcontentloaded" });
    await expect(this.page.getByRole("heading", { name: "S3 Tables", exact: true })).toBeVisible();
  }

  bucketButton(name: string): Locator {
    return this.page.locator("button[aria-pressed]").filter({ hasText: name }).first();
  }

  get enableTableBucketButton(): Locator {
    return this.page.getByRole("button", { name: /enable table bucket/i }).first();
  }

  async openCreateNamespaceDialog(): Promise<Locator> {
    await this.page.getByRole("button", { name: /^create namespace$/i }).first().click();
    const dialog = this.page.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /^create namespace$/i })).toBeVisible();
    return dialog;
  }

  async openCreateTableDialog(): Promise<Locator> {
    await this.page.getByRole("button", { name: /^create table$/i }).first().click();
    const dialog = this.page.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /^create table$/i })).toBeVisible();
    return dialog;
  }

  async openViewsTab(): Promise<void> {
    await this.page.getByRole("tab", { name: /^views$/i }).click();
  }

  async openCreateViewDialog(): Promise<Locator> {
    await this.page.getByRole("button", { name: /^create view$/i }).first().click();
    const dialog = this.page.getByRole("dialog").last();
    await expect(dialog.getByRole("heading", { name: /^create view$/i })).toBeVisible();
    return dialog;
  }

  tableRow(name: string): Locator {
    return this.page.getByRole("row").filter({ hasText: name }).first();
  }
}
