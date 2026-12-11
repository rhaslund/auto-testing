import { test, expect } from "../fixtures";
import { UsersPage } from "../pages/users-page";
import { createTestData } from "../test-data";

test.describe("IAM user management", { tag: ["@console", "@environment:local"] }, () => {
  test("CONSOLE-IAM-001 creates an IAM user", async ({ consolePage }) => {
    const { iamUsername, iamPassword } = createTestData();
    const usersPage = new UsersPage(consolePage);
    await usersPage.open();
    const dialog = await usersPage.openCreateDialog();
    await usersPage.fillCredentials(dialog, iamUsername, iamPassword);
    await dialog.getByRole("button", { name: /submit|create|save|confirm/i }).last().click();

    await expect(consolePage.getByText(iamUsername, { exact: true }).first()).toBeVisible({ timeout: 20_000 });
  });

  test("P0-IAM-001 keeps the user form open and reports policy-binding failure", async ({ consolePage }) => {
    const { iamUsername, iamPassword } = createTestData();
    const usersPage = new UsersPage(consolePage);
    let createUserCount = 0;
    let policyBindingCount = 0;
    let createdUser = false;
    const readonlyPolicy = {
      Version: "2012-10-17",
      Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: ["arn:aws:s3:::*"] }],
    };

    await consolePage.route("**/list-canned-policies", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ readonly: readonlyPolicy }),
      }),
    );
    await consolePage.route("**/info-canned-policy?name=*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({ policy: JSON.stringify(readonlyPolicy) }),
      }),
    );
    await consolePage.route("**/add-user?accessKey=*", (route) => {
      createUserCount += 1;
      createdUser = true;
      return route.fulfill({ status: 200, contentType: "application/json", body: "{}" });
    });
    await consolePage.route("**/set-user-or-group-policy**", (route) => {
      policyBindingCount += 1;
      return route.fulfill({
        status: 500,
        contentType: "application/json",
        body: JSON.stringify({ message: "policy backend rejected the binding" }),
      });
    });

    await usersPage.open();
    const dialog = await usersPage.openCreateDialog();
    await usersPage.fillCredentials(dialog, iamUsername, iamPassword);
    await usersPage.selectPolicyInCreateForm(dialog, "readonly");
    await consolePage.keyboard.press("Escape");

    await dialog.getByRole("button", { name: /submit|create|save|confirm/i }).last().click();
    await expect.poll(() => createUserCount).toBe(1);
    await expect.poll(() => policyBindingCount).toBe(1);
    expect(createdUser).toBe(true);
    await expect(dialog).toBeVisible();
    await expect(dialog.locator("#new-user-access-key")).toHaveValue(iamUsername);
    await expect(dialog.locator("#new-user-password")).toHaveValue(iamPassword);
    await expect(consolePage.locator("body")).toContainText(/add failed|policy backend rejected/i);
  });
});
