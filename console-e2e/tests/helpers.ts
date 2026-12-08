import { expect, Page } from "@playwright/test";

export const CONSOLE_BASE_PATH = (process.env.CONSOLE_BASE_PATH || "/rustfs/console").replace(/\/+$/, "");
export const ACCESS_KEY = process.env.RUSTFS_ACCESS_KEY || "rustfs@test";
export const SECRET_KEY = process.env.RUSTFS_SECRET_KEY || "rustfs@test";

export function consolePath(subpath: string): string {
  const clean = subpath.replace(/^\/+/, "");
  return clean ? `${CONSOLE_BASE_PATH}/${clean}` : `${CONSOLE_BASE_PATH}/`;
}

export async function loginToConsole(page: Page): Promise<void> {
  // Force English locale so button/dialog labels are deterministic across environments.
  await page.addInitScript(() => {
    window.localStorage.setItem("i18nextLng", "en");
    window.localStorage.setItem("locale", "en");
  });

  await page.goto(consolePath("auth/login/"), { waitUntil: "domcontentloaded" });

  const accessKeyInput = page.locator("#accessKey");
  const secretKeyInput = page.locator("#secretKey");
  await expect(accessKeyInput).toBeVisible({ timeout: 30_000 });
  await accessKeyInput.fill(ACCESS_KEY);
  await secretKeyInput.fill(SECRET_KEY);

  await page.locator('button[type="submit"]').click();

  // Wait until redirected out of /auth/login
  await expect(page).not.toHaveURL(/\/auth\/login/, { timeout: 30_000 });
}
