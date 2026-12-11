import { expect, Page, test as base } from "@playwright/test";
import { LoginPage } from "./pages/login-page";

type ConsoleFixtures = {
  consolePage: Page;
};

export const test = base.extend<ConsoleFixtures>({
  consolePage: async ({ page }, use) => {
    await new LoginPage(page).login();
    await use(page);
  },
});

export { expect };
