import { test, expect } from "../fixtures";
import { consolePath } from "../console-path";

test.describe("OIDC provider configuration", { tag: ["@console", "@environment:local"] }, () => {
  test("CONSOLE-OIDC-001 configures Keycloak through the Console UI", async ({ consolePage }) => {
    const issuer = "https://keycloak.example.test/realms/rustfs";
    const consoleOrigin = new URL(process.env.CONSOLE_URL || "http://127.0.0.1:9001").origin;
    const redirectUri = `${consoleOrigin}/rustfs/admin/v3/oidc/callback/default`;
    const configUrl = issuer;
    const clientId = "rustfs-console";
    const clientSecret = "test-client-secret";
    const scopes = ["openid", "profile", "email"];
    const savedProvider = {
      provider_id: "default",
      source: "persisted",
      editable: true,
      enabled: true,
      display_name: "Keycloak",
      config_url: configUrl,
      client_id: clientId,
      client_secret_configured: true,
      scopes,
      other_audiences: [],
      redirect_uri: redirectUri,
      redirect_uri_dynamic: false,
      claim_name: "groups",
      claim_prefix: "",
      role_policy: "",
      groups_claim: "groups",
      roles_claim: "",
      email_claim: "email",
      username_claim: "preferred_username",
    };

    let savedPayload: unknown;
    let validationPayload: unknown;

    await consolePage.route("**/oidc/config**", async (route) => {
      const request = route.request();
      if (request.method() === "GET") {
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            providers: savedPayload ? [savedProvider] : [],
            restart_required: Boolean(savedPayload),
          }),
        });
        return;
      }

      if (request.method() === "PUT") {
        savedPayload = request.postDataJSON();
        await route.fulfill({
          status: 200,
          contentType: "application/json",
          body: JSON.stringify({
            success: true,
            message: "OIDC provider saved",
            restart_required: true,
          }),
        });
        return;
      }

      await route.fallback();
    });

    await consolePage.route("**/oidc/validate", async (route) => {
      validationPayload = route.request().postDataJSON();
      await route.fulfill({
        status: 200,
        contentType: "application/json",
        body: JSON.stringify({
          valid: true,
          message: "OIDC provider validated",
          issuer,
          authorization_endpoint: `${issuer}/protocol/openid-connect/auth`,
          token_endpoint: `${issuer}/protocol/openid-connect/token`,
        }),
      });
    });

    await consolePage.goto(consolePath("oidc/"), { waitUntil: "domcontentloaded" });
    await expect(consolePage.getByRole("heading", { name: "OIDC Providers" }).first()).toBeVisible();
    await consolePage.getByRole("button", { name: "Add Provider", exact: true }).click();

    await consolePage.getByLabel("Provider ID").fill("default");
    await consolePage.getByLabel("Display Name").fill("Keycloak");
    await consolePage.getByLabel("Configuration URL").fill(configUrl);
    await consolePage.getByLabel("Client ID").fill(clientId);
    await consolePage.getByLabel("Client Secret").fill(clientSecret);
    await consolePage.getByLabel("Scopes").fill(scopes.join(","));
    await consolePage.locator("#redirect_uri").fill(redirectUri);

    await consolePage.locator("details > summary").click();
    await consolePage.getByLabel("Groups Claim").fill("groups");

    await consolePage.getByRole("button", { name: "Validate", exact: true }).click();
    await expect(consolePage.getByText("OIDC configuration validated successfully", { exact: true }).first()).toBeVisible();
    await expect(consolePage.locator("body")).toContainText(issuer);
    expect(validationPayload).toEqual({
      provider_id: "default",
      config_url: configUrl,
      client_id: clientId,
      client_secret: clientSecret,
      scopes,
      other_audiences: [],
      redirect_uri: redirectUri,
      redirect_uri_dynamic: false,
    });

    await consolePage.getByRole("button", { name: "Save", exact: true }).click();
    await expect(consolePage.getByText("Restart Required", { exact: true }).first()).toBeVisible();
    await expect(consolePage.getByText("Keycloak", { exact: true }).first()).toBeVisible();
    expect(savedPayload).toEqual({
      enabled: true,
      display_name: "Keycloak",
      config_url: configUrl,
      client_id: clientId,
      client_secret: clientSecret,
      scopes,
      other_audiences: [],
      redirect_uri: redirectUri,
      redirect_uri_dynamic: false,
      claim_name: "groups",
      claim_prefix: "",
      role_policy: "",
      groups_claim: "groups",
      roles_claim: "",
      email_claim: "email",
      username_claim: "preferred_username",
    });
  });
});
