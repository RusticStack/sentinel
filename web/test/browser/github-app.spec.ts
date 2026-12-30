import { APP, GITHUB_STATE, NO_APP, OWN, PASSWORD } from "../fake/account.ts";
import { audit } from "./audit.ts";
import { expect, test } from "./base.ts";
import { confirmed } from "./final.ts";

const linked = { password: true, mfa: { enrolled: false, pending: false, recovery_codes_remaining: 0 }, identities: [{ provider: "github", organization: null, linked_ms: 1 }], github_links: [{ organization: null }], organization: null };

test("a platform administrator creates the shared App on GitHub and finishes it here", async ({ page, fake }) => {
  await fake("me", { super_admin: true });
  await fake("account", { app: NO_APP });
  let posted = "";
  await page.route("https://github.com/**", async (route) => {
    posted = `${route.request().method()} ${route.request().url()} ${new URLSearchParams(route.request().postData() ?? "").get("manifest")}`;
    await route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" });
  });
  // Reached by a link: the policy that lets the form out is then the one of the first page.
  await page.goto("/");
  await page.getByRole("button", { name: "dana account menu" }).click();
  await page.getByRole("menuitem", { name: "GitHub App" }).click();
  await page.getByRole("button", { name: "Create on GitHub" }).click();
  await expect(page.getByLabel("Organization on GitHub")).toBeFocused();
  await page.getByLabel("Organization on GitHub").fill("acme-inc");
  await page.getByRole("button", { name: "Create on GitHub" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect(page.getByRole("heading", { name: "GitHub", exact: true })).toBeVisible();
  expect(posted).toBe(`POST https://github.com/organizations/acme-inc/settings/apps/new?state=${GITHUB_STATE} {"name":"Acme CI 7f3a","public":true}`);

  await page.goto(`/setup/github/created?code=abc&state=${GITHUB_STATE}`);
  await expect(page.getByRole("heading", { name: "Acme CI 7f3a is ready" })).toBeFocused();
  await expect(page).toHaveURL(/\/setup\/github\/created$/);
  await page.getByRole("link", { name: "Install it" }).click();
  await expect(page.getByRole("heading", { name: "Install it on your organization" })).toBeVisible();
  await expect(page.getByRole("region", { name: "The App" })).toContainText("https://ci.example.test/api/v1/hooks/github");
});

test("an organization gets an App of its own, installs it, and removes it knowing what that ends", async ({ page, fake }) => {
  let posted = "";
  await page.route("https://github.com/**", async (route) => {
    posted = `${route.request().url()} ${new URLSearchParams(route.request().postData() ?? "").get("manifest")}`;
    await route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" });
  });
  // Somebody with one organization to administer never sees the platform's page.
  await page.goto("/setup/github");
  await expect(page).toHaveURL("/organizations/dana/github");
  await page.getByRole("radio", { name: "A GitHub organization" }).click();
  await page.getByLabel("Organization on GitHub").fill("acme-inc");
  await page.getByRole("button", { name: "Create on GitHub" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect.poll(() => posted).toBe(`https://github.com/organizations/acme-inc/settings/apps/new?state=${GITHUB_STATE} {"name":"Acme CI 7f3a","public":false}`);
  // The next navigation would otherwise race the one the form started.
  await expect(page.getByRole("heading", { name: "GitHub", exact: true })).toBeVisible();

  await page.goto(`/setup/github/created?code=abc&state=${GITHUB_STATE}`);
  await expect(page.getByRole("link", { name: "Install it on GitHub" })).toHaveAttribute("href", `${OWN.install_url}?state=${GITHUB_STATE}`);
  await page.goto("/organizations/dana/github");
  const address = page.getByRole("region", { name: "Sign-in address" });
  await expect(address).toContainText(OWN.sign_in_url!);
  await expect(address.getByRole("button", { name: "Copy the address" })).toBeVisible();
  await address.getByRole("button", { name: "Renew it" }).click();
  await page.getByRole("alertdialog", { name: "Renew the sign-in address?" }).getByRole("button", { name: "Renew", exact: true }).click();
  await expect(address).toContainText(`organization=${"6f".repeat(16)}`);
  await page.getByRole("button", { name: "Remove the App" }).click();
  const question = page.getByRole("dialog", { name: "Remove Acme CI 7f3a?" });
  await expect(question).toContainText("The repositories of dana that came through it stop building at once");
  await expect(question.getByRole("link", { name: "delete it there" })).toHaveAttribute("href", OWN.app!.html_url);
  await confirmed(page, "Acme CI 7f3a", "Remove");
  await expect(page.getByRole("heading", { name: "dana has no GitHub App yet" })).toBeVisible();
});

test("a shared App says who sees it, and a member learns nothing of the rest", async ({ page, fake }) => {
  await fake("account", { app: APP });
  await page.goto("/organizations/dana/github");
  await expect(page.getByText("Everybody who uses it sees its name and its owner on GitHub.")).toBeVisible();
  await expect(page.getByRole("heading", { name: "An App of dana alone" })).toBeVisible();
  await expect(page.getByRole("button", { name: "Remove the App" })).toHaveCount(0);
  await page.goto("/organizations/acme/github");
  await expect(page.getByRole("region", { name: "The App" })).toBeVisible();
  await expect(page.getByRole("button")).not.toContainText(["Create on GitHub"]);
  await expect(page.getByText("Events go to")).toHaveCount(0);
});

test("the App is not created twice, and a used answer is refused", async ({ page, fake }) => {
  await page.goto(`/setup/github/created?code=abc&state=${"x".repeat(43)}`);
  await expect(page.getByRole("heading", { name: "The App is not set up" })).toBeVisible();
  await page.reload();
  await expect(page.getByText("GitHub's answer is missing")).toBeVisible();
  const spent = ((await fake("seen")) as string[]).filter((each) => each.includes("/conversion"));
  expect(spent).toHaveLength(1);
});

test("an organization is connected, once GitHub knows the person", async ({ page, fake }) => {
  await fake("me", { super_admin: true });
  await fake("account", { app: APP });
  await page.route("https://github.com/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" }));
  await page.goto("/setup/github");
  await expect(page.getByRole("button", { name: "Install on GitHub for acme" })).toHaveCount(0);
  await page.getByRole("button", { name: "Install on GitHub for dana" }).click();
  await expect(page).toHaveURL(/^https:\/\/github\.com\/apps\/acme-ci-7f3a\/installations\/new\?state=/);

  const back = `/setup/github/installed?installation_id=7&setup_action=install&state=${GITHUB_STATE}`;
  await page.goto(back);
  await expect(page.getByRole("link", { name: "Link it on your account page" })).toBeVisible();
  await fake("account", { security: linked });
  await page.goto(back);
  await expect(page).toHaveURL("/organizations/acme/add-repositories");
  await page.goto("/setup/github/installed?setup_action=request");
  await expect(page.getByRole("heading", { name: "Waiting for an owner on GitHub" })).toBeVisible();
});

test("an App installed on another account than its owner's leads to the right one, and takes the other only by name", async ({ page, fake }) => {
  await page.route("https://github.com/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" }));
  await fake("account", { security: linked, elsewhere: "dana-on-github" });
  const back = `/setup/github/installed?installation_id=7&setup_action=install&state=${GITHUB_STATE}`;
  await page.goto(back);
  await expect(page.getByRole("heading", { name: "This is installed on dana-on-github" })).toBeVisible();
  await expect(page.getByText("The App belongs to acme-inc. Nothing is connected to acme yet.")).toBeVisible();
  const connect = page.getByRole("button", { name: "Connect dana-on-github to acme" });
  await expect(connect).toBeHidden();
  await page.getByRole("link", { name: "Install it on acme-inc" }).click();
  await expect(page).toHaveURL(/\/installations\/new\/permissions\?suggested_target_id=9000&state=/);

  await page.goto(back);
  await page.getByText("I do want dana-on-github").click();
  await connect.click();
  await expect(page).toHaveURL("/organizations/acme/add-repositories");
});

test("a public App is a choice for repositories in several accounts, out of the usual way", async ({ page }) => {
  let posted: URLSearchParams | undefined;
  await page.route("https://github.com/**", async (route) => {
    posted = new URLSearchParams(route.request().postData() ?? "");
    await route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" });
  });
  await page.goto("/organizations/dana/github");
  await expect(page.getByRole("checkbox", { name: /^Make the App public/ })).toBeHidden();
  await page.getByText("Repositories in more than one GitHub account").click();
  await page.getByRole("checkbox", { name: /^Make the App public/ }).check();
  await page.getByRole("button", { name: "Create on GitHub" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect.poll(() => posted?.get("manifest") ?? "").toContain('"public":true');
});

test("an App that was made and not installed says so, and one that is installed needs one click", async ({ page, fake }) => {
  await page.route("https://github.com/**", (route) => route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" }));
  await fake("account", { own: { dana: OWN } });
  for (const address of ["/organizations/dana/add-repositories", "/organizations/dana/github"]) {
    await page.goto(address);
    await expect(page.getByText("Acme CI 7f3a is not installed on GitHub yet")).toBeVisible();
  }
  // Whoever lacks the right there is led back to the organization it was for.
  await page.getByRole("button", { name: "Install on GitHub" }).click();
  await expect(page).toHaveURL(/^https:\/\/github\.com\/apps\//);
  await page.goto("/setup/github/installed?setup_action=request");
  await expect(page.getByRole("link", { name: "Back to the installations" })).toHaveAttribute("href", "/organizations/dana/github");

  // An owner approved it somewhere else, so no browser came back.
  await fake("account", { installed: { dana: "acme-inc" } });
  await page.getByRole("link", { name: "Back to the installations" }).click();
  await expect(page.getByText("Acme CI 7f3a is installed on acme-inc")).toBeVisible();
  await page.getByRole("button", { name: "Connect acme-inc" }).click();
  await expect(page).toHaveURL("/organizations/dana/add-repositories");
});

test("the address of an organization on GitHub is as good as its name", async ({ page }) => {
  let posted = "";
  await page.route("https://github.com/**", async (route) => {
    posted = route.request().url();
    await route.fulfill({ contentType: "text/html", body: "<h1>GitHub</h1>" });
  });
  await page.goto("/organizations/dana/github");
  await page.getByRole("radio", { name: "A GitHub organization" }).click();
  await page.getByLabel("Organization on GitHub").fill("https://github.com/acme-inc/");
  await page.getByRole("button", { name: "Create on GitHub" }).click();
  await page.getByRole("dialog").getByLabel("Your password").fill(PASSWORD);
  await page.keyboard.press("Enter");
  await expect.poll(() => posted).toContain("/organizations/acme-inc/settings/apps/new");
});

test("a connected organization leads to its repositories, and one that GitHub holds back says so", async ({ page, fake }) => {
  await fake("office", { admin: true, platform: true });
  await fake("account", { app: APP });
  await page.goto("/setup/github");
  const acme = page.getByRole("main").getByRole("listitem").filter({ has: page.getByRole("link", { name: "Add repositories to acme" }) });
  await expect(page.getByRole("button", { name: "Install on GitHub for dana" })).toBeVisible();
  await expect(acme).toContainText("2 repositories added");
  await expect(acme.getByRole("link", { name: "Add repositories to acme" })).toHaveAttribute("href", "/organizations/acme/add-repositories");
  await fake("break", { match: "/github/installations", times: 2 });
  await page.reload();
  await expect(page.getByText("Its connections could not be read")).toHaveCount(2);
});

test("the visit from github.com is started again from here, where the session cookie is sent", async ({ request }) => {
  const get = (path: string, site: string) => request.get(path, { headers: { "sec-fetch-site": site, "sec-fetch-dest": "document" }, maxRedirects: 0 });
  const query = `code=abc&state=${GITHUB_STATE}`;
  const first = await get(`/setup/github/created?${query}&x="><script>alert(1)</script>`, "cross-site");
  expect(first.status()).toBe(200);
  const html = await first.text();
  expect(html).toContain(`content="0;url=/setup/github/created?${query.replace("&", "&amp;")}"`);
  expect(html).not.toContain("script");
  expect(first.headers()["cache-control"]).toContain("no-store");
  // The second visit, still without a session, asks for sign-in and does not take GitHub's answer along.
  const second = await get(`/setup/github/created?${query}`, "same-origin");
  const to = second.headers().location ?? (await second.text());
  expect(to).toContain("/login?next=%2Fsetup%2Fgithub");
  expect(to).not.toContain("code%3Dabc");
});

test("what is missing is said, and what cannot be read is not called missing", async ({ page, fake }) => {
  await fake("me", { super_admin: true });
  await fake("account", { app: { ...NO_APP, can_create: false, create_refusal: "no_master_key", webhook_reachable: false, reason: "not_https" } });
  await page.goto("/setup/github");
  await expect(page.getByText("The controller has no master key")).toBeVisible();
  await expect(page.getByText("GitHub cannot reach this controller")).toBeVisible();
  await fake("break", { match: "/github/app", times: 1 });
  await page.reload();
  await expect(page.getByText("Could not read the GitHub App.")).toBeVisible();
  await expect(page.getByText("no shared GitHub App yet")).toHaveCount(0);
});

for (const theme of ["light", "dark"] as const) {
  test(`the GitHub App pages pass the accessibility rules in the ${theme} theme`, async ({ page, fake }) => {
    await page.emulateMedia({ colorScheme: theme });
    const found: string[] = [];
    await fake("me", { super_admin: true });
    for (const width of [360, 1440]) {
      await page.setViewportSize({ width, height: 900 });
      await fake("account", { app: { ...NO_APP, webhook_reachable: false, reason: "private_address" } });
      await page.goto("/setup/github");
      found.push(...(await audit(page, "create")));
      await fake("account", { app: APP });
      await page.goto("/setup/github");
      found.push(...(await audit(page, "configured")));
      await page.goto("/setup/github/installed?setup_action=request");
      await expect(page.getByRole("heading", { name: "Waiting for an owner" })).toBeVisible();
      found.push(...(await audit(page, "installed")));
    }
    expect(found).toEqual([]);
  });
}
