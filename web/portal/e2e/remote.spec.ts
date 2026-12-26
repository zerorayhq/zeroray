// Remote session shell with the WS6 remote client (@zeroray/remote-client)
// against the fake IF-7 channel of e2e/server/remote_test.go (issue #112).
import type { Page } from "@playwright/test";
import { expect, signIn, test } from "./fixtures.ts";

interface ChannelLog {
  application: string;
  size: string[] | null;
  recording_ack: string;
  credentials: Record<string, string>;
  clipboard: string;
  uploads: Record<string, string>;
  keys: number;
  closed_by: string;
  close_code: number;
  open: boolean;
}

async function channel(page: Page): Promise<ChannelLog | null> {
  const res = await page.request.get("/__e2e/remote");
  return ((await res.json()) as { channel: ChannelLog | null }).channel;
}

async function act(page: Page, action: string): Promise<void> {
  const res = await page.request.post(`/__e2e/remote/${action}`);
  expect(res.status()).toBe(204);
}

async function openDesktop(page: Page): Promise<void> {
  await signIn(page);
  await page.getByRole("link", { name: "Open Design desktop" }).click();
  await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
}

test("FR-ACC-03 FR-REC-02: a recorded session acknowledges the notice in-band and shows the indicator throughout", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "Open Ops bastion" }).click();
  await page.getByTestId("recording-accept").click();
  const shell = page.getByTestId("remote-shell");
  const indicator = page.getByTestId("recording-indicator");
  // The indicator shows from the first moment, before the channel is up.
  await expect(indicator).toBeVisible();
  await expect(shell).toHaveAttribute("data-status", "connected");
  await expect(indicator).toHaveAttribute("data-state", "active");
  await expect(page.getByTestId("remote-display").locator("canvas").first()).toBeAttached();

  const log = await channel(page);
  expect(log?.recording_ack).toBe("required");
  expect(log?.size).toHaveLength(3);
  // No second notice in the shell: the user accepted it on the launch page.
  await expect(page.getByTestId("remote-notice")).toHaveCount(0);

  await page.getByTestId("remote-close").click();
  await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
  await expect.poll(async () => (await channel(page))?.closed_by).toBe("browser");
  expect((await channel(page))?.close_code).toBe(1000);
});

test("FR-REC-01 FR-REC-02: a required recording that fails ends the session without a retry", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "Open Ops bastion" }).click();
  await page.getByTestId("recording-accept").click();
  await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
  await act(page, "recording-fail");
  await expect(page.getByTestId("remote-ended")).toHaveAttribute("data-reason", "recording_failed");
  await expect(page.getByTestId("remote-ended-reason")).toHaveText("The session was closed because it must be recorded and the recording failed.");
  await expect(page.getByTestId("remote-reconnect")).toHaveCount(0);
  // The indicator shows until the channel closes, not after.
  await expect(page.getByTestId("recording-indicator")).toHaveCount(0);
  expect((await channel(page))?.close_code).toBe(4412);
});

test.describe("recording mode on", () => {
  test.use({ scenario: "recording-on" });

  test("FR-REC-02: in mode on a recording failure shows the interruption and the session continues", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Ops bastion" }).click();
    await page.getByTestId("recording-accept").click();
    const indicator = page.getByTestId("recording-indicator");
    await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
    await expect(indicator).toHaveAttribute("data-state", "active");
    expect((await channel(page))?.recording_ack).toBe("on");
    await act(page, "recording-fail");
    await expect(indicator).toHaveAttribute("data-state", "interrupted");
    await expect(indicator).toContainText("Recording interrupted");
    await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
    await act(page, "resume");
    await expect(indicator).toHaveAttribute("data-state", "active");
  });
});

test.describe("recording switched on after the launch", () => {
  test.use({ scenario: "recording-added" });

  test("FR-REC-02: the shell asks before the session starts and acknowledges the new mode", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Design desktop" }).click();
    const dialog = page.getByTestId("remote-notice");
    await expect(dialog).toBeVisible();
    // The launch result had no notice text; the dialog names the mode.
    await expect(page.getByTestId("remote-notice-mode")).toHaveText(/This application records sessions/);
    await expect(page.getByTestId("remote-shell")).not.toHaveAttribute("data-status", "connected");
    await page.getByTestId("remote-notice-accept").click();
    await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
    await expect(page.getByTestId("recording-indicator")).toHaveAttribute("data-state", "active");
    expect((await channel(page))?.recording_ack).toBe("on");
  });

  test("FR-REC-02: declining the notice in the shell ends the session without recording", async ({ page }) => {
    await signIn(page);
    await page.getByRole("link", { name: "Open Design desktop" }).click();
    await expect(page.getByTestId("remote-notice")).toBeVisible();
    await page.getByTestId("remote-notice").getByRole("button", { name: "Cancel" }).click();
    await expect(page.getByTestId("remote-ended")).toHaveAttribute("data-reason", "ended");
    await expect.poll(async () => (await channel(page))?.closed_by).toBe("browser");
    expect((await channel(page))?.recording_ack).toBe("");
  });
});

test("FR-ACC-03: keyboard input reaches the session once the display has focus", async ({ page }) => {
  await openDesktop(page);
  await expect(page.getByTestId("remote-display")).toBeFocused();
  await page.keyboard.type("ls");
  await expect.poll(async () => (await channel(page))?.keys ?? 0).toBeGreaterThanOrEqual(4);
});

test("FR-ACC-03: the on-screen keyboard sends keys and can be hidden again", async ({ page }) => {
  await openDesktop(page);
  const before = (await channel(page))?.keys ?? 0;
  const toggle = page.getByTestId("remote-keyboard-toggle");
  await expect(toggle).toHaveAttribute("aria-controls", "remote-keyboard");
  await toggle.click();
  await expect(toggle).toHaveAttribute("aria-pressed", "true");
  await expect(page.getByRole("group", { name: "On-screen keyboard" })).toBeVisible();
  const keyboard = page.getByTestId("remote-keyboard").locator(".guac-keyboard");
  await expect(keyboard).toBeVisible();
  await keyboard.locator(".guac-keyboard-key").first().click();
  await expect.poll(async () => (await channel(page))?.keys ?? 0).toBeGreaterThan(before);
  await page.getByTestId("remote-keyboard-toggle").click();
  await expect(page.getByTestId("remote-keyboard").locator(".guac-keyboard")).toHaveCount(0);
});

test("FR-ACC-03: the Apache Guacamole license ships with the portal", async ({ page }) => {
  const res = await page.request.get("/.zeroray/licenses/guacamole-common-js.txt");
  expect(res.status()).toBe(200);
  const text = await res.text();
  expect(text).toContain("This product includes software developed at\nThe Apache Software Foundation");
  expect(text).toContain("Apache License");
});

test("FR-ACC-06: the credential prompt sends the answers to the target only", async ({ page }) => {
  await openDesktop(page);
  await act(page, "credentials");
  const dialog = page.getByTestId("remote-credentials");
  await expect(dialog).toBeVisible();
  await expect(dialog.getByLabel("Domain")).toHaveCount(0);
  await dialog.getByLabel("User name").fill("alice");
  await dialog.getByLabel("Password").fill("correct horse");
  await expect(dialog.getByLabel("Password")).toHaveAttribute("type", "password");
  await page.getByTestId("remote-credentials-submit").click();
  await expect(dialog).toHaveCount(0);
  await expect.poll(async () => (await channel(page))?.credentials).toEqual({ username: "alice", password: "correct horse" });
});

test("FR-ACC-05: clipboard text travels both ways when the grant allows it", async ({ page }) => {
  await openDesktop(page);
  await page.getByTestId("remote-clipboard-toggle").click();
  await act(page, "clipboard");
  const text = page.getByTestId("remote-clipboard-text");
  await expect(text).toHaveValue("copied in the session");
  await text.fill("pasted from the portal");
  await page.getByTestId("remote-clipboard-send").click();
  await expect.poll(async () => (await channel(page))?.clipboard).toBe("pasted from the portal");
});

test("FR-ACC-05: files can be uploaded into and downloaded from the session", async ({ page }) => {
  await openDesktop(page);
  await page.getByTestId("remote-upload").setInputFiles({ name: "notes.txt", mimeType: "text/plain", buffer: Buffer.from("upload body") });
  await expect.poll(async () => (await channel(page))?.uploads).toEqual({ "notes.txt": "upload body" });
  await act(page, "file");
  const link = page.getByTestId("remote-download");
  await expect(link).toHaveText("report.txt");
  await expect(link).toHaveAttribute("download", "report.txt");
});

test("FR-ACC-05: an application without clipboard and file transfer offers neither", async ({ page }) => {
  await signIn(page);
  await page.getByRole("link", { name: "Open Ops bastion" }).click();
  await page.getByTestId("recording-accept").click();
  await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
  await expect(page.getByTestId("remote-clipboard-toggle")).toHaveCount(0);
  await expect(page.getByTestId("remote-upload")).toHaveCount(0);
  // Ctrl+Alt+Del is for graphical desktops, not terminals.
  await expect(page.getByTestId("remote-cad")).toHaveCount(0);
});

test("FR-IDN-06: a revoked session ends with a message and no reconnect", async ({ page }) => {
  await openDesktop(page);
  await act(page, "close-4403");
  const ended = page.getByTestId("remote-ended");
  await expect(ended).toHaveAttribute("data-reason", "revoked");
  await expect(page.getByTestId("remote-ended-reason")).toHaveText("Access to this application was withdrawn or your session was ended.");
  await expect(page.getByTestId("remote-reconnect")).toHaveCount(0);
  await page.getByRole("button", { name: "Back to applications" }).click();
  await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
});

test("FR-ACC-03: a rate-limited connection ends with its own message and can be retried", async ({ page }) => {
  await openDesktop(page);
  await act(page, "close-4429");
  await expect(page.getByTestId("remote-ended")).toHaveAttribute("data-reason", "rate_limited");
  await expect(page.getByTestId("remote-ended-reason")).toHaveText("Too many connection attempts in a short time. Wait a few seconds and connect again.");
  await expect(page.getByTestId("remote-reconnect")).toBeVisible();
});

test("FR-ACC-03: an unreachable target can be retried, which launches the application again", async ({ page }) => {
  await openDesktop(page);
  const before = (await (await page.request.get("/__e2e/session")).json()).session.launches.length;
  await act(page, "close-4502");
  await expect(page.getByTestId("remote-ended")).toHaveAttribute("data-reason", "target_unavailable");
  await page.getByTestId("remote-reconnect").click();
  await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
  const after = (await (await page.request.get("/__e2e/session")).json()).session.launches.length;
  expect(after).toBe(before + 1);
});

test("FR-IDN-06: the session panel lists the applications of this session and marks the open one", async ({ page }) => {
  await signIn(page);
  await page.getByTestId("session-button").click();
  await expect(page.getByTestId("session-apps-empty")).toBeVisible();
  await page.keyboard.press("Escape");
  await page.getByRole("link", { name: "Open Design desktop" }).click();
  await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
  await page.getByTestId("session-button").click();
  const item = page.getByTestId("session-app");
  await expect(item).toHaveCount(1);
  await expect(item).toContainText("Design desktop");
  await expect(item).toHaveAttribute("data-live", "true");
  await page.keyboard.press("Escape");
  await page.getByTestId("remote-close").click();
  await expect(page.getByRole("heading", { name: "Applications" })).toBeVisible();
  await page.getByTestId("session-button").click();
  await expect(item).toHaveAttribute("data-live", "false");
  await expect(item).toContainText("Opened at");
});

test.describe("German browser", () => {
  test.use({ locale: "de-DE" });

  test("FR-UI-01: end reasons and the credential prompt come from the German catalog", async ({ page }) => {
    await page.goto("/");
    await page.locator("#continue").click();
    await page.getByRole("link", { name: "Design desktop öffnen" }).click();
    await expect(page.getByTestId("remote-shell")).toHaveAttribute("data-status", "connected");
    await page.getByRole("button", { name: "Tastatur" }).click();
    await expect(page.getByRole("group", { name: "Bildschirmtastatur" })).toBeVisible();
    await page.getByRole("button", { name: "Tastatur" }).click();
    await act(page, "credentials");
    await expect(page.getByRole("heading", { name: "Am Zielsystem anmelden" })).toBeVisible();
    await page.getByRole("button", { name: "Abbrechen" }).click();
    await expect(page.getByTestId("remote-ended")).toHaveAttribute("data-reason", "ended");
    await expect(page.getByTestId("remote-ended-reason")).toHaveText("Die Sitzung wurde geschlossen.");
  });
});

test.describe("360 px wide screen", () => {
  test.use({ viewport: { width: 360, height: 740 } });

  test("FR-ACC-01: the remote session shell fits 360 px", async ({ page }) => {
    await openDesktop(page);
    const width = await page.evaluate(() => document.documentElement.scrollWidth);
    expect(width).toBeLessThanOrEqual(360);
    await page.getByTestId("remote-keyboard-toggle").click();
    await expect(page.getByTestId("remote-keyboard").locator(".guac-keyboard")).toBeVisible();
    expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(360);
    await page.getByTestId("session-button").click();
    await expect(page.getByTestId("logout")).toBeInViewport();
  });
});
