import { waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { json, mockFetch } from "@/test/fetch";
import { ADMIN, loggedIn, renderApp } from "@/test/app";

const out = { ...loggedIn, "GET /api/v1/auth/me": { status: 401, json: { code: "unauthorized", message: "no" } } };
const CHALLENGE = "c".repeat(64);

describe("two-factor sign-in", () => {
  it("asks for the code after the password and signs in with it", async () => {
    const calls = mockFetch({
      ...out,
      "POST /api/v1/auth/login": { status: 202, json: { challenge: CHALLENGE, expires_at: 0 } },
      "POST /api/v1/auth/login/code": { json: ADMIN },
    });
    const { history, screen } = renderApp("/login?redirect=%2Felsewhere");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "correct-horse-9");
    await user.click(screen.getByRole("button", { name: "Log in" }));
    await user.type(await screen.findByLabelText("Code"), "123456");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(history.location.pathname).toBe("/elsewhere"));
    expect(calls.find((c) => c.path.endsWith("/login/code"))?.body).toEqual({ challenge: CHALLENGE, code: "123456" });
  });

  it("shows a wrong code and can start over", async () => {
    mockFetch({
      ...out,
      "POST /api/v1/auth/login": { status: 202, json: { challenge: CHALLENGE, expires_at: 0 } },
      "POST /api/v1/auth/login/code": { status: 401, json: { code: "unauthorized", message: "that code isn't right" } },
    });
    const { screen } = renderApp("/login");
    const user = userEvent.setup();
    await user.type(await screen.findByLabelText("Username"), "admin");
    await user.type(screen.getByLabelText("Password"), "correct-horse-9");
    await user.click(screen.getByRole("button", { name: "Log in" }));
    await user.type(await screen.findByLabelText("Code"), "000000");
    await user.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("alert")).toHaveTextContent("that code isn't right");
    await user.click(screen.getByRole("button", { name: "Start over" }));
    expect(await screen.findByLabelText("Password")).toHaveValue("");
  });

  it("sets it up from the account page and shows the recovery codes once", async () => {
    let on = false;
    const codes = Array.from({ length: 10 }, (_, i) => `abcde-${String(i).padStart(5, "x")}`);
    const calls = mockFetch({
      ...loggedIn,
      "GET /api/v1/auth/sessions": { json: [] },
      "GET /api/v1/auth/two-factor": () => json(200, { enabled: on, recovery_codes_left: on ? 10 : 0 }),
      "POST /api/v1/auth/two-factor/setup": {
        json: { secret: "JBSWY3DPEHPK3PXP", uri: "otpauth://totp/FleetOps:admin?secret=JBSWY3DPEHPK3PXP", qr_svg: "<svg/>" },
      },
      "POST /api/v1/auth/two-factor/enable": () => ((on = true), json(200, { codes })),
    });
    const { screen } = renderApp("/account");
    const user = userEvent.setup();
    await user.click(await screen.findByRole("button", { name: "Set up" }));
    expect(await screen.findByLabelText("Setup key")).toHaveTextContent("JBSW Y3DP EHPK 3PXP");
    expect(screen.getByAltText("QR code for your authenticator app")).toBeInTheDocument();
    await user.type(screen.getByLabelText("Code"), "654321");
    await user.click(screen.getByRole("button", { name: "Turn on" }));
    const list = await screen.findByRole("list", { name: "Recovery codes" });
    expect(within(list).getAllByRole("listitem")).toHaveLength(10);
    expect(calls.find((c) => c.path.endsWith("/two-factor/enable"))?.body).toEqual({ code: "654321" });
    await user.click(screen.getByRole("button", { name: "I've saved them" }));
    expect(await screen.findByText("10 recovery codes left.")).toBeInTheDocument();
    expect(screen.queryByRole("list", { name: "Recovery codes" })).toBeNull();
  });

  it("turns it off with a code", async () => {
    let on = true;
    const calls = mockFetch({
      ...loggedIn,
      "GET /api/v1/auth/sessions": { json: [] },
      "GET /api/v1/auth/two-factor": () => json(200, { enabled: on, recovery_codes_left: on ? 2 : 0 }),
      "POST /api/v1/auth/two-factor/disable": () => ((on = false), new Response(null, { status: 204 })),
    });
    const { screen } = renderApp("/account");
    const user = userEvent.setup();
    expect(await screen.findByText("2 recovery codes left.")).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Turn off" })).toBeDisabled();
    await user.type(screen.getByLabelText("Code from your app, or a recovery code"), "111222");
    await user.click(screen.getByRole("button", { name: "Turn off" }));
    expect(await screen.findByRole("button", { name: "Set up" })).toBeInTheDocument();
    expect(calls.find((c) => c.path.endsWith("/two-factor/disable"))?.body).toEqual({ code: "111222" });
  });
});
