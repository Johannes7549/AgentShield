import { parseSmtpUrl } from "./mailer";

const from = "AgentShield <no-reply@example.com>";

describe("SMTP_URL", () => {
  it("parses host, port, credentials, and TLS mode", () => {
    expect(parseSmtpUrl("smtp://127.0.0.1:1025", from, false)).toMatchObject({
      host: "127.0.0.1",
      port: 1025,
      secure: false,
      requireTls: false,
      user: undefined,
    });
    expect(parseSmtpUrl("smtps://mailer:p%40ss@mail.example.com", from, true)).toMatchObject({
      host: "mail.example.com",
      port: 465,
      secure: true,
      user: "mailer",
      password: "p@ss",
    });
    expect(parseSmtpUrl("smtp://mail.example.com?require_tls=true", from, true)).toMatchObject({ port: 587, requireTls: true });
  });

  it("refuses plain SMTP in production and malformed values", () => {
    expect(() => parseSmtpUrl("smtp://mail.example.com", from, true)).toThrow(/production/);
    expect(() => parseSmtpUrl("http://mail.example.com", from, false)).toThrow(/smtp/);
    expect(() => parseSmtpUrl("not a url", from, false)).toThrow(/invalid/);
  });
});
