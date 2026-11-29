import { createTransport, type Transporter } from "nodemailer";

export const MAILER = Symbol("MAILER");

export interface OutgoingMail {
  to: string;
  subject: string;
  text: string;
}

/** Sends mail. Null in the container means mail is not configured. */
export interface Mailer {
  send(mail: OutgoingMail): Promise<void>;
}

export interface SmtpSettings {
  host: string;
  port: number;
  /** Implicit TLS (smtps://). */
  secure: boolean;
  /** Refuse to send unless STARTTLS succeeds. */
  requireTls: boolean;
  user?: string;
  password?: string;
  from: string;
}

/**
 * Parses SMTP_URL: smtp://[user:pass@]host[:port][?require_tls=true] or
 * smtps://... Production refuses plain SMTP that does not require STARTTLS,
 * so invitation links are not sent in clear text.
 */
export function parseSmtpUrl(value: string, from: string, production: boolean): SmtpSettings {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new Error("SMTP_URL is invalid");
  }
  if (url.protocol !== "smtp:" && url.protocol !== "smtps:") {
    throw new Error("SMTP_URL must start with smtp:// or smtps://");
  }
  if (!url.hostname) {
    throw new Error("SMTP_URL needs a host");
  }
  const secure = url.protocol === "smtps:";
  const requireTls = url.searchParams.get("require_tls") === "true";
  if (production && !secure && !requireTls) {
    throw new Error("production mode requires smtps:// or require_tls=true in SMTP_URL");
  }
  const port = url.port ? Number(url.port) : secure ? 465 : 587;
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error("SMTP_URL port is invalid");
  }
  return {
    host: url.hostname,
    port,
    secure,
    requireTls,
    user: url.username ? decodeURIComponent(url.username) : undefined,
    password: url.password ? decodeURIComponent(url.password) : undefined,
    from,
  };
}

export class SmtpMailer implements Mailer {
  private readonly transport: Transporter;

  constructor(private readonly settings: SmtpSettings) {
    this.transport = createTransport({
      host: settings.host,
      port: settings.port,
      secure: settings.secure,
      requireTLS: settings.requireTls,
      auth: settings.user ? { user: settings.user, pass: settings.password ?? "" } : undefined,
      connectionTimeout: 10_000,
      greetingTimeout: 10_000,
      socketTimeout: 15_000,
    });
  }

  async send(mail: OutgoingMail): Promise<void> {
    await this.transport.sendMail({ from: this.settings.from, to: mail.to, subject: mail.subject, text: mail.text });
  }
}

/** Keeps mail in memory. For tests. */
export class MemoryMailer implements Mailer {
  readonly sent: OutgoingMail[] = [];
  fail = false;

  async send(mail: OutgoingMail): Promise<void> {
    if (this.fail) {
      throw new Error("mail server unavailable");
    }
    this.sent.push(mail);
  }
}
