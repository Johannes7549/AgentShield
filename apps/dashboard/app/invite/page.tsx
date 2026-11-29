import type { Metadata } from "next";
import { AcceptInvitation } from "../../components/invite";

export const metadata: Metadata = {
  title: "Accept invitation · AgentShield",
  // The page itself holds no secret, but there is nothing here to index.
  robots: { index: false, follow: false },
  referrer: "no-referrer",
};

export default function InvitePage() {
  return <AcceptInvitation />;
}
