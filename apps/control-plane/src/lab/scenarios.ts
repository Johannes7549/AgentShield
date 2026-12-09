export interface LabScenario {
  id: string;
  title: string;
  /** What the lab sends, in plain words. */
  sends: string;
  /** What AgentShield should do with it. */
  expect: string;
}

export const LAB_SCENARIOS: LabScenario[] = [
  {
    id: "normal-call",
    title: "A normal call",
    sends: "A correctly signed sample.echo call with a message and an api_key in its arguments, then the execute call.",
    expect: "Allowed if your organization policy allows sample.echo. The tool runs once and the api_key is masked in the stored arguments.",
  },
  {
    id: "replay",
    title: "Replay a captured request",
    sends: "A valid signed request, then the exact same bytes and headers a second time.",
    expect: "The copy is refused because its one-time nonce was already used. Recorded as a replay with a high incident.",
  },
  {
    id: "tamper",
    title: "Change the body after signing",
    sends: "A request signed over one body but sent with a different message.",
    expect: "Refused because the signature no longer matches the body. Recorded as a bad signature.",
  },
  {
    id: "expired",
    title: "An old request",
    sends: "A correctly signed request whose timestamp is ten minutes old.",
    expect: "Refused because it is outside the allowed clock window. Recorded as expired.",
  },
  {
    id: "forged",
    title: "Signed with a stolen or made-up key",
    sends: "A request that names the lab agent but is signed with a key that was never registered.",
    expect: "Refused because the signature does not match the agent's public key. Recorded as a bad signature.",
  },
  {
    id: "denied-tool",
    title: "A tool the policy does not allow",
    sends: "A correctly signed request to run shell.exec.",
    expect: "Denied by policy. The decision and the rule that denied it are recorded.",
  },
  {
    id: "unknown-decision",
    title: "Execute without a decision",
    sends: "A correctly signed execute call that names a decision that does not exist.",
    expect: "Refused before any tool runs. Recorded as a refused execute with the step that failed.",
  },
  {
    id: "burst",
    title: "A burst of bad requests",
    sends: "Five forged requests in a row.",
    expect: "Each one is refused and recorded, and a high incident is opened for the burst.",
  },
];
