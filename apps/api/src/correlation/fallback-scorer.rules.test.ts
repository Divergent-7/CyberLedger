import { describe, expect, it } from "bun:test";

import type { QueuedIngestEvent } from "../ingest/ingest.schema.js";
import { type NormalizedEventFields, normalizeEvent } from "../ingest/normalizer/parsers.js";
import { type RuleAssessment, scoreProfileHeuristic } from "./fallback-scorer.js";
import { buildBatchOnlyIpProfile } from "./ip-profile-window.js";

const IP = "203.0.113.45";
const NOW = new Date("2026-12-20T10:00:00.000Z");

function line(sourceLayer: QueuedIngestEvent["sourceLayer"], message: string, rawData = null) {
  return normalizeEvent({ sourceLayer, serviceName: null, timestamp: null, message, rawData }, NOW);
}
const web = (path: string, status = 200, userAgent = "Mozilla/5.0") =>
  line(
    "nginx",
    `${IP} - - [20/Dec/2026:09:59:00 +0000] "GET ${path} HTTP/1.1" ${status} 12 "-" "${userAgent}"`,
  );
const ssh = (user: string) =>
  line("linux_auth", `Dec 20 09:59:00 h sshd[1]: Failed password for ${user} from ${IP} port 40`);
const blocked = (port: number) =>
  line("firewall", `[UFW BLOCK] IN=eth0 SRC=${IP} DST=10.0.0.1 PROTO=TCP SPT=5000 DPT=${port}`);
const times = <T>(count: number, make: (index: number) => T) =>
  Array.from({ length: count }, (_, index) => make(index));

/** Raw log lines in, rule assessment out: the same path a live batch takes. */
function score(events: NormalizedEventFields[]): RuleAssessment {
  const profile = buildBatchOnlyIpProfile("org", IP, "host", events, NOW.getTime());
  if (!profile) throw new Error("expected a profile");
  return scoreProfileHeuristic(profile, events);
}

describe("scoreProfileHeuristic: attack text in one request", () => {
  it.each([
    ["/a?id=1%27%20UNION%20ALL%20SELECT%20NULL", 36, "SQL injection attack"],
    ["/a?id=1UNION%20SELECT%201", 36, "SQL injection attack"],
    ["/a?id=1+OR+1=1", 36, "SQL injection attack"],
    ["/a?id=%27+or+%271", 36, "SQL injection attack"],
    ["/a?id=1%2527%2520or%2520%2527", 36, "SQL injection attack"],
    ["/a?id=sleep(5)", 36, "SQL injection attack"],
    ["/a?t=information_schema.tables", 36, "SQL injection attack"],
    ["/a?file=a%3Bwhoami", 42, "Remote command injection attempt"],
    ["/a?file=$(id)", 42, "Remote command injection attempt"],
    ["/a?file=$($(id))", 42, "Remote command injection attempt"],
    ["/a?file=$(id%20$())", 42, "Remote command injection attempt"],
    ["/a?file=;%1Cid", 42, "Remote command injection attempt"],
    ["/a?id=1%20union%1Fselect", 36, "SQL injection attack"],
    ["/a?file=%60id%60", 42, "Remote command injection attempt"],
    ["/a?file=x|sh", 42, "Remote command injection attempt"],
    ["/d?f=..%2f..%2fx", 30, "Sensitive file and path probing"],
    ["/proc/self/environ", 30, "Sensitive file and path probing"],
    ["/s?q=%3Cscript%3Ealert(1)", 22, "Suspicious telemetry activity"],
    ["/s?q=%22onerror%3Dx", 22, "Suspicious telemetry activity"],
    ["/.env", 20, "Sensitive file and path probing"],
    ["/wp-config.php", 20, "Sensitive file and path probing"],
    // A stray invalid byte must not hide the payload behind it.
    ["/a?id=%FF%27%20or%20%27", 36, "SQL injection attack"],
  ])("%s scores %i", (path, expected, title) => {
    const result = score([web(path)]);
    expect(result.riskScore).toBe(expected);
    expect(result.title).toBe(`${title} from ${IP}`);
    expect(result.mitreTechniques).toContain("T1190");
  });

  it("finds a payload that is only in the raw log line", () => {
    const result = score([web("/", 200, "$(curl evil.example)")]);
    expect(result.riskScore).toBe(42);
    expect(result.signals).toContain("command_injection");
  });

  it("adds up different kinds of attack text", () => {
    const result = score([web("/.env"), web("/a?id=1+OR+1=1"), web("/?q=<script>")]);
    expect(result.riskScore).toBe(20 + 36 + 22);
  });

  it.each(["/api/items?page=2&sort=name%20asc", "/static/100%.png", "/reunion/select", "/x--y"])(
    "does not flag %s",
    (path) => {
      expect(score([web(path)]).riskScore).toBe(0);
    },
  );
});

describe("scoreProfileHeuristic: behaviour rules", () => {
  it.each<[string, NormalizedEventFields[], number]>([
    ["5 blocked ports", [21, 80, 443, 8080, 8443].map(blocked), 14 + 15],
    ["6 blocked ports, 2 of them admin ports", [22, 3306, 80, 81, 82, 83].map(blocked), 48],
    ["3 failures for one user", times(3, () => ssh("alice")), 24],
    ["14 failures for one user", times(14, () => ssh("alice")), 34],
    ["15 failures for one user", times(15, () => ssh("alice")), 46],
    ["15 failures across 3 users", times(15, (i) => ssh(`user${i % 3}`)), 46 + 14],
    ["6 not-found pages", times(6, (i) => web(`/p/${i}`, 404)), 14],
    ["20 not-found pages", times(20, (i) => web(`/p/${i}`, 404)), 24],
    ["a rate-limited request", [web("/", 429)], 14],
    ["120 requests in the hour", times(120, () => web("/")), 14],
  ])("%s", (_name, events, expected) => {
    expect(score(events).riskScore).toBe(expected);
  });

  it("flags a rejected sudo attempt as privilege escalation", () => {
    const sudo = { ...ssh("bob"), serviceName: "sudo", action: "sudo_exec", outcome: "denied" };
    const result = score([sudo]);
    expect(result.riskScore).toBe(28);
    expect(result.mitreTechniques).toContain("T1548");
    expect(result.title).toBe(`Privilege escalation attempt from ${IP}`);

    expect(score([{ ...sudo, outcome: "success" }]).riskScore).toBe(0);
  });

  it("looks at every event of a batch, not only the last 50", () => {
    // `root` failures carry a high initial severity (12) and target a privileged account (5).
    const result = score([ssh("root"), ...times(99, (i) => web(`/p/${i}`))]);
    expect(result.riskScore).toBe(12 + 5 + 14);
  });

  it("still scores a probe that only the counter remembers after a big scan", () => {
    const scan = times(60, (i) => web(`/dir${i}`, 404));
    const profile = buildBatchOnlyIpProfile(
      "org",
      IP,
      "host",
      [...scan, web("/wp-login.php", 404)],
      NOW.getTime(),
    );
    if (!profile) throw new Error("expected a profile");
    expect(profile.targetedPaths).not.toContain("/wp-login.php");
    // A later batch: neither its events nor the capped lists show the probe any more.
    const later = { ...profile, timeline: [] };
    expect(scoreProfileHeuristic(later, [web("/dir1", 404)]).riskScore).toBe(24 + 20);
  });
});
