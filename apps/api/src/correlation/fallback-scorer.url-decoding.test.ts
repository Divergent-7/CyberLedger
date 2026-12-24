import { describe, expect, it } from "bun:test";

import { hasSensitiveWebProbe, urlDecodedVariants } from "./fallback-scorer.js";

describe("urlDecodedVariants", () => {
  it("keeps the raw string and adds single- and double-decoded forms", () => {
    expect(urlDecodedVariants("/a?q=1%2527%2BOR")).toEqual([
      "/a?q=1%2527%2BOR",
      "/a?q=1%27+OR",
      "/a?q=1' OR",
    ]);
  });

  it("returns only the raw string when nothing is encoded", () => {
    expect(urlDecodedVariants("/index.html")).toEqual(["/index.html"]);
  });

  it("does not throw on malformed % sequences and still decodes valid runs around them", () => {
    expect(() => urlDecodedVariants("%")).not.toThrow();
    expect(() => urlDecodedVariants("/%E0%A4%A")).not.toThrow();
    expect(urlDecodedVariants("/static/100%.png")).toEqual(["/static/100%.png"]);
    expect(urlDecodedVariants("/x?a=%ZZ&b=%27%20OR")).toContain("/x?a=%ZZ&b=' OR");
    // %C0%AF is an invalid (overlong) UTF-8 sequence: replaced, the rest still decodes.
    expect(urlDecodedVariants("/%C0%AF?id=1%20UNION")).toContain("/\uFFFD\uFFFD?id=1 UNION");
    // An invalid byte inside a run of escapes must not keep the rest of the run encoded.
    expect(urlDecodedVariants("/x?id=%FF%27%20OR%20%27")).toContain("/x?id=\uFFFD' OR '");
  });
});

describe("hasSensitiveWebProbe", () => {
  it.each([
    // sqlmap boolean/UNION payloads as nginx logs them
    "/vulnerabilities/sqli/?id=1%27%20UNION%20ALL%20SELECT%20NULL%2CNULL%2CCONCAT%280x7171%2C0x7a%29--%20-&Submit=Submit",
    "/item.php?id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users",
    "/item.php?id=-4521+UNION+ALL+SELECT+NULL%2CNULL--+-",
    // double-encoded
    "/item.php?id=1%2520UNION%2520SELECT%25201",
    // malformed escape next to a real payload
    "/item.php?id=1%27%20UNION%20SELECT%201--%ZZ",
    // encoded traversal and XSS
    "/download?file=..%2F..%2F..%2Fetc%2Fpasswd",
    "/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
  ])("matches encoded attack path %s", (path) => {
    expect(hasSensitiveWebProbe([path])).toBe(true);
  });

  it("still matches raw unencoded paths", () => {
    expect(hasSensitiveWebProbe(["/.env"])).toBe(true);
    expect(hasSensitiveWebProbe(["/q?id=1 union select 1"])).toBe(true);
  });

  it("does not flag benign or malformed-but-harmless paths", () => {
    expect(
      hasSensitiveWebProbe(["/api/products?page=2&sort=name%20asc", "/static/100%.png", "%"]),
    ).toBe(false);
  });
});
