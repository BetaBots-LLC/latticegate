import { createFileRoute } from "@tanstack/react-router";
import { BUILD_TIME, CONTACT_EMAIL, REPOSITORY, SECURITY_REPORT_URL, siteUrl } from "~/site";

// RFC 9116. Expires is set 360 days after the build: a deployment that is
// not rebuilt within a year publishes an expired file, which tells reporters
// to look elsewhere instead of trusting stale contacts.
const securityTxt = () => {
  const expires = new Date(new Date(BUILD_TIME).getTime() + 360 * 24 * 60 * 60 * 1000);
  expires.setUTCHours(0, 0, 0, 0);
  return [
    `Contact: ${SECURITY_REPORT_URL}`,
    `Contact: mailto:${CONTACT_EMAIL}`,
    `Expires: ${expires.toISOString().replace(".000Z", "Z")}`,
    `Policy: ${REPOSITORY}/blob/main/SECURITY.md`,
    "Preferred-Languages: en",
    `Canonical: ${siteUrl("/.well-known/security.txt")}`,
    "",
  ].join("\n");
};

export const Route = createFileRoute("/.well-known/security.txt")({
  server: {
    handlers: {
      GET: () => new Response(securityTxt(), { headers: { "Content-Type": "text/plain; charset=utf-8" } }),
    },
  },
});
