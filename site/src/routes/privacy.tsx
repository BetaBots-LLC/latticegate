// DRAFT PRIVACY NOTICE, written by an engineer from what this site actually
// does; it is not legal advice. The owner should have it reviewed by a
// lawyer before relying on it. If the hosting provider changes, update
// HOSTING_PROVIDER and the paragraph about it.

import { createFileRoute } from "@tanstack/react-router";
import { LegalPage } from "~/components/site/legal-page";
import { pageHead } from "~/lib/seo";
import { privacyPage } from "~/meta/pages";
import { CONTACT_EMAIL, LEGAL_EFFECTIVE_DATE, ORGANISATION } from "~/site";

/** The company that hosts latticegate.dev. */
const HOSTING_PROVIDER = { name: "Vercel Inc.", privacyPolicy: "https://vercel.com/legal/privacy-policy" };

export const Route = createFileRoute("/privacy")({
  head: () => pageHead({ title: privacyPage.title, description: privacyPage.description, path: privacyPage.path }),
  component: Privacy,
});

function Privacy() {
  return (
    <LegalPage
      title="Privacy notice"
      effective={LEGAL_EFFECTIVE_DATE}
      path={privacyPage.path}
      lede={
        <p>
          This website, latticegate.dev, is run by {ORGANISATION.name}. It collects nothing about you itself. This
          notice says what that means in practice, and what the company that hosts the site does to deliver it.
        </p>
      }
    >
      <h2>What this site does not do</h2>
      <p>
        The site sets no cookies. It runs no analytics, no advertising and no tracking of any kind; in particular,
        Vercel Analytics and Vercel Speed Insights are not used. It loads nothing from other websites: its fonts,
        scripts and images all come from latticegate.dev. The one request to another website it can make is one you ask
        for in the token playground, described below. There are no accounts, no forms that send what you type, and no
        comments.
      </p>
      <p>
        Search runs in your browser. When you open it, your browser downloads the search index from this site, and what
        you type is not sent anywhere.
      </p>
      <p>
        The <a href="/playground">token playground</a> runs in your browser too. What you paste or type into it (tokens,
        public keys, addresses) stays in the page: it is not sent to this site or anywhere else, not stored and not
        logged, and it is gone when you leave the page. There is one exception, and only when you ask for it: if you
        type the address of a JWK Set and press Fetch, your browser sends one request to that address to read the public
        keys there. That request goes to the server you named, not to this site. It carries no cookies and nothing you
        pasted, but like any request it shows that server your IP address, your browser’s details and that the request
        comes from latticegate.dev, and that server’s own privacy policy applies to it.
      </p>
      <p>
        When you choose a framework or an identity provider (in the stack picker or the tabs above code), your browser
        keeps that choice in its local storage, so that the next page shows the same one. It is the name of the
        framework or provider and nothing else; it stays in your browser and is never sent to this site or anywhere
        else. Clearing this site’s data in your browser removes it, and the site works the same without it.
      </p>

      <h2>What the hosting provider processes</h2>
      <p>
        The site is hosted by {HOSTING_PROVIDER.name}. To deliver a page, Vercel necessarily processes your IP address
        and the details of each request: the address requested, the time, and what your browser sends with every
        request, such as its user agent and the page you came from. Vercel keeps such request logs for security and to
        operate its service, as described in <a href={HOSTING_PROVIDER.privacyPolicy}>Vercel’s privacy policy</a>. We do
        not use them to identify or profile visitors.
      </p>

      <h2>Email</h2>
      <p>
        If you write to <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>, we use your address and your message
        only to answer you. We do not add you to a mailing list and do not share what you send, except where we need to
        in order to handle a security report you sent us. If you want your messages deleted, write to the same address.
      </p>

      <h2>Links to other services</h2>
      <p>
        This site links to GitHub, npm, crates.io and docs.rs, among others. When you follow such a link, you leave this
        site, and that service’s own privacy policy applies.
      </p>

      <h2>The software</h2>
      <p>
        latticegate itself, the libraries, the command-line tool and the MCP server, collects no data and reports
        nothing to anyone. It makes network requests only where a developer configures them, for example to fetch an
        issuer’s public keys (its JWK Set) from an address the developer supplies.
      </p>

      <h2>Changes to this notice</h2>
      <p>
        If this notice changes, the new version will carry a new effective date at the top of this page. Earlier
        versions are kept in the history of the repository this site is built from.
      </p>

      <h2>Contact</h2>
      <p>
        Questions about this notice: <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>.
      </p>
    </LegalPage>
  );
}
