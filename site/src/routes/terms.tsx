// DRAFT TERMS OF USE, written by an engineer; they are not legal advice. The
// owner should have them reviewed by a lawyer before relying on them. They
// deliberately name no governing law, jurisdiction, address or registration.

import { createFileRoute } from "@tanstack/react-router";
import { LegalPage } from "~/components/site/legal-page";
import { pageHead } from "~/lib/seo";
import { termsPage } from "~/meta/pages";
import { CONTACT_EMAIL, LEGAL_EFFECTIVE_DATE, ORGANISATION, REPOSITORY } from "~/site";

export const Route = createFileRoute("/terms")({
  head: () => pageHead({ title: termsPage.title, description: termsPage.description, path: termsPage.path }),
  component: Terms,
});

function Terms() {
  return (
    <LegalPage
      title="Terms of use"
      effective={LEGAL_EFFECTIVE_DATE}
      path={termsPage.path}
      lede={
        <p>
          These terms cover the website latticegate.dev, run by {ORGANISATION.name}. The latticegate software has its
          own licences, described below.
        </p>
      }
    >
      <h2>The website</h2>
      <p>
        latticegate.dev gives information about the latticegate open-source project. You are welcome to read it, link to
        it and quote it. Its documentation is built from the files of the project’s{" "}
        <a href={REPOSITORY}>public repository</a>, and the repository is the reference when the two differ.
      </p>

      <h2>The software is open source and comes without warranty</h2>
      <p>
        latticegate is licensed under the Apache License, Version 2.0, or the MIT licence, at your option. Those
        licences, not these terms, govern your use of the software. As both licences state, the software is provided “as
        is”, without warranty of any kind.
      </p>

      <h2>Experimental and unaudited</h2>
      <p>
        latticegate is experimental and unaudited. Do not rely on it to protect production secrets yet. What the project
        claims, what it does not, and what would change that are set out in{" "}
        <a href="/docs/concepts/compliance">Compliance and claims</a>.
      </p>

      <h2>No regulatory claims</h2>
      <p>
        Nothing on this site states or implies that latticegate meets the requirements of a law, regulation,
        certification or procurement programme, such as FIPS 140-3 or CNSA 2.0. Implementing an algorithm that a
        standard specifies is not the same as being validated or certified under that standard, and nothing here has
        been.
      </p>

      <h2>The website itself</h2>
      <p>
        The website is provided as it is. We work to keep it accurate, but information can be out of date or incomplete,
        and to the extent the law allows, {ORGANISATION.name} accepts no liability for loss arising from relying on it.
      </p>

      <h2>Names of other products</h2>
      <p>
        Names of other products, services and organisations mentioned on this site belong to their owners and are used
        only to identify them. Mentioning them implies no endorsement in either direction.
      </p>

      <h2>Changes to these terms</h2>
      <p>
        If these terms change, the new version will carry a new effective date at the top of this page. Earlier versions
        are kept in the history of the repository this site is built from.
      </p>

      <h2>Contact</h2>
      <p>
        Questions about these terms: <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>.
      </p>
    </LegalPage>
  );
}
