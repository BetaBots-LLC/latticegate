import { createFileRoute } from "@tanstack/react-router";
import { LegalPage } from "~/components/site/legal-page";
import { pageHead } from "~/lib/seo";
import { contactPage } from "~/meta/pages";
import { CONTACT_EMAIL, DISCUSSIONS_URL, ISSUES_URL, SECURITY_REPORT_URL } from "~/site";

export const Route = createFileRoute("/contact")({
  head: () => pageHead({ title: contactPage.title, description: contactPage.description, path: contactPage.path }),
  component: Contact,
});

const channels = [
  {
    title: "A suspected vulnerability",
    body: (
      <>
        Report it privately through GitHub’s <a href={SECURITY_REPORT_URL}>private vulnerability reporting</a>, never in
        a public issue. The <a href="/docs/project/security">security policy</a> says what to include and what happens
        next.
      </>
    ),
  },
  {
    title: "A question or an idea",
    body: (
      <>
        Ask in <a href={DISCUSSIONS_URL}>GitHub Discussions</a>, where the answer can help the next person too.
      </>
    ),
  },
  {
    title: "A bug",
    body: (
      <>
        Open an issue in <a href={ISSUES_URL}>GitHub Issues</a>, with the version, what you ran and what happened.
      </>
    ),
  },
  {
    title: "Anything else",
    body: (
      <>
        Write to <a href={`mailto:${CONTACT_EMAIL}`}>{CONTACT_EMAIL}</a>.
      </>
    ),
  },
];

function Contact() {
  return (
    <LegalPage
      title="Contact"
      path={contactPage.path}
      lede={
        <>
          <p>
            Email{" "}
            <a href={`mailto:${CONTACT_EMAIL}`} className="link text-foreground">
              {CONTACT_EMAIL}
            </a>
            , or use the channel below that fits your message.
          </p>
          <p className="mt-3 text-[1rem]">
            There is no contact form: this site is static and uses no third-party services.
          </p>
        </>
      }
    >
      <dl className="border-t border-border">
        {channels.map((channel) => (
          <div
            key={channel.title}
            className="grid gap-1 border-b border-border py-5 sm:grid-cols-[14rem_minmax(0,1fr)] sm:gap-6"
          >
            <dt className="font-semibold">{channel.title}</dt>
            <dd>{channel.body}</dd>
          </div>
        ))}
      </dl>
    </LegalPage>
  );
}
