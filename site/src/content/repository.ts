// Every repository file the site restates, imported as text at build time.
// A missing file fails the build at import; an empty one fails it here.

import cargoToml from "@repo/Cargo.toml?raw";
import changelogMd from "@repo/CHANGELOG.md?raw";
import contributingMd from "@repo/CONTRIBUTING.md?raw";
import cliReadmeMd from "@repo/crates/cli/README.md?raw";
import cnsaProfileToml from "@repo/crates/policy/profiles/cnsa2-transitional.toml?raw";
import nistProfileToml from "@repo/crates/policy/profiles/nist-default.toml?raw";
import axumApiRs from "@repo/crates/tower/examples/axum_api.rs?raw";
import towerReadmeMd from "@repo/crates/tower/README.md?raw";
import aiAssistanceMd from "@repo/docs/ai-assistance.md?raw";
import aiAssistantsMd from "@repo/docs/ai-assistants.md?raw";
import complianceMd from "@repo/docs/compliance.md?raw";
import roadmapMd from "@repo/docs/roadmap.md?raw";
import llmsTxtRaw from "@repo/llms.txt?raw";
import llmsFullTxt from "@repo/llms-full.txt?raw";
import honoTs from "@repo/packages/latticegate/examples/kit/hono.ts?raw";
import issuerTs from "@repo/packages/latticegate/examples/kit/issuer.ts?raw";
import quickstartTs from "@repo/packages/latticegate/examples/quickstart.ts?raw";
import npmPackageJson from "@repo/packages/latticegate/package.json?raw";
import npmReadmeMd from "@repo/packages/latticegate/README.md?raw";
import readmeMd from "@repo/README.md?raw";
import agentSkill from "@repo/skills/latticegate/SKILL.md?raw";

const required = (path: string, text: string) => {
  if (text.trim() === "") {
    throw new Error(`${path} is empty. The site imports it at build time; restore its content or stop importing it.`);
  }
  return { path, text };
};

export const repo = {
  readme: required("README.md", readmeMd),
  cargo: required("Cargo.toml", cargoToml),
  changelog: required("CHANGELOG.md", changelogMd),
  contributing: required("CONTRIBUTING.md", contributingMd),
  compliance: required("docs/compliance.md", complianceMd),
  roadmap: required("docs/roadmap.md", roadmapMd),
  aiAssistance: required("docs/ai-assistance.md", aiAssistanceMd),
  aiAssistants: required("docs/ai-assistants.md", aiAssistantsMd),
  agentSkill: required("skills/latticegate/SKILL.md", agentSkill),
  npmReadme: required("packages/latticegate/README.md", npmReadmeMd),
  npmPackage: required("packages/latticegate/package.json", npmPackageJson),
  towerReadme: required("crates/tower/README.md", towerReadmeMd),
  cliReadme: required("crates/cli/README.md", cliReadmeMd),
  nistProfile: required("crates/policy/profiles/nist-default.toml", nistProfileToml),
  cnsaProfile: required("crates/policy/profiles/cnsa2-transitional.toml", cnsaProfileToml),
  quickstartTs: required("packages/latticegate/examples/quickstart.ts", quickstartTs),
  issuerTs: required("packages/latticegate/examples/kit/issuer.ts", issuerTs),
  honoTs: required("packages/latticegate/examples/kit/hono.ts", honoTs),
  axumApiRs: required("crates/tower/examples/axum_api.rs", axumApiRs),
  llmsTxt: required("llms.txt", llmsTxtRaw),
  llmsFullTxt: required("llms-full.txt", llmsFullTxt),
};

export type RepoFile = (typeof repo)[keyof typeof repo];
