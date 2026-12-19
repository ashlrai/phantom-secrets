import Image from "next/image";
import { providers } from "./provider-orbit";
import {
  AwsLogo, CloudflareLogo, CursorLogo, DockerLogo, FigmaLogo, GitHubLogo, HuggingFaceLogo, LinearLogo,
  MistralLogo, NotionLogo, PerplexityLogo, PostgresLogo, PostHogLogo, SentryLogo, SlackLogo, StripeLogo,
  SupabaseLogo, VercelLogo, WindsurfLogo, XaiLogo,
} from "./BrandLogos";

// Percentages compensate for whitespace in each SVG viewBox, including the AWS outline.
const tools = [
  { name: "GitHub", Logo: GitHubLogo, width: 66, url: "https://github.com" },
  { name: "Vercel", Logo: VercelLogo, width: 72, url: "https://vercel.com" },
  { name: "Supabase", Logo: SupabaseLogo, width: 68, url: "https://supabase.com" },
  { name: "Stripe", Logo: StripeLogo, width: 72, url: "https://stripe.com" },
  { name: "Cloudflare", Logo: CloudflareLogo, width: 72, url: "https://www.cloudflare.com" },
  { name: "AWS", Logo: AwsLogo, width: 78, url: "https://aws.amazon.com" },
  { name: "Slack", Logo: SlackLogo, width: 66, url: "https://slack.com" },
  { name: "Linear", Logo: LinearLogo, width: 66, url: "https://linear.app" },
  { name: "Notion", Logo: NotionLogo, width: 66, url: "https://www.notion.com" },
  { name: "Sentry", Logo: SentryLogo, width: 70, url: "https://sentry.io" },
  { name: "PostHog", Logo: PostHogLogo, width: 70, url: "https://posthog.com" },
  { name: "Figma", Logo: FigmaLogo, width: 70, url: "https://www.figma.com" },
  { name: "Docker", Logo: DockerLogo, width: 72, url: "https://www.docker.com" },
  { name: "Postgres", Logo: PostgresLogo, width: 70, url: "https://www.postgresql.org" },
  { name: "Cursor", Logo: CursorLogo, width: 72, url: "https://cursor.com" },
  { name: "Windsurf", Logo: WindsurfLogo, width: 72, url: "https://windsurf.com" },
  { name: "xAI", Logo: XaiLogo, width: 72, url: "https://x.ai" },
  { name: "Mistral", Logo: MistralLogo, width: 70, url: "https://mistral.ai" },
  { name: "Perplexity", Logo: PerplexityLogo, width: 68, url: "https://www.perplexity.ai" },
  { name: "Hugging Face", Logo: HuggingFaceLogo, width: 70, url: "https://huggingface.co" },
];

export function ProviderOrbit() {
  return (
    <figure className="provider-orbit" aria-labelledby="provider-orbit-caption">
      <figcaption id="provider-orbit-caption">Frontier labs &amp; coding agents</figcaption>
      <div className="provider-orbit__scene">
        <svg className="provider-orbit__traces" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
          <polygon points={providers.map(({ point }) => `${point.x},${point.y}`).join(" ")} />
          {providers.map(({ name, point }) => (
            <line key={name} x1="50" y1="50" x2={point.x} y2={point.y} />
          ))}
        </svg>
        <div className="provider-orbit__core">
          <Image src="/favicon.svg" width={64} height={64} alt="Phantom workbench" />
        </div>
        <ul className="provider-orbit__agents" aria-label="Coding agents and local models">
          {providers.map((agent) => (
            <li key={agent.name} style={{ left: `${agent.point.x}%`, top: `${agent.point.y}%` }}>
              <span className="provider-orbit__tile" aria-hidden="true">
                <span className="provider-orbit__mark" data-finish={"finish" in agent ? agent.finish : undefined}
                  style={{ backgroundImage: `url("${agent.asset}")`, backgroundSize: `${agent.crop}%` }} />
              </span>
              <span className="provider-orbit__agent-name" title={agent.account}>{agent.name}</span>
              {agent.name !== agent.account && <span className="sr-only"> ({agent.account})</span>}
            </li>
          ))}
        </ul>
      </div>
      <div className="provider-orbit__dock">
        <h2>MCP servers, CLIs &amp; providers</h2>
        <ul>
          {tools.map(({ name, Logo, width, url }) => (
            <li key={name}>
              <a href={url} className="provider-orbit__tool">
                <span className="provider-orbit__chip"><Logo aria-hidden="true" style={{ width: `${width}%`, height: `${width}%` }} /></span>
                <span className="provider-orbit__tooltip">{name}</span>
              </a>
            </li>
          ))}
        </ul>
      </div>
      <div className="provider-orbit__note">
        <span>MCP and CLI tools require configuration.</span>
        <a href="/phantom-world/provider-marks-SOURCES.md">Logo credits</a>
      </div>
    </figure>
  );
}
