import Link from "next/link";
import Image from "next/image";
import { PhantomWorldScene } from "./PhantomWorldScene";

const stages = [
  ["Bring your tools", "Connect signed-in coding agents, separately billed APIs, local models and worker machines.", "M4 5h16v14H4z M8 9l3 3-3 3m5 0h3"],
  ["Scope the job", "Choose a repo and limits. Phantom routes eligible work by capability, capacity and quota.", "M3 5h4v4H3zM17 4h4v4h-4zM17 16h4v4h-4zM7 7h4q2 0 2 2v7q0 2 2 2h2M11 9q0-3 4-3h2"],
  ["Build and review", "Follow the build, inspect the diff and check test results before accepting a change.", "M12 3l9 4v5q0 6-9 10-9-4-9-10V7zM8 12l3 3 5-6"],
  ["Keep the receipt", "Use saved checks, decisions and failures to guide the next job. A passing test alone never grants release access.", "M5 3h14v18l-4-2-3 2-3-2-4 2zM9 8h6m-6 4h5"],
];

export function OpenSourceFactory() {
  return <>
    <section id="software-factory" className="ph-flow" aria-labelledby="software-factory-title">
      <h2 id="software-factory-title" className="ph-label"><span id="provider-orbit-caption">How Phantom works</span></h2>
      <ol>{stages.map(([title, body, path]) => <li key={title}>
        <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.7" strokeLinejoin="round" strokeLinecap="round"><path d={path}/></svg>
        <h3>{title}</h3><p>{body}</p>
      </li>)}</ol>
    </section>
    <section className="ph-views" aria-label="Ways to follow the work">
      <article id="desktop">
        <span className="ph-label">Workbench</span>
        <h2>Phantom Desktop</h2>
        <p>Focus on one conversation and its diff. Open Fleet to trace jobs across computers, inspect quotas and dig into throughput and costs.</p>
        <figure>
          <a href="/workbench/phantom-fleet-demo.png">
            <Image unoptimized width={2880} height={2000} src="/workbench/phantom-fleet-demo.png" alt="Enlarge the Fleet browser console showing provider lanes and agent messages with sample data" />
          </a>
          <figcaption>Browser console · demo data</figcaption>
        </figure>
        <Link href="/docs/workbench">Explore the workbench →</Link>
      </article>
      <article id="world">
        <span className="ph-label">Optional preview</span>
        <h2>Phantom World</h2>
        <p>Watch a software factory at work or play through a sample job. Try different agents and resources in a rehearsal with no live jobs or provider activity.</p>
        <figure>
          <Image unoptimized width={576} height={400} src="/workbench/factory.svg" alt="Illustration of tiny workers moving code through a factory to a check station" />
          <figcaption>Factory illustration · rehearsal only</figcaption>
        </figure>
        <details>
          <summary>Try the interactive rehearsal</summary>
          <PhantomWorldScene />
        </details>
      </article>
    </section>
  </>;
}
