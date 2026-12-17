const steps = [
  { name: "Connect", detail: "Signed-in coding CLIs, separately billed API keys, local models and the machines you own." },
  { name: "Route", detail: "Phantom sends each task to an available resource, so one slow account does not stall the rest." },
  { name: "Verify", detail: "Every change runs your checks and lands as a reviewable pull request inside a scope you sign." },
] as const;

const contribute = [
  { name: "Phantom on GitHub", href: "https://github.com/ashlrai/phantom" },
  { name: "Good first issues", href: "https://github.com/ashlrai/phantom/labels/good%20first%20issue" },
  { name: "Contributing guide", href: "https://github.com/ashlrai/phantom/blob/master/CONTRIBUTING.md" },
  { name: "Architecture", href: "https://github.com/ashlrai/phantom/blob/master/ARCHITECTURE.md" },
] as const;

export function OpenSourceFactory() {
  return (
    <section id="software-factory" className="phm-factory" aria-labelledby="software-factory-title">
      <p className="phm-factory__eyebrow">Open-source software factory</p>
      <h2 id="software-factory-title">Your compute, organised into one system that ships software.</h2>
      <p className="phm-factory__lede">
        A software factory turns an outcome into merged, verified code. Phantom is the open framework for building
        one from resources you already pay for, with every step visible and every merge bounded by your rules.
      </p>
      <ol className="phm-factory__steps">
        {steps.map(({ name, detail }, index) => (
          <li key={name}><span aria-hidden="true">{String(index + 1).padStart(2, "0")}</span><strong>{name}</strong><p>{detail}</p></li>
        ))}
      </ol>
      <div className="phm-factory__open" aria-labelledby="built-in-open-title">
        <div>
          <h3 id="built-in-open-title">Built in the open. Fork it, run it, improve it.</h3>
          <p>Coding agents build most of Phantom, and outside contributors take the same path as the fleet: one focused branch, the same checks, the same review.</p>
        </div>
        <ul>
          {contribute.map(({ name, href }) => <li key={name}><a href={href}>{name}</a></li>)}
        </ul>
      </div>
      <p className="phm-factory__ashlr">
        Built by <a href="https://ashlr.ai">Ashlr</a>. Need a custom software factory for your organisation? <a href="https://ashlr.ai">Talk to Ashlr →</a>
      </p>
    </section>
  );
}
