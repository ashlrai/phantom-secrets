"use client";

import { useMemo, useState } from "react";
import type { ChangelogCategory, ChangelogItem, StructuredRelease } from "@/lib/workbench-changelog";
import { CHANGELOG_CATEGORIES } from "@/lib/workbench-changelog";

const dateFormat = new Intl.DateTimeFormat("en-US", { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });

function Item({ item }: { item: ChangelogItem }) {
  return (
    <li className="phm-changelog__item">
      {item.task ? <span>Fleet task <code>{item.task}</code></span> : <span>{item.scope ? <em>{item.scope}</em> : null}{item.title}</span>}
      {item.url && item.pr ? <a href={item.url} aria-label={"Pull request " + item.pr}>#{item.pr}</a> : null}
    </li>
  );
}

/** A filterable release timeline: version jump, category filter, text search and collapsible releases. */
export function ChangelogExplorer({ releases }: { releases: StructuredRelease[] }) {
  const [filter, setFilter] = useState<ChangelogCategory | "all">("all");
  const [query, setQuery] = useState("");
  const present = useMemo(() => CHANGELOG_CATEGORIES.filter(({ id }) => releases.some((release) => release.sections.some((section) => section.category === id))), [releases]);
  const needle = query.trim().toLowerCase();

  const visible = releases.map((release) => {
    const sections = release.sections
      .filter((section) => filter === "all" || section.category === filter)
      .map((section) => ({ ...section, items: needle ? section.items.filter((item) => (item.title + " " + (item.scope ?? "") + " " + (item.task ?? "") + " " + (item.pr ?? "")).toLowerCase().includes(needle)) : section.items }))
      .filter((section) => section.items.length > 0);
    const versionMatch = needle && release.version.includes(needle);
    return { release, sections: versionMatch ? release.sections : sections };
  }).filter(({ release, sections }) => sections.length > 0 || (filter === "all" && !needle && release.total === 0));

  return (
    <div className="phm-changelog">
      <aside className="phm-changelog__rail" aria-label="Jump to a release">
        <p>Releases</p>
        <ol>
          {releases.map((release, index) => (
            <li key={release.version}><a href={"#v" + release.version}>v{release.version}{index === 0 ? <span>Latest</span> : null}</a></li>
          ))}
        </ol>
      </aside>
      <div>
        <div className="phm-changelog__controls">
          <div className="phm-changelog__filters" role="group" aria-label="Filter by change type">
            <button type="button" aria-pressed={filter === "all"} onClick={() => setFilter("all")}>All</button>
            {present.map(({ id, label }) => (
              <button key={id} type="button" data-category={id} aria-pressed={filter === id} onClick={() => setFilter(id)}>{label}</button>
            ))}
          </div>
          <label className="phm-changelog__search">
            <span className="sr-only">Search releases</span>
            <input type="search" value={query} onChange={(event) => setQuery(event.target.value)} placeholder="Search changes, PR numbers or versions" />
          </label>
        </div>
        {visible.length === 0 ? <p className="phm-changelog__empty">No changes match this filter.</p> : null}
        <ol className="phm-changelog__list">
          {visible.map(({ release, sections }) => {
            const index = releases.indexOf(release);
            return (
              <li key={release.version} id={"v" + release.version} className="phm-changelog__release">
                <details open={index < 3 || Boolean(needle) || filter !== "all"}>
                  <summary>
                    <span className="phm-changelog__version">v{release.version}</span>
                    {index === 0 ? <span className="phm-changelog__latest">Latest</span> : null}
                    <time dateTime={release.publishedAt}>{dateFormat.format(new Date(release.publishedAt))}</time>
                    <span className="phm-changelog__counts">
                      {release.sections.filter((section) => section.category !== "fleet").map((section) => (
                        <span key={section.category} data-category={section.category}>{section.items.length} {section.label.toLowerCase()}</span>
                      ))}
                      {release.sections.some((section) => section.category === "fleet") ? <span data-category="fleet">{release.sections.find((section) => section.category === "fleet")?.items.length} fleet tasks</span> : null}
                    </span>
                  </summary>
                  <div className="phm-changelog__body">
                    {release.highlights.length > 0 && filter === "all" && !needle ? (
                      <section className="phm-changelog__highlights" aria-label={"Highlights in " + release.version}>
                        <h3>Highlights</h3>
                        <ul>{release.highlights.map((item, key) => <Item key={key} item={item} />)}</ul>
                      </section>
                    ) : null}
                    {sections.map((section) => (
                      section.category === "fleet" ? (
                        <details key={section.category} className="phm-changelog__section phm-changelog__section--fleet" data-category={section.category}>
                          <summary><h3>{section.label}</h3><span>{section.items.length}</span></summary>
                          <ul>{section.items.map((item, key) => <Item key={key} item={item} />)}</ul>
                        </details>
                      ) : (
                        <section key={section.category} className="phm-changelog__section" data-category={section.category}>
                          <h3>{section.label}<span>{section.items.length}</span></h3>
                          <ul>{section.items.map((item, key) => <Item key={key} item={item} />)}</ul>
                        </section>
                      )
                    ))}
                    {release.total === 0 ? <p className="phm-changelog__empty">No itemized notes for this release.</p> : null}
                    <p className="phm-changelog__links">
                      <a href={release.url}>Release on GitHub</a>
                      {release.compareUrl ? <a href={release.compareUrl}>Compare changes</a> : null}
                    </p>
                  </div>
                </details>
              </li>
            );
          })}
        </ol>
      </div>
    </div>
  );
}
