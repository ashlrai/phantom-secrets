"use client";

import { useEffect, useRef, useState } from "react";
import type { ComponentType, SVGProps } from "react";
import { createOrbitRenderer, orbitPoint, rings } from "./provider-orbit";
import {
  AwsLogo, CloudflareLogo, CursorLogo, DockerLogo, FigmaLogo, GitHubLogo, HuggingFaceLogo, LinearLogo,
  MistralLogo, NotionLogo, PerplexityLogo, PostgresLogo, PostHogLogo, SentryLogo, SlackLogo, StripeLogo,
  SupabaseLogo, VercelLogo, WindsurfLogo, XaiLogo,
} from "./BrandLogos";

const providers = [
  { id: "openai", name: "Codex", ring: 0, angle: 3.9 },
  { id: "ollama", name: "Local models", ring: 0, angle: 0.76 },
  { id: "claude", name: "Claude", ring: 1, angle: 4.19 },
  { id: "gemini", name: "Gemini", ring: 1, angle: 5.24 },
  { id: "devin", name: "Devin", ring: 1, angle: 0 },
  { id: "grok", name: "Grok", ring: 1, angle: 1.05 },
  { id: "glm", name: "GLM", ring: 1, angle: 2.09 },
  { id: "qwen", name: "Qwen", ring: 1, angle: 3.14 },
].map((provider) => ({ ...provider, origin: orbitPoint(provider.ring, provider.angle) }));

// The same provider marks as the Phantom Secrets section: MCP servers, CLIs, clouds and APIs.
const toolLogos: { name: string; Logo: ComponentType<SVGProps<SVGSVGElement>> }[] = [
  { name: "GitHub", Logo: GitHubLogo }, { name: "Vercel", Logo: VercelLogo }, { name: "Supabase", Logo: SupabaseLogo },
  { name: "Stripe", Logo: StripeLogo }, { name: "Cloudflare", Logo: CloudflareLogo }, { name: "AWS", Logo: AwsLogo },
  { name: "Slack", Logo: SlackLogo }, { name: "Linear", Logo: LinearLogo }, { name: "Notion", Logo: NotionLogo },
  { name: "Sentry", Logo: SentryLogo }, { name: "PostHog", Logo: PostHogLogo }, { name: "Figma", Logo: FigmaLogo },
  { name: "Docker", Logo: DockerLogo }, { name: "Postgres", Logo: PostgresLogo }, { name: "Cursor", Logo: CursorLogo },
  { name: "Windsurf", Logo: WindsurfLogo }, { name: "xAI", Logo: XaiLogo }, { name: "Mistral", Logo: MistralLogo },
  { name: "Perplexity", Logo: PerplexityLogo }, { name: "Hugging Face", Logo: HuggingFaceLogo },
];
const tools = toolLogos.map((tool, index) => {
  const angle = 0.16 + index * (2 * Math.PI) / toolLogos.length;
  return { ...tool, ring: 2, angle, origin: orbitPoint(2, angle) };
});

export function ProviderOrbit() {
  const scene = useRef<HTMLDivElement>(null);
  const canvas = useRef<HTMLCanvasElement>(null);
  const synchronize = useRef<(paused: boolean) => void>(null);
  const [available, setAvailable] = useState(false);
  const [paused, setPaused] = useState(false);

  useEffect(() => {
    const root = scene.current;
    const surface = canvas.current;
    if (!root || !surface) return;

    const nodes = [...root.querySelectorAll<HTMLElement>(".provider-orbit__provider")];
    const toolNodes = [...root.querySelectorAll<HTMLElement>(".provider-orbit__tool")];
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");
    let renderer: ReturnType<typeof createOrbitRenderer> = null;
    let visible = false;
    let userPaused = false;
    let delayPassed = false;
    let lost = false;
    let frame = 0;
    let previous = 0;
    let elapsed = 0;
    let width = 0;
    let height = 0;

    function render() {
      renderer?.draw(elapsed);
      for (const [index, { ring, angle, origin }] of providers.entries()) {
        const phase = angle + elapsed * rings[ring].speed;
        const { x, y } = orbitPoint(ring, phase);
        nodes[index].style.transform = `translate3d(${(x - origin.x) * width}px, ${(y - origin.y) * height}px, 0)`;
        nodes[index].style.zIndex = Math.sin(phase) > 0 ? "3" : "1";
      }
      for (const [index, { ring, angle, origin }] of tools.entries()) {
        const { x, y } = orbitPoint(ring, angle + elapsed * rings[ring].speed);
        toolNodes[index].style.transform = "translate3d(" + (x - origin.x) * width + "px, " + (y - origin.y) * height + "px, 0)";
      }
    }

    function resize() {
      if (!root || !renderer || lost || motion.matches) return;
      width = root.clientWidth;
      height = root.clientHeight;
      renderer.resize(width, height);
      render();
    }

    function tick(now: number) {
      elapsed += previous ? Math.min(now - previous, 50) / 1000 : 0;
      previous = now;
      render();
      frame = requestAnimationFrame(tick);
    }

    function stop() {
      cancelAnimationFrame(frame);
      frame = 0;
      previous = 0;
    }

    function reset() {
      stop();
      elapsed = 0;
      for (const node of [...nodes, ...toolNodes]) {
        node.style.removeProperty("transform");
        node.style.removeProperty("z-index");
      }
      delete root?.dataset.webgl;
      setAvailable(false);
    }

    function sync() {
      if (!surface || !root || lost || motion.matches || !visible || document.hidden || userPaused || !delayPassed) {
        stop();
        return;
      }
      if (!renderer) {
        renderer = createOrbitRenderer(surface);
        if (!renderer) {
          lost = true;
          return;
        }
        resize();
        root.dataset.webgl = "active";
        setAvailable(true);
      }
      if (!frame) frame = requestAnimationFrame(tick);
    }

    function loadPreference() {
      if (motion.matches) reset();
      else if (renderer && !lost && root) {
        root.dataset.webgl = "active";
        setAvailable(true);
        resize();
      }
      sync();
    }

    function loseContext() {
      lost = true;
      reset();
    }

    synchronize.current = (next) => {
      userPaused = next;
      sync();
    };
    const initialDelay = window.setTimeout(() => {
      delayPassed = true;
      sync();
    }, 1400);
    const intersection = new IntersectionObserver(([entry]) => {
      visible = entry.isIntersecting;
      sync();
    });
    const size = new ResizeObserver(resize);
    intersection.observe(root);
    size.observe(root);
    document.addEventListener("visibilitychange", sync);
    motion.addEventListener("change", loadPreference);
    surface.addEventListener("webglcontextlost", loseContext);

    return () => {
      synchronize.current = null;
      stop();
      renderer?.dispose();
      clearTimeout(initialDelay);
      intersection.disconnect();
      size.disconnect();
      document.removeEventListener("visibilitychange", sync);
      motion.removeEventListener("change", loadPreference);
      surface.removeEventListener("webglcontextlost", loseContext);
    };
  }, []);

  return (
    <figure className="provider-orbit" aria-labelledby="provider-orbit-caption">
      <div className="provider-orbit__scene" ref={scene}>
        <div className="provider-orbit__ring provider-orbit__ring--tools" aria-hidden="true" />
        <div className="provider-orbit__ring provider-orbit__ring--outer" aria-hidden="true" />
        <div className="provider-orbit__ring provider-orbit__ring--inner" aria-hidden="true" />
        <canvas className="provider-orbit__canvas" ref={canvas} aria-hidden="true" />
        <div className="provider-orbit__center" aria-hidden="true" />
        <ul aria-label="Example resources for Phantom">
          {providers.map(({ id, name, origin }) => (
            <li key={id} className="provider-orbit__provider" data-provider={id}
              style={{ left: `${origin.x * 100}%`, top: `${origin.y * 100}%` }}>
              <span className="provider-orbit__label"><span aria-hidden="true" /><span className="provider-orbit__name">{name}</span></span>
            </li>
          ))}
        </ul>
        <ul className="provider-orbit__tools" aria-label="MCP servers, CLIs and providers Phantom connects to">
          {tools.map(({ name, Logo, origin }) => (
            <li key={name} className="provider-orbit__tool" title={name}
              style={{ left: origin.x * 100 + "%", top: origin.y * 100 + "%" }}>
              <span className="provider-orbit__chip"><Logo aria-hidden="true" /></span>
              <span className="provider-orbit__name provider-orbit__tool-name">{name}</span>
            </li>
          ))}
        </ul>
      </div>
      <figcaption>
        <span id="provider-orbit-caption">Bring your own accounts and local models.</span>
        <span className="provider-orbit__legend"><i data-ring="labs" />Frontier labs and coding agents <i data-ring="tools" />MCP servers, CLIs and providers</span>
        {available && <button type="button" onClick={() => {
          const next = !paused;
          synchronize.current?.(next);
          setPaused(next);
        }}>{paused ? "Resume animation" : "Pause animation"}</button>}
        <a href="/phantom-world/provider-marks-SOURCES.md">Logo credits</a>
      </figcaption>
    </figure>
  );
}
