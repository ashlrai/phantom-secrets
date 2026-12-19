// Coordinates use the same 100 × 100 plane as the etched connections in the figure.
// Keep the marks stationary so their captions and pointer targets stay together.
const agents = [
  { name: "Codex", account: "OpenAI Codex", mark: "openai.svg", crop: 202, finish: "reverse" },
  { name: "Claude", account: "Claude", mark: "claude.svg", crop: 105 },
  { name: "Gemini", account: "Gemini", mark: "gemini.png", crop: 109 },
  { name: "Devin", account: "Devin", mark: "devin-mark.svg", crop: 130, finish: "reverse" },
  { name: "Grok", account: "Grok", mark: "grok.png", crop: 132, finish: "knockout" },
  { name: "GLM", account: "GLM", mark: "glm.svg", crop: 158, finish: "knockout" },
  { name: "Qwen", account: "Qwen", mark: "qwen.png", crop: 108, finish: "brighten" },
  { name: "Ollama", account: "Local models with Ollama", mark: "ollama.png", crop: 122, finish: "reverse-knockout" },
] as const;

export function orbitPoint(angle: number) {
  return { x: 50 + 40 * Math.cos(angle), y: 50 + 37 * Math.sin(angle) };
}

export const providers = agents.map((agent, index) => {
  const angle = (index - 2.5) * Math.PI / 4;
  const directory = agent.mark === "devin-mark.svg" ? "phantom-world" : "provider-orbit";
  return { ...agent, asset: `/${directory}/${agent.mark}`, point: orbitPoint(angle) };
});
