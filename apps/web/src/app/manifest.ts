import type { MetadataRoute } from "next";

export default function manifest(): MetadataRoute.Manifest {
  return {
    name: "Phantom",
    short_name: "Phantom",
    description:
      "The engineering workbench for interactive agent sessions, autonomous fleet workflows and connected resources.",
    id: "/",
    start_url: "/",
    scope: "/",
    display: "standalone",
    background_color: "#07090F",
    theme_color: "#07090F",
    icons: [
      {
        src: "/favicon.svg",
        sizes: "any",
        type: "image/svg+xml",
      },
      { src: "/icon-192.png", sizes: "192x192", type: "image/png" },
      { src: "/icon-512.png", sizes: "512x512", type: "image/png" },
    ],
  };
}
