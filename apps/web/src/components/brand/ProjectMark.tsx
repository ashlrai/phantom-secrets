import Image from "next/image";

// A project's own logo on a consistent tile. The adjacent text names the project, so the mark is decorative.
export function ProjectMark({ logo, tile = "dark", size = 44 }: { logo: string; tile?: "dark" | "light"; size?: number }) {
  return (
    <span className="phm-mark" data-tile={tile} style={{ width: size, height: size }}>
      <Image src={logo} alt="" width={size} height={size} loading="lazy" />
    </span>
  );
}
