import { fetchOrganizationStars } from "@/lib/github-stars";

export const revalidate = 600;

export async function GET() {
  const live = await fetchOrganizationStars();
  if (!live.ok) {
    return Response.json({ ok: false }, { status: 502, headers: { "Cache-Control": "no-store" } });
  }
  return Response.json(
    { ok: true, stars: live.total, repositories: live.repos.map((repo) => repo.fullName) },
    { headers: { "Cache-Control": "public, max-age=600" } },
  );
}
