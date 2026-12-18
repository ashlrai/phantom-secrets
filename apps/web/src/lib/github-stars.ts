import config from "../../ecosystem-repos.json";
import { fetchPublicStars, githubToken } from "./stars";

// Both public star endpoints share the organization scope, pagination and fetch cache.
export function fetchOrganizationStars() {
  return fetchPublicStars({
    config,
    fetchImpl: (input, init) => fetch(input, { ...init, next: { revalidate: 600 } }),
    token: githubToken(process.env),
  });
}
