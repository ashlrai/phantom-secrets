import {
  STAR_SCHEMA_VERSION,
  collectPublicStars,
  fetchPublicStars,
  isStarsResponse,
  parseConfig,
  parseHistory,
  payloadFromHistory,
  payloadFromLive,
  type CollectedPublicStars,
  type EcosystemConfig,
  type LiveStars,
  type StarHistory,
  type StarsFailure,
  type StarsResponse,
} from "../src/lib/stars";

// Compile-time regression test: stars.js must export real, strictly checked
// types with no cast shim and no `any` leakage. In particular, "all-public"
// configs parse to `repos: null` (not `string[]`).
type Equal<A, B> =
  (<T>() => T extends A ? 1 : 2) extends (<T>() => T extends B ? 1 : 2) ? true : false;
type AssertTrue<T extends true> = T;

type SchemaVersionIsOne = AssertTrue<Equal<typeof STAR_SCHEMA_VERSION, 1>>;
type AllPublicReposNullable = AssertTrue<Equal<EcosystemConfig["repos"], string[] | null>>;
type ParseConfigReturn = AssertTrue<Equal<ReturnType<typeof parseConfig>, EcosystemConfig | null>>;
type ParseHistoryReturn = AssertTrue<Equal<ReturnType<typeof parseHistory>, StarHistory | null>>;
type CollectPublicStarsReturn = AssertTrue<
  Equal<ReturnType<typeof collectPublicStars>, CollectedPublicStars | StarsFailure>
>;
type FetchPublicStarsReturn = AssertTrue<
  Equal<ReturnType<typeof fetchPublicStars>, Promise<LiveStars | StarsFailure>>
>;
type PayloadFromLiveReturn = AssertTrue<
  Equal<ReturnType<typeof payloadFromLive>, StarsResponse | null>
>;

function narrowResponse(value: unknown): StarsResponse | null {
  return isStarsResponse(value) ? value : null;
}

function collectUnknownOrgRepos(config: unknown, payload: unknown): number {
  const result = collectPublicStars(config, payload);
  return result.ok ? result.total : 0;
}

const sampleHistoryResponse: StarsResponse | null = payloadFromHistory(null);

export type {
  AllPublicReposNullable,
  CollectPublicStarsReturn,
  FetchPublicStarsReturn,
  ParseConfigReturn,
  ParseHistoryReturn,
  PayloadFromLiveReturn,
  SchemaVersionIsOne,
};
export { collectUnknownOrgRepos, narrowResponse, sampleHistoryResponse };
