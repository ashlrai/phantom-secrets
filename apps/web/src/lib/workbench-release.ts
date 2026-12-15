import record from './workbench-release.json';
import { fetchWorkbenchRelease, parseWorkbenchRelease } from './workbench-release-contract.mjs';

// Keep the release-articles audit record available to existing manifest readers.
export const WORKBENCH_RELEASE_EVIDENCE = parseWorkbenchRelease(record);
export { WORKBENCH_INSTALL } from './workbench-release-contract.mjs';

export type WorkbenchRelease = Awaited<ReturnType<typeof fetchWorkbenchRelease>>;

export function getWorkbenchRelease(): Promise<WorkbenchRelease> {
  return fetchWorkbenchRelease((url, init) => fetch(url, { ...init, next: { revalidate: 300 } }));
}
