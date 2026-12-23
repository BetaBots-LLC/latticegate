// The reroute hook of the test app: the test process may map a path to another route
// (globalThis.latticegateTest.reroute), as an app does for translated or aliased paths.
type Reroute = (pathname: string) => string | undefined;

export const reroute = ({ url }: { url: URL }) =>
  (globalThis as { latticegateTest?: { reroute?: Reroute } }).latticegateTest?.reroute?.(url.pathname);
