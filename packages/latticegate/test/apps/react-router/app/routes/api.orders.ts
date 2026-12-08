// The kit's route. Its middleware, loader and action come from the test process
// (globalThis.latticegateTest), which builds this app and runs it with React Router's own request
// handler; they run in React Router's own middleware pipeline, with its own arguments.

type Args = { request: Request; context: unknown };
type Next = () => Promise<Response>;
type Middleware = (args: Args, next: Next) => Promise<Response | undefined>;
type Hooks = {
  beforeMiddleware?: Middleware;
  middleware?: Middleware;
  loader: (args: Args) => unknown;
  action: (args: Args) => unknown;
};

const hooks = (): Hooks => {
  const test = (globalThis as { latticegateTest?: Hooks }).latticegateTest;
  if (test === undefined) throw new Error("set globalThis.latticegateTest.loader and .action before a request");
  return test;
};
const passThrough: Middleware = (_args, next) => next();

export const middleware = [
  (args: Args, next: Next) => (hooks().beforeMiddleware ?? passThrough)(args, next),
  (args: Args, next: Next) => (hooks().middleware ?? passThrough)(args, next),
];
export const loader = (args: Args) => hooks().loader(args);
export const action = (args: Args) => hooks().action(args);
