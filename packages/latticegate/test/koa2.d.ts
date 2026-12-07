// Koa 2 is installed as "koa2" (npm:koa@2) next to Koa 3; its API is the
// subset of Koa 3's types (@types/koa) that the tests use.
declare module "koa2" {
  import Koa from "koa";
  export default Koa;
}
