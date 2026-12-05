// Express 4 is installed as "express4" (npm:express@4) next to Express 5;
// its API is the subset of Express 5's types that the tests use.
declare module "express4" {
  import express from "express";
  export default express;
}
