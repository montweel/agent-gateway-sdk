// Preloaded with NODE_OPTIONS=--require: a machine (or container) with a single CPU core.
"use strict";
require("node:os").availableParallelism = () => 1;
