// Preloaded (node --require) into the real dist/cli.js by the benchmark. Reports event-loop delay,
// event-loop utilisation, CPU and RSS over IPC, and lets the benchmark ask for a graceful shutdown
// (Windows cannot deliver SIGTERM to a handler). It changes nothing in the gateway.
"use strict";
const { monitorEventLoopDelay, performance } = require("node:perf_hooks");

const delay = monitorEventLoopDelay({ resolution: 10 });
delay.enable();
let elu = performance.eventLoopUtilization();
let cpu = process.cpuUsage();
let since = performance.now();
let peakRss = 0;
const sample = () => (peakRss = Math.max(peakRss, process.memoryUsage.rss()));
setInterval(sample, 100).unref();

if (process.send) {
  process.on("message", (m) => {
    if (m.cmd === "reset") {
      delay.reset();
      elu = performance.eventLoopUtilization();
      cpu = process.cpuUsage();
      since = performance.now();
      peakRss = 0;
      sample();
      process.send({ id: m.id, value: true });
    } else if (m.cmd === "read") {
      sample();
      const used = process.cpuUsage(cpu);
      process.send({
        id: m.id,
        value: {
          lagP50: delay.percentile(50) / 1e6,
          lagP99: delay.percentile(99) / 1e6,
          lagMax: delay.max / 1e6,
          elu: performance.eventLoopUtilization(elu).utilization,
          cpuCores: (used.user + used.system) / 1000 / (performance.now() - since),
          rssMb: peakRss / 1048576,
        },
      });
    } else if (m.cmd === "shutdown") {
      process.emit("SIGTERM");
    }
  });
  process.channel?.unref();
}
