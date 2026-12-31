// Shared deterministic workload for cross-language comparison (Node.js / Bun V8).
// Usage: node step.js single | <iterations>
function step(x) {
  const y = (x * 48271 + 1) % 1000003;
  return y % 7 === 0 ? y + 1 : y;
}

const arg = process.argv[2] ?? "single";
let x = 12345;
if (arg !== "single") {
  const iterations = Number(arg);
  for (let i = 0; i < iterations; i += 1) x = step(x);
} else {
  x = step(x);
}
console.log(String(x));
