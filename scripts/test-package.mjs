import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const packageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
// Dependencies not yet on npm, as local tarballs (see check-package.mjs).
const localTarballs = (process.env.NEURAI_PACKAGE_CHECK_TARBALLS ?? "")
  .split(",")
  .map((path) => path.trim())
  .filter(Boolean)
  .map((path) => resolve(path));
const temporaryRoot = mkdtempSync(join(tmpdir(), "neurai-sign-esp32-package-"));

try {
  const packResults = JSON.parse(execFileSync(
    "npm",
    ["pack", "--json", "--pack-destination", temporaryRoot],
    { cwd: packageRoot, encoding: "utf8" }
  ));
  const packResult = Array.isArray(packResults) ? packResults[0] : Object.values(packResults)[0];
  const forbidden = packResult.files
    .map((entry) => entry.path)
    .filter((path) => /^(?:tmp|src|test|scripts)\//.test(path));
  if (forbidden.length > 0) {
    throw new Error(`Package contains internal files: ${forbidden.join(", ")}`);
  }

  const tarball = join(temporaryRoot, packResult.filename);
  writeFileSync(join(temporaryRoot, "package.json"), JSON.stringify({
    private: true,
    type: "module",
    dependencies: { "@neuraiproject/neurai-sign-esp32": `file:${tarball}` },
  }));
  execFileSync("npm", ["install", "--ignore-scripts", "--no-audit", "--no-fund", ...localTarballs], {
    cwd: temporaryRoot,
    stdio: "pipe",
  });

  execFileSync("node", ["--input-type=module", "--eval", `
    import { createRequire } from "node:module";
    import * as esm from "@neuraiproject/neurai-sign-esp32";
    import * as browser from "@neuraiproject/neurai-sign-esp32/browser";
    import * as reactNative from "@neuraiproject/neurai-sign-esp32/react-native";
    const cjs = createRequire(import.meta.url)("@neuraiproject/neurai-sign-esp32");
    for (const surface of [esm, cjs, browser, reactNative]) {
      if (typeof surface.createDepinDeviceClient !== "function") throw new Error("DePIN client export missing");
      if (typeof surface.DepinDeviceError !== "function") throw new Error("error export missing");
    }
  `], { cwd: temporaryRoot, stdio: "pipe" });

  const installedRoot = join(
    temporaryRoot,
    "node_modules",
    "@neuraiproject",
    "neurai-sign-esp32"
  );
  const globalCode = readFileSync(join(installedRoot, "dist", "NeuraiSignESP32.global.js"), "utf8");
  const context = {
    TextEncoder,
    TextDecoder,
    crypto: globalThis.crypto,
    setTimeout,
    clearTimeout,
  };
  context.globalThis = context;
  vm.runInNewContext(globalCode, context);
  if (typeof context.NeuraiSignESP32?.createDepinDeviceClient !== "function") {
    throw new Error("IIFE DePIN client export missing");
  }

  writeFileSync(join(temporaryRoot, "consumer.ts"), `
    import {
      createDepinDeviceClient,
      type RawAmount,
      type ITxOutput,
      type IPQSighashOptions,
      type DepinDeviceRpcRequest,
      type IDepinPrepareRpcResponse,
      type IDepinSessionStatusResponse,
    } from "@neuraiproject/neurai-sign-esp32";
    const raw: RawAmount = 10000000000000001n;
    const output: ITxOutput = { address: 'fixture', value: raw };
    const sighash: IPQSighashOptions = { tx: '', inputIndex: 0, amount: '10000000000000001' };
    void output; void sighash;
    const request: DepinDeviceRpcRequest = { method: "depinchallenge", timestamp_ms: 1 };
    const response = null as unknown as IDepinPrepareRpcResponse;
    const status = null as unknown as IDepinSessionStatusResponse;
    void createDepinDeviceClient; void request; void response; void status;
  `);
  writeFileSync(join(temporaryRoot, "tsconfig.json"), JSON.stringify({
    compilerOptions: {
      target: "ES2020",
      module: "NodeNext",
      moduleResolution: "NodeNext",
      strict: true,
      noEmit: true,
      skipLibCheck: false,
    },
    files: ["consumer.ts"],
  }));
  execFileSync(
    "node",
    [join(packageRoot, "node_modules", "typescript", "bin", "tsc")],
    { cwd: temporaryRoot, stdio: "pipe" }
  );

  console.log("package gate: ESM, CJS, browser, React Native, IIFE and NodeNext types passed");
} finally {
  rmSync(temporaryRoot, { recursive: true, force: true });
}
