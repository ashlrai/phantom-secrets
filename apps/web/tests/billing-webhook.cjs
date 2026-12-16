const fs = require("node:fs");
const path = require("node:path");
const ts = require("typescript");

const webDir = path.resolve(__dirname, "..");

function compileModule(filePath, localRequire) {
  const source = fs.readFileSync(filePath, "utf8");
  const output = ts.transpileModule(source, {
    compilerOptions: {
      esModuleInterop: true,
      module: ts.ModuleKind.CommonJS,
      target: ts.ScriptTarget.ES2022,
    },
    fileName: filePath,
  }).outputText;
  const module = { exports: {} };
  const fn = new Function(
    "exports",
    "require",
    "module",
    "__filename",
    "__dirname",
    output,
  );
  fn(module.exports, localRequire, module, filePath, path.dirname(filePath));
  return module.exports;
}

async function postBillingEvent(event) {
  const routePath = path.join(webDir, "src/app/api/v1/billing/webhook/route.ts");
  const rpcCalls = [];

  const route = compileModule(routePath, (specifier) => {
    if (specifier === "@/lib/commissioning") {
      return { requireHostedService: () => null };
    }
    if (specifier === "@/lib/http-body") {
      return {
        readBoundedText: (request) => request.text(),
      };
    }
    if (specifier === "@/lib/stripe") {
      return {
        getStripe: () => ({
          webhooks: { constructEvent: () => event },
        }),
        getStripeWebhookSecret: () => "fixture",
      };
    }
    if (specifier === "@/lib/supabase-server") {
      return {
        createServiceClient: () => ({
          rpc: async (name, input) => {
            rpcCalls.push({ name, input });
            return { data: "applied", error: null };
          },
        }),
      };
    }
    return require(specifier);
  });

  const response = await route.POST(new Request("https://example.test/webhook", {
    method: "POST",
    headers: { "stripe-signature": "fixture" },
    body: JSON.stringify(event),
  }));
  return { response, rpcCalls };
}

module.exports = { postBillingEvent };
