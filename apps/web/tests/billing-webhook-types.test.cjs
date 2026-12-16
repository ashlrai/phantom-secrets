const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");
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

function loadRoute(options = {}) {
  const routePath = path.join(webDir, "src/app/api/v1/billing/webhook/route.ts");
  const calls = {
    stripe: [],
    rpc: [],
  };

  const route = compileModule(routePath, (specifier) => {
    if (specifier === "@/lib/commissioning") {
      return { requireHostedService: () => null };
    }
    if (specifier === "@/lib/http-body") {
      return {
        readBoundedText: async () => options.body ?? "signed-body",
        requestBodyErrorResponse: (error) => {
          throw error;
        },
      };
    }
    if (specifier === "@/lib/stripe") {
      return {
        getStripe: () => ({
          webhooks: {
            constructEvent(body, signature, secret) {
              calls.stripe.push({ body, signature, secret });
              return options.event;
            },
          },
        }),
        getStripeWebhookSecret: () => "whsec_test",
      };
    }
    if (specifier === "@/lib/supabase-server") {
      return {
        createServiceClient: () => ({
          rpc: async (name, input) => {
            calls.rpc.push({ name, input });
            return { data: options.outcome ?? "applied", error: null };
          },
        }),
      };
    }
    return require(specifier);
  });

  return { POST: route.POST, calls };
}

test("subscription.updated reads current_period_end from legacy top-level field without unsafe casts", async () => {
  const event = {
    id: "evt_subscription_updated",
    type: "customer.subscription.updated",
    created: 1_700_000_000,
    data: {
      object: {
        id: "sub_legacy",
        status: "active",
        current_period_end: 1_700_000_123,
        items: { data: [] },
      },
    },
  };

  const { POST, calls } = loadRoute({ event });
  const response = await POST(
    new Request("https://phm.dev/api/v1/billing/webhook", {
      method: "POST",
      headers: { "stripe-signature": "sig_test" },
    }),
  );

  assert.equal(response.status, 200);
  assert.equal(await response.text(), "ok");
  assert.equal(calls.rpc.length, 1);
  assert.equal(calls.rpc[0].name, "process_stripe_billing_event");
  assert.equal(calls.rpc[0].input.p_subscription_id, "sub_legacy");
  assert.equal(calls.rpc[0].input.p_plan, "pro");
  assert.equal(
    calls.rpc[0].input.p_plan_expires_at,
    new Date(1_700_000_123 * 1000).toISOString(),
  );
});

test("invoice.payment_failed reads subscription from parent.subscription_details when direct field is absent", async () => {
  const event = {
    id: "evt_invoice_failed",
    type: "invoice.payment_failed",
    created: 1_700_100_000,
    data: {
      object: {
        id: "in_parent_only",
        parent: {
          subscription_details: {
            subscription: { id: "sub_parent" },
          },
        },
      },
    },
  };

  const { POST, calls } = loadRoute({ event });
  const response = await POST(
    new Request("https://phm.dev/api/v1/billing/webhook", {
      method: "POST",
      headers: { "stripe-signature": "sig_test" },
    }),
  );

  assert.equal(response.status, 200);
  assert.equal(await response.text(), "ok");
  assert.equal(calls.rpc.length, 1);
  assert.equal(calls.rpc[0].input.p_subscription_id, "sub_parent");
  assert.equal(
    calls.rpc[0].input.p_plan_expires_at,
    new Date((1_700_100_000 + 3 * 24 * 60 * 60) * 1000).toISOString(),
  );
});
