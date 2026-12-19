const assert = require("node:assert/strict");
const test = require("node:test");
const { postBillingEvent } = require("./billing-webhook.cjs");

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

  const { response, rpcCalls } = await postBillingEvent(event);

  assert.equal(response.status, 200);
  assert.equal(await response.text(), "ok");
  assert.equal(rpcCalls.length, 1);
  assert.equal(rpcCalls[0].name, "process_stripe_billing_event");
  assert.equal(rpcCalls[0].input.p_subscription_id, "sub_legacy");
  assert.equal(rpcCalls[0].input.p_plan, "pro");
  assert.equal(
    rpcCalls[0].input.p_plan_expires_at,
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

  const { response, rpcCalls } = await postBillingEvent(event);

  assert.equal(response.status, 200);
  assert.equal(await response.text(), "ok");
  assert.equal(rpcCalls.length, 1);
  assert.equal(rpcCalls[0].input.p_subscription_id, "sub_parent");
  assert.equal(
    rpcCalls[0].input.p_plan_expires_at,
    new Date((1_700_100_000 + 3 * 24 * 60 * 60) * 1000).toISOString(),
  );
});
