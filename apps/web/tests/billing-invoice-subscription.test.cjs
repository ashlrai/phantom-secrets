const assert = require("node:assert/strict");
const test = require("node:test");
const { postBillingEvent } = require("./billing-webhook.cjs");

for (const [name, legacy, parent, expected] of [
  ["null legacy field", null, "sub_parent", "sub_parent"],
  ["empty legacy ID", "", "sub_parent", "sub_parent"],
  ["legacy object without an ID", {}, { id: "sub_parent" }, "sub_parent"],
  ["legacy string takes precedence", "sub_legacy", "sub_parent", "sub_legacy"],
  ["expanded legacy subscription", { id: "sub_legacy" }, null, "sub_legacy"],
]) {
  test(`invoice.payment_failed resolves the subscription (${name})`, async () => {
    const event = {
      id: "evt_fixture",
      type: "invoice.payment_failed",
      created: 1_700_100_000,
      data: {
        object: {
          subscription: legacy,
          parent: { subscription_details: { subscription: parent } },
        },
      },
    };
    const { response, rpcCalls } = await postBillingEvent(event);

    assert.equal(response.status, 200);
    assert.deepEqual(rpcCalls.map(({ input }) => input.p_subscription_id), [expected]);
  });
}
