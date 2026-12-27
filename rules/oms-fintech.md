# Rule Pack: OMS / Fintech / E-Commerce Logic Integrity

Use this pack when the codebase handles orders, inventory, pricing, payments, refunds, debts, or COD reconciliation.

## Checklist
1. **Concurrent Order Mutation (`RACE-CONDITION`):**
   - Are order writes, status changes, and approvals protected by a DB transaction + row lock (`lockForUpdate()`) AND optimistic version check (`rev` / `version`)?
   - Are permissions re-checked *after* acquiring the lock?
   - Are mutations idempotent (`request_id` / UUID)?
2. **Overselling Prevention (`BUSINESS-STATE-INTEGRITY`):**
   - Is available stock (`stock - held`) verified inside the locked transaction?
   - Are combo/bundle products expanded into child SKUs before checking and reserving?
3. **Returns, Refunds & Debt Integrity:**
   - Are returned quantities capped at `sold - already_returned`?
   - Are refunds capped at `total - already_refunded - returned` and protected against double refund?
   - For credit/debt orders, do returns reduce owed balance before generating cash refund?
   - Does voiding a return fail if the restored stock has already been resold or reserved?
4. **Server-Side Pricing:**
   - Are totals, discounts, shipping fees, and taxes always recomputed server-side?
5. **COD Reconciliation:**
   - Are unknown orders, short payments, overpayments, and fee mismatches explicitly flagged?
   - Are duplicate tracking numbers across statements rejected?
   - Are duplicate identical rows *within* the same uploaded statement warned instead of silently summed?
