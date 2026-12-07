BEGIN;
CREATE TABLE IF NOT EXISTS public.rti_finance_outbox(
 seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
 receipt_id text NOT NULL,
 action text NOT NULL CHECK(action IN ('received','canceled')),
 payload jsonb NOT NULL,
 created_at timestamptz NOT NULL DEFAULT now(),
 sent_at timestamptz,
 UNIQUE(receipt_id,action)
);
ALTER TABLE public.rti_finance_outbox ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_finance_outbox FROM PUBLIC;
COMMIT;
