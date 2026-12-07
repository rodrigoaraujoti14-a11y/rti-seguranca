-- Executar manualmente, apenas após revisar a cópia de teste e interromper alterações nela.
-- Não altera public.app_state nem public.rti_preview_state.
BEGIN;
SELECT pg_advisory_xact_lock(718204,1);
DO $$
DECLARE original jsonb; candidate jsonb;
BEGIN
 IF (SELECT count(*) FROM public.app_state) <> 1 THEN RAISE EXCEPTION 'Backup ambíguo'; END IF;
 SELECT state INTO original FROM public.app_state;
 SELECT state INTO candidate FROM public.rti_preview_state WHERE id=1;
 IF candidate IS NULL THEN RAISE EXCEPTION 'Cópia de teste ausente'; END IF;
 IF jsonb_typeof(candidate->'clients') IS DISTINCT FROM 'array'
 OR jsonb_typeof(candidate->'catalog') IS DISTINCT FROM 'array'
 OR jsonb_typeof(candidate->'budgets') IS DISTINCT FROM 'array'
 OR jsonb_typeof(candidate->'entries') IS DISTINCT FROM 'array'
 OR jsonb_typeof(candidate->'financeCancellations') IS DISTINCT FROM 'array' THEN
 RAISE EXCEPTION 'Estrutura inválida'; END IF;
 IF candidate->'entries' IS DISTINCT FROM original->'entries'
 OR candidate->'financeCancellations' IS DISTINCT FROM COALESCE(original->'financeCancellations','[]'::jsonb)
 OR candidate->'budgets' IS DISTINCT FROM original->'budgets' THEN
 RAISE EXCEPTION 'Recebimentos ou orçamentos divergentes: revisar antes de prosseguir'; END IF;
 IF jsonb_array_length(candidate->'clients') < jsonb_array_length(original->'clients')
 OR jsonb_array_length(candidate->'catalog') <> jsonb_array_length(original->'catalog') THEN
 RAISE EXCEPTION 'Contagem de cadastros divergente: revisar'; END IF;
END $$;
CREATE TABLE IF NOT EXISTS public.rti_live_state(id integer PRIMARY KEY CHECK(id=1), state jsonb NOT NULL);
ALTER TABLE public.rti_live_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_live_state FROM PUBLIC;
-- Nunca sobrescreve um estado definitivo previamente criado.
INSERT INTO public.rti_live_state(id,state)
 SELECT id,state FROM public.rti_preview_state WHERE id=1 ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS public.rti_live_sessions(token_hash text PRIMARY KEY, expires_at timestamptz NOT NULL);
ALTER TABLE public.rti_live_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_live_sessions FROM PUBLIC;
CREATE TABLE IF NOT EXISTS public.rti_live_login_limit(id integer PRIMARY KEY CHECK(id=1), attempts integer NOT NULL, window_start timestamptz NOT NULL);
ALTER TABLE public.rti_live_login_limit ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_live_login_limit FROM PUBLIC;
SELECT jsonb_array_length(state->'clients') AS clientes,
 jsonb_array_length(state->'catalog') AS produtos,
 jsonb_array_length(state->'budgets') AS orcamentos,
 jsonb_array_length(state->'entries') AS recebimentos
 FROM public.rti_live_state WHERE id=1;
COMMIT;
