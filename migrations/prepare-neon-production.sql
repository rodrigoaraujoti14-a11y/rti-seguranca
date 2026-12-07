-- Migração revisada: usuário confirmou produto adicional e recebimento/aprovação como testes.
-- Preserva a cópia original e a de teste; incorpora somente a lista de clientes revisada.
-- As impressões digitais impedem copiar versões que mudaram após a revisão.
BEGIN;
SELECT pg_advisory_xact_lock(718204,1);
DO $$ DECLARE original jsonb; candidate jsonb; BEGIN
IF (SELECT count(*) FROM public.app_state) <> 1 THEN RAISE EXCEPTION 'Backup ambíguo'; END IF;
SELECT state INTO STRICT original FROM public.app_state;
SELECT state INTO STRICT candidate FROM public.rti_preview_state WHERE id=1;
IF md5(original::text) <> 'd655afeb37d47930cf4c81170bf80d94' OR md5(candidate::text) <> '5149224e625689e47b01629660a65083' THEN RAISE EXCEPTION 'Dados mudaram desde a revisão; conferir novamente'; END IF;
IF (SELECT count(*) FROM jsonb_array_elements(candidate->'clients') x WHERE NOT EXISTS (SELECT 1 FROM jsonb_array_elements(original->'clients') y WHERE y=x)) <> 1 OR NOT EXISTS (SELECT 1 FROM jsonb_array_elements(candidate->'clients') x WHERE x::text ILIKE '%jussara%' AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(original->'clients') y WHERE y=x)) THEN RAISE EXCEPTION 'Cadastro adicional não corresponde à revisão'; END IF;
END $$;
CREATE TABLE IF NOT EXISTS public.rti_live_state(id integer PRIMARY KEY CHECK(id=1), state jsonb NOT NULL);
ALTER TABLE public.rti_live_state ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_live_state FROM PUBLIC;
INSERT INTO public.rti_live_state(id,state) SELECT 1,jsonb_set(o.state,'{clients}',p.state->'clients') FROM public.app_state o CROSS JOIN public.rti_preview_state p WHERE p.id=1 ON CONFLICT(id) DO NOTHING;
CREATE TABLE IF NOT EXISTS public.rti_live_sessions(token_hash text PRIMARY KEY, expires_at timestamptz NOT NULL);
ALTER TABLE public.rti_live_sessions ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_live_sessions FROM PUBLIC;
CREATE TABLE IF NOT EXISTS public.rti_live_login_limit(id integer PRIMARY KEY CHECK(id=1), attempts integer NOT NULL, window_start timestamptz NOT NULL);
ALTER TABLE public.rti_live_login_limit ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.rti_live_login_limit FROM PUBLIC;
SELECT jsonb_array_length(state->'clients') AS clientes,jsonb_array_length(state->'catalog') AS produtos,jsonb_array_length(state->'budgets') AS orcamentos,jsonb_array_length(state->'entries') AS recebimentos FROM public.rti_live_state WHERE id=1;
COMMIT;
