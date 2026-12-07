const crypto=require('node:crypto');
const {Client}=require('pg');
const {receiptEvents}=require('../lib/receipt-events');
const financeEnabled=()=>process.env.VERCEL_ENV==='production'&&process.env.RTI_FINANCE_WRITE_ENABLED==='true'&&(process.env.RTI_FINANCE_INTEGRATION_SECRET||'').length>=32;
const hash=s=>crypto.createHash('sha256').update(s).digest();
const eq=(a,b)=>crypto.timingSafeEqual(hash(a),hash(b));
const tokenHash=s=>hash(s).toString('hex');
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','no-store');
 const production=process.env.VERCEL_ENV==='production';
 const stage=process.env.VERCEL_ENV==='preview'&&['neon-producao-candidata','neon-financeiro-fila'].includes(process.env.VERCEL_GIT_COMMIT_REF);
 const password=process.env.RTI_LOGIN_PASSWORD;
 if((!production&&!stage)||process.env.RTI_LIVE_ENABLED!=='true'||!password||password.length<16||!process.env.DATABASE_URL)return res.status(503).json({error:'Versão definitiva ainda não liberada'});
 if(production&&!['seguranca.rtisistemas360.com.br','rti-seguranca.vercel.app'].includes(req.headers.host))return res.status(403).json({error:'Domínio não autorizado'});
 const action=req.query.action;
 const cookie=(req.headers.cookie||'').match(/(?:^|;\s*)rti_live_session=([^;]+)/)?.[1]||'';
 if(req.method==='POST'&&req.headers.origin!=='https://'+req.headers.host)return res.status(403).json({error:'Origem não autorizada'});
 const db=newDb();
 try{
 await db.connect();
 if(req.method==='POST'&&action==='login'){
 const p=req.body?.password;
 if(typeof p!=='string'||p.length>512)return res.status(401).json({error:'Credenciais inválidas'});
 const limit=await db.query(`INSERT INTO public.rti_live_login_limit(id,attempts,window_start) VALUES(1,1,now())
 ON CONFLICT(id) DO UPDATE SET attempts=CASE WHEN rti_live_login_limit.window_start<now()-interval '15 minutes' THEN 1 ELSE rti_live_login_limit.attempts+1 END,
 window_start=CASE WHEN rti_live_login_limit.window_start<now()-interval '15 minutes' THEN now() ELSE rti_live_login_limit.window_start END RETURNING attempts`);
 if(limit.rows[0].attempts>10)return res.status(429).json({error:'Muitas tentativas. Tente novamente em 15 minutos.'});
 if(!eq(p,password))return res.status(401).json({error:'Credenciais inválidas'});
 await db.query('DELETE FROM public.rti_live_login_limit WHERE id=1');
 await db.query('DELETE FROM public.rti_live_sessions WHERE expires_at<=now()');
 const token=crypto.randomBytes(32).toString('hex');
 await db.query("INSERT INTO public.rti_live_sessions(token_hash,expires_at) VALUES($1,now()+interval '8 hours')",[tokenHash(token)]);
 res.setHeader('Set-Cookie','rti_live_session='+token+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=28800');
 return res.status(200).json({ok:true});
 }
 if(!/^[a-f0-9]{64}$/.test(cookie))return res.status(401).json({error:'Sessão inválida'});
 const session=await db.query('SELECT 1 FROM public.rti_live_sessions WHERE token_hash=$1 AND expires_at>now()',[tokenHash(cookie)]);
 if(!session.rowCount)return res.status(401).json({error:'Sessão expirada'});
 if(req.method==='POST'&&action==='logout'){
 await db.query('DELETE FROM public.rti_live_sessions WHERE token_hash=$1',[tokenHash(cookie)]);
 res.setHeader('Set-Cookie','rti_live_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0');
 return res.status(200).json({ok:true});
 }
 if(req.method==='GET')return await readTest(req,res,production);
 if(req.method==='POST'&&action==='finance-write-check'&&production)return await financeWriteCheck(res);
 if(req.method==='POST'&&action==='finance-flush'&&production&&financeEnabled())return await flushOutbox(res);
 if(req.method==='POST'&&action==='save'){
 if(!production)return res.status(403).json({error:'Validação somente leitura'});
 return await saveTest(req,res);
 }
 if(req.method==='POST'&&(action==='finance-check'||action==='finance-simulation')&&stage)return await financeCheck(res,action==='finance-simulation');
 return res.status(405).json({error:'Operação indisponível'});
 }catch(e){return res.status(503).json({error:'Banco ou configuração definitiva indisponível'});}
 finally{await db.end().catch(()=>{});}
};
const newDb=()=>new Client({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,statement_timeout:5000});
const revision=state=>crypto.createHash('sha256').update(JSON.stringify(state)).digest('hex');
async function current(db){
 const rows=await db.query('SELECT state FROM public.rti_live_state WHERE id=1');
 if(rows.rowCount!==1)throw Error('Dados definitivos não preparados');
 return rows.rows[0].state;
}
async function readTest(req,res,production){
 const db=newDb();
 try{await db.connect();await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');const state=await current(db);await db.query('COMMIT');return res.status(200).json({state,revision:revision(state),readOnly:!production,financeEnabled:financeEnabled()});}
 catch(e){return res.status(503).json({error:'Falha ao carregar dados de teste'});}
 finally{await db.end().catch(()=>{});}
}
async function saveTest(req,res){
 const s=req.body?.state, rev=req.body?.revision;
 if(!s||!['budgets','clients','catalog','entries','financeCancellations'].every(k=>Array.isArray(s[k]))||Buffer.byteLength(JSON.stringify(s))>2000000||typeof rev!=='string'||!/^[a-f0-9]{64}$/.test(rev))return res.status(400).json({error:'Dados inválidos'});
 const db=newDb();
 try{await db.connect();await db.query('BEGIN');await db.query('SELECT pg_advisory_xact_lock(718204,2)');
 const prior=await current(db);
 const equalJson=(x,y)=>JSON.stringify(x,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v)===JSON.stringify(y,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
 if(revision(prior)!==rev){await db.query('ROLLBACK');return res.status(409).json({error:'Outra sessão alterou os dados. Recarregue antes de editar novamente.'});}
 if(!financeEnabled()){
 if(!equalJson(s.entries,prior.entries)||!equalJson(s.financeCancellations,prior.financeCancellations)||!equalJson(s.budgets.filter(b=>b.status==='aprovado'),prior.budgets.filter(b=>b.status==='aprovado'))){await db.query('ROLLBACK');return res.status(409).json({error:'Recebimentos e orçamentos aprovados bloqueados até liberar a integração financeira'});}
 }else{
 const rows=await db.query("SELECT receipt_id,CASE WHEN bool_or(action='canceled') THEN 'canceled' ELSE 'received' END AS action FROM public.rti_finance_outbox GROUP BY receipt_id");
 const known=new Map(rows.rows.map(x=>[x.receipt_id,x.action]));
 let events;
 try{events=receiptEvents(prior,s,known);}catch(e){await db.query('ROLLBACK');return res.status(409).json({error:e.message});}
 for(const event of events)await db.query("INSERT INTO public.rti_finance_outbox(receipt_id,action,payload) VALUES($1,$2,$3::jsonb)",[event.id,event.action,JSON.stringify(event)]);
 }
 const saved=await db.query('UPDATE public.rti_live_state SET state=$1::jsonb WHERE id=1 RETURNING state',[JSON.stringify(s)]);
 await db.query('COMMIT');return res.status(200).json({ok:true,revision:revision(saved.rows[0].state)});
 }catch(e){await db.query('ROLLBACK').catch(()=>{});return res.status(503).json({error:'Falha ao salvar teste'});}finally{await db.end().catch(()=>{});}
}

async function financeCheck(res,simulate=false){
 const secret=process.env.RTI_FINANCE_INTEGRATION_SECRET;
 const configured=process.env.RTI_FINANCE_PREVIEW_URL;
 if(!secret)return res.status(503).json({error:'Vercel: falta RTI_FINANCE_INTEGRATION_SECRET no ambiente Preview'});
 if(secret.length<32)return res.status(503).json({error:'Vercel: chave de integração precisa de pelo menos 32 caracteres'});
 if(!configured)return res.status(503).json({error:'Vercel: falta RTI_FINANCE_PREVIEW_URL no ambiente Preview'});
 try{
 const url=new URL(configured);
 if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.pathname!=='/api/integrations/rti-seguranca/neon-check')throw Error('URL inválida');
 const stamp=String(Date.now());
 const id='simulation-'+crypto.randomUUID();
 const event={action:'received',id,client:'TESTE FICTÍCIO',value:10,date:new Date().toISOString().slice(0,10),method:'Teste'};
 const raw=simulate?JSON.stringify({events:[event,event,{action:'canceled',id},event]}):'';
 const sig=crypto.createHmac('sha256',secret).update(raw?'rti-seguranca:finance-check:v1:simulation:'+stamp+':'+raw:'rti-seguranca:finance-check:v1:'+stamp).digest('hex');
 const response=await fetch(url,{method:'POST',redirect:'error',headers:{'x-rti-timestamp':stamp,'x-rti-signature':sig,'content-type':'application/json'},body:raw||undefined,signal:AbortSignal.timeout(8000)});
 const result=await response.json().catch(()=>null);
 const target=url.hostname;
 if(!response.ok||result?.ok!==true||result?.readOnly!==true){
 const known=new Set(['Configuração financeira pendente','Credencial inválida','Administrador não identificado de forma única','Falha na verificação financeira','Teste inválido','Eventos de teste inválidos']);
 const reason=known.has(result?.error)?result.error:response.status===401||response.status===403?'Acesso negado':response.status===404?'Rota de teste não encontrada':response.status===503?'Servidor ou configuração indisponível':'Resposta inesperada';
 return res.status(502).json({error:'Financeiro HTTP '+response.status+': '+reason+' | '+target});
 }
 if(simulate){
 const s=result.simulation;
 if(!s||s.inserted!==1||s.duplicates!==1||s.removed!==1||s.blocked!==1||s.balance!==0)return res.status(502).json({error:'Simulação não confirmada; confira a versão de teste do Financeiro'});
 return res.status(200).json({ok:true,readOnly:true,simulationPassed:true,cora:result.cora===true,rodrigo:result.rodrigo===true});
 }
 return res.status(200).json({ok:true,readOnly:true,cora:result.cora===true,rodrigo:result.rodrigo===true});
 }catch(e){return res.status(502).json({error:'Financeiro: '+(e?.name==='TimeoutError'?'tempo de resposta excedido':'falha de conexão ou endereço inválido')});}
}

async function flushOutbox(res){
 const db=newDb();
 try{
 await db.connect();await db.query('BEGIN');
 const lock=await db.query('SELECT pg_try_advisory_xact_lock(718204,3) AS locked');
 if(!lock.rows[0].locked){await db.query('ROLLBACK');return res.status(200).json({ok:true,busy:true});}
 const pending=await db.query("SELECT seq,payload FROM public.rti_finance_outbox WHERE sent_at IS NULL ORDER BY seq LIMIT 20");
 if(pending.rowCount){
 const raw=JSON.stringify({events:pending.rows.map(x=>x.payload)});
 const stamp=String(Date.now());
 const sig=crypto.createHmac('sha256',process.env.RTI_FINANCE_INTEGRATION_SECRET).update('rti-seguranca:finance-write:v1:'+stamp+':'+raw).digest('hex');
 const response=await fetch('https://financeiro.rtisistemas360.com.br/api/integrations/rti-seguranca',{method:'POST',redirect:'error',headers:{'content-type':'application/json','x-rti-timestamp':stamp,'x-rti-signature':sig},body:raw,signal:AbortSignal.timeout(8000)});
 const result=await response.json().catch(()=>null);
 if(!response.ok||result?.ok!==true||result.processed!==pending.rowCount||result.account!=='Cora')throw Error('Financeiro não confirmou');
 await db.query('UPDATE public.rti_finance_outbox SET sent_at=now() WHERE seq=ANY($1::bigint[])',[pending.rows.map(x=>x.seq)]);
 }
 const remaining=await db.query('SELECT count(*)::int AS total FROM public.rti_finance_outbox WHERE sent_at IS NULL');
 await db.query('COMMIT');
 return res.status(200).json({ok:true,pending:remaining.rows[0].total,sent:pending.rowCount});
 }catch(e){await db.query('ROLLBACK').catch(()=>{});return res.status(503).json({error:'Financeiro não confirmou. Lançamentos mantidos na fila para nova tentativa.'});}
 finally{await db.end().catch(()=>{});}
}

async function financeWriteCheck(res){
 const secret=process.env.RTI_FINANCE_INTEGRATION_SECRET;
 if(!secret||secret.length<32)return res.status(503).json({error:'Configure RTI_FINANCE_INTEGRATION_SECRET em Production na Vercel'});
 try{
 const raw=JSON.stringify({events:[]}),stamp=String(Date.now());
 const sig=crypto.createHmac('sha256',secret).update('rti-seguranca:finance-write:v1:'+stamp+':'+raw).digest('hex');
 const response=await fetch('https://financeiro.rtisistemas360.com.br/api/integrations/rti-seguranca',{method:'POST',redirect:'error',headers:{'content-type':'application/json','x-rti-timestamp':stamp,'x-rti-signature':sig},body:raw,signal:AbortSignal.timeout(8000)});
 const r=await response.json().catch(()=>null);
 if(!response.ok||r?.ok!==true||r.processed!==0||r.account!=='Cora'||r.person!=='Rodrigo')return res.status(502).json({error:'Financeiro HTTP '+response.status+': integração não confirmada. Nenhum recebimento enviado.'});
 return res.status(200).json({ok:true,processed:0,account:'Cora',person:'Rodrigo'});
 }catch(e){return res.status(502).json({error:'Falha na verificação financeira. Nenhum recebimento enviado.'});}
}
