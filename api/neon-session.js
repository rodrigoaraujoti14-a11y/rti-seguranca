const crypto=require('node:crypto');
const {Client}=require('pg');
const hash=s=>crypto.createHash('sha256').update(s).digest();
const eq=(a,b)=>crypto.timingSafeEqual(hash(a),hash(b));
module.exports=async(req,res)=>{
res.setHeader('Cache-Control','no-store');
const secret=process.env.RTI_DIAGNOSTIC_SECRET;
const password=process.env.RTI_LOGIN_PASSWORD;
if(process.env.VERCEL_ENV!=='preview'||!secret||secret.length<32||!password||password.length<16||!process.env.DATABASE_URL)return res.status(503).json({error:'Configuração pendente'});
const sign=s=>crypto.createHmac('sha256',secret).update(s).digest('hex');
const cookie=(req.headers.cookie||'').match(/(?:^|; )rti_session=([^;]+)/)?.[1]||'';
const [exp,sig]=cookie.split('.');
const valid=!!sig&&Number(exp)>Date.now()&&eq(sig,sign(exp));
const action=req.query.action;
if(req.method==='POST'){
if(req.headers.origin!=='https://'+req.headers.host)return res.status(403).end();
if(action==='logout'){res.setHeader('Set-Cookie','rti_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0');return res.status(200).json({ok:true});}
if(action==='finance-check'||action==='finance-simulation'){if(!valid)return res.status(401).json({error:'Sessão expirada'});return financeCheck(res,action==='finance-simulation');}
if(action==='save'){if(!valid)return res.status(401).json({error:'Sessão expirada'});return saveTest(req,res);}
if(action!=='login')return res.status(405).end();
const body=req.body||{};
if(typeof body.password!=='string'||body.password.length>512||!eq(body.password,password))return res.status(401).json({error:'Credenciais inválidas'});
const expires=String(Date.now()+3600000);
res.setHeader('Set-Cookie','rti_session='+expires+'.'+sign(expires)+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=3600');
return res.status(200).json({ok:true});
}
if(req.method!=='GET')return res.status(405).end();
if(!valid)return res.status(401).json({error:'Sessão inválida'});
return readTest(req,res);
};
const newDb=()=>new Client({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,statement_timeout:5000});
const revision=state=>crypto.createHash('sha256').update(JSON.stringify(state)).digest('hex');
async function current(db){
 const exists=await db.query("SELECT to_regclass('public.rti_preview_state') AS t");
 if(exists.rows[0].t){const preview=await db.query('SELECT state FROM public.rti_preview_state WHERE id=1');if(preview.rows.length===1)return preview.rows[0].state;}
 const backup=await db.query('SELECT state FROM public.app_state LIMIT 2');
 if(backup.rows.length!==1)throw Error('Backup ambíguo');
 return backup.rows[0].state;
}
async function readTest(req,res){
 const db=newDb();
 try{await db.connect();await db.query('BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');const state=await current(db);await db.query('COMMIT');return res.status(200).json({state,revision:revision(state)});}
 catch(e){return res.status(503).json({error:'Falha ao carregar dados de teste'});}
 finally{await db.end().catch(()=>{});}
}
async function saveTest(req,res){
 const s=req.body?.state, rev=req.body?.revision;
 if(!s||!['budgets','clients','catalog','entries','financeCancellations'].every(k=>Array.isArray(s[k]))||Buffer.byteLength(JSON.stringify(s))>2000000||typeof rev!=='string'||!/^[a-f0-9]{64}$/.test(rev))return res.status(400).json({error:'Dados inválidos'});
 const db=newDb();
 try{await db.connect();await db.query('BEGIN');await db.query('SELECT pg_advisory_xact_lock(718204,1)');await db.query('CREATE TABLE IF NOT EXISTS public.rti_preview_state (id integer PRIMARY KEY CHECK(id=1), state jsonb NOT NULL)');await db.query('ALTER TABLE public.rti_preview_state ENABLE ROW LEVEL SECURITY');await db.query('REVOKE ALL ON public.rti_preview_state FROM PUBLIC');
 const prior=await current(db);
 if(revision(prior)!==rev){await db.query('ROLLBACK');return res.status(409).json({error:'Outra sessão alterou os dados. Recarregue antes de editar novamente.'});}
 const saved=await db.query('INSERT INTO public.rti_preview_state(id,state) VALUES(1,$1::jsonb) ON CONFLICT(id) DO UPDATE SET state=EXCLUDED.state RETURNING state',[JSON.stringify(s)]);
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
