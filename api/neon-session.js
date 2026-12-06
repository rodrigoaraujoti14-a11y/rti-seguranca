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
if(action!=='login')return res.status(405).end();
const body=req.body||{};
if(typeof body.password!=='string'||body.password.length>512||!eq(body.password,password))return res.status(401).json({error:'Credenciais inválidas'});
const expires=String(Date.now()+3600000);
res.setHeader('Set-Cookie','rti_session='+expires+'.'+sign(expires)+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=3600');
return res.status(200).json({ok:true});
}
if(req.method!=='GET')return res.status(405).end();
if(!valid)return res.status(401).json({error:'Sessão inválida'});
const client=new Client({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,statement_timeout:5000});
try{await client.connect();await client.query('BEGIN READ ONLY');const r=await client.query('SELECT state FROM public.app_state LIMIT 2');await client.query('COMMIT');if(r.rows.length!==1)return res.status(409).json({error:'Backup ambíguo'});return res.status(200).json({state:r.rows[0].state});}catch(_){return res.status(503).json({error:'Banco indisponível'});}finally{await client.end().catch(()=>{});}
};
