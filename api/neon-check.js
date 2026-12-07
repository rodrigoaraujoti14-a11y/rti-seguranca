const { Client } = require('pg');
const crypto = require('node:crypto');
module.exports = async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).json({ok:false});
  const secret = process.env.RTI_DIAGNOSTIC_SECRET;
  if (!secret || secret.length < 32 || !process.env.DATABASE_URL || process.env.VERCEL_ENV !== 'preview') return res.status(503).json({ok:false});
  const hash = s => crypto.createHash('sha256').update(s).digest();
  if (!crypto.timingSafeEqual(hash(req.headers.authorization || ''), hash('Bearer '+secret))) return res.status(401).json({ok:false});
  const client = new Client({connectionString:process.env.DATABASE_URL,connectionTimeoutMillis:5000,statement_timeout:5000});
  try {
    await client.connect();
    await client.query('BEGIN READ ONLY');
    const result = await client.query("SELECT count(*)::int AS registros, COALESCE(sum(jsonb_array_length(state->'clients')),0)::int AS clientes, COALESCE(sum(jsonb_array_length(state->'catalog')),0)::int AS produtos, COALESCE(sum(jsonb_array_length(state->'budgets')),0)::int AS orcamentos, COALESCE(sum(jsonb_array_length(state->'entries')),0)::int AS financeiro FROM public.app_state");
    await client.query('COMMIT');
    return res.status(200).json({ok:true,...result.rows[0]});
  } catch (_) {
    return res.status(503).json({ok:false});
  } finally { await client.end().catch(()=>{}); }
};
