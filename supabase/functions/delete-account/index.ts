/**
 * Supabase Edge Function: delete-account
 *
 * Permanently deletes ALL user records (credentials, categories, trusted devices,
 * vault envelopes, profile) AND deletes the Supabase Auth user.
 *
 * ZERO-KNOWLEDGE CONTRACT: Never receives, logs, or processes any decryption key,
 * master password, recovery phrase, or plaintext credential.
 *
 * Deploy:
 *   supabase functions deploy delete-account
 * Required secrets (managed automatically by Supabase Edge runtime):
 *   SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY
 */
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2';

const DEFAULT_ALLOWED_ORIGINS = [
  'https://bolbonaa.github.io',
  'https://localhost',
  'capacitor://localhost',
  'http://localhost:5173',
];

function getCorsHeaders(req: Request): Record<string, string> {
  const configured = Deno.env.get('ALLOWED_ORIGINS');
  const allowlist = configured
    ? configured.split(',').map((s) => s.trim()).filter(Boolean)
    : DEFAULT_ALLOWED_ORIGINS;
  const origin = req.headers.get('Origin') ?? '';
  const matched = allowlist.includes(origin) ? origin : allowlist[0];
  return {
    'Access-Control-Allow-Origin': matched,
    Vary: 'Origin',
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
  };
}

Deno.serve(async (req: Request) => {
  const corsHeaders = getCorsHeaders(req);
  if (req.method === 'OPTIONS') {
    return new Response('ok', { headers: corsHeaders });
  }
  if (req.method !== 'POST') {
    return new Response(JSON.stringify({ error: 'Method not allowed' }), {
      status: 405,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  }

  try {
    const authHeader = req.headers.get('Authorization');
    if (!authHeader) {
      return new Response(JSON.stringify({ error: 'Missing Authorization header' }), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      });
    }

    const supabaseUrl = Deno.env.get('SUPABASE_URL')!;
    const anonKey = Deno.env.get('SUPABASE_ANON_KEY')!;
    const serviceRoleKey = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!;

    // Verify caller identity via user JWT
    const userClient = createClient(supabaseUrl, anonKey, {
      global: { headers: { Authorization: authHeader } },
    });
    const {
      data: { user },
      error: authErr,
    } = await userClient.auth.getUser();

    if (authErr || !user) {
      return new Response(JSON.stringify({ error: 'Unauthorized' }), {
        status: 401,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      });
    }

    const admin = createClient(supabaseUrl, serviceRoleKey, {
      auth: { persistSession: false },
    });

    // Explicitly delete all cloud vault artifacts and verify each delete succeeds
    const uid = user.id;
    const steps = [
      { table: 'encrypted_credentials', res: await admin.from('encrypted_credentials').delete().eq('user_id', uid) },
      { table: 'encrypted_categories', res: await admin.from('encrypted_categories').delete().eq('user_id', uid) },
      { table: 'trusted_devices', res: await admin.from('trusted_devices').delete().eq('user_id', uid) },
      { table: 'vaults', res: await admin.from('vaults').delete().eq('user_id', uid) },
      { table: 'profiles', res: await admin.from('profiles').delete().eq('id', uid) },
    ];
    for (const step of steps) {
      if (step.res.error) {
        return new Response(
          JSON.stringify({ error: `Failed to delete ${step.table}: ${step.res.error.message}` }),
          {
            status: 500,
            headers: { ...corsHeaders, 'Content-Type': 'application/json' },
          }
        );
      }
    }

    // Revoke all refresh tokens & delete Supabase Auth user
    const { error: deleteErr } = await admin.auth.admin.deleteUser(uid, false);
    if (deleteErr) {
      return new Response(JSON.stringify({ error: deleteErr.message }), {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      });
    }

    return new Response(JSON.stringify({ deleted: true }), {
      status: 200,
      headers: { ...corsHeaders, 'Content-Type': 'application/json' },
    });
  } catch (err) {
    return new Response(
      JSON.stringify({ error: err instanceof Error ? err.message : 'Account deletion failed' }),
      {
        status: 500,
        headers: { ...corsHeaders, 'Content-Type': 'application/json' },
      }
    );
  }
});
