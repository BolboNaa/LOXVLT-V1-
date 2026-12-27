-- =============================================================================
-- LOXVLT — Zero-Knowledge Password Manager
-- Supabase PostgreSQL Schema, Triggers & Strict Row Level Security (RLS)
-- Migration: 0001_initial_schema.sql
--
-- SECURITY CONTRACT:
--   * Supabase stores ONLY opaque ciphertext, IVs, KDF salts/params, wrapped
--     DEK envelopes, device public keys, and minimal sync metadata.
--   * NEVER store plaintext passwords, usernames, user IDs, URLs, service
--     names, category names, notes, master passwords, or recovery phrases.
--   * Every table enforces auth.uid() ownership via RLS + FORCE RLS.
-- =============================================================================

create extension if not exists pgcrypto;

-- -----------------------------------------------------------------------------
-- 1. PROFILES (minimal account metadata; linked to Supabase Auth)
-- -----------------------------------------------------------------------------
create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null,
  display_name text,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- -----------------------------------------------------------------------------
-- 2. VAULTS (one zero-knowledge vault per user; key envelopes only)
-- -----------------------------------------------------------------------------
create table if not exists public.vaults (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null unique references auth.users(id) on delete cascade,
  encryption_version smallint not null default 1 check (encryption_version >= 1),
  key_version integer not null default 1 check (key_version >= 1),
  kdf_algorithm text not null default 'argon2id' check (kdf_algorithm = 'argon2id'),
  kdf_salt text not null check (length(kdf_salt) between 16 and 256),
  kdf_parameters jsonb not null,
  wrapped_dek_by_master jsonb not null,
  wrapped_dek_by_recovery jsonb not null,
  encrypted_vault_meta jsonb,
  recovery_created_at timestamptz,
  recovery_verified_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- -----------------------------------------------------------------------------
-- 3. ENCRYPTED CREDENTIALS (ciphertext + IV + minimal offline sync metadata)
-- -----------------------------------------------------------------------------
create table if not exists public.encrypted_credentials (
  id uuid primary key,
  vault_id uuid not null references public.vaults(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  ciphertext text not null check (length(ciphertext) > 0),
  iv text not null check (length(iv) between 12 and 64),
  encryption_version smallint not null default 1 check (encryption_version >= 1),
  revision integer not null default 1 check (revision >= 1),
  is_deleted boolean not null default false,
  client_updated_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- -----------------------------------------------------------------------------
-- 4. ENCRYPTED CATEGORIES (category names & icons remain encrypted)
-- -----------------------------------------------------------------------------
create table if not exists public.encrypted_categories (
  id uuid primary key,
  vault_id uuid not null references public.vaults(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  ciphertext text not null check (length(ciphertext) > 0),
  iv text not null check (length(iv) between 12 and 64),
  encryption_version smallint not null default 1 check (encryption_version >= 1),
  revision integer not null default 1 check (revision >= 1),
  is_deleted boolean not null default false,
  client_updated_at timestamptz not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

-- -----------------------------------------------------------------------------
-- 5. TRUSTED DEVICES (public keys + wrapped DEK envelopes + revocation)
-- -----------------------------------------------------------------------------
create table if not exists public.trusted_devices (
  id uuid primary key default gen_random_uuid(),
  vault_id uuid not null references public.vaults(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  device_name text not null check (length(trim(device_name)) between 1 and 120),
  platform text not null check (platform in ('android', 'web', 'desktop')),
  device_public_key text,
  device_key_envelope jsonb,
  pairing_status text not null default 'trusted'
    check (pairing_status in ('pending', 'trusted', 'revoked')),
  pairing_nonce text,
  pairing_expires_at timestamptz,
  last_sync_at timestamptz,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  revoked_at timestamptz
);

-- -----------------------------------------------------------------------------
-- INDEXES (delta sync & active device lookup)
-- -----------------------------------------------------------------------------
create index if not exists idx_encrypted_credentials_vault_updated
  on public.encrypted_credentials (vault_id, updated_at);

create index if not exists idx_encrypted_credentials_user_id
  on public.encrypted_credentials (user_id);

create index if not exists idx_encrypted_categories_vault_updated
  on public.encrypted_categories (vault_id, updated_at);

create index if not exists idx_encrypted_categories_user_id
  on public.encrypted_categories (user_id);

create index if not exists idx_trusted_devices_user_active
  on public.trusted_devices (user_id)
  where revoked_at is null;

create index if not exists idx_trusted_devices_vault_status
  on public.trusted_devices (vault_id, pairing_status);

-- -----------------------------------------------------------------------------
-- FUNCTIONS & TRIGGERS
-- -----------------------------------------------------------------------------

-- Keep updated_at authoritative on the server
create or replace function public.loxvlt_set_updated_at()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  new.updated_at := now();
  return new;
end;
$$;

-- Prevent changing record id or ownership on UPDATE
create or replace function public.loxvlt_enforce_immutable_user()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.id <> old.id then
    raise exception 'Record id is immutable';
  end if;
  if new.user_id <> old.user_id then
    raise exception 'Record owner user_id is immutable';
  end if;
  return new;
end;
$$;

-- Prevent changing vault_id or ownership on child vault records
create or replace function public.loxvlt_enforce_immutable_vault_child()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.id <> old.id then
    raise exception 'Record id is immutable';
  end if;
  if new.user_id <> old.user_id then
    raise exception 'Record owner user_id is immutable';
  end if;
  if new.vault_id <> old.vault_id then
    raise exception 'Record vault_id is immutable';
  end if;
  return new;
end;
$$;

-- Prevent key_version rollback on master password re-wrap
create or replace function public.loxvlt_enforce_key_version_monotonic()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.key_version < old.key_version then
    raise exception 'vault key_version cannot move backwards';
  end if;
  return new;
end;
$$;

-- Automatically create profile row when a new auth user signs up
create or replace function public.loxvlt_handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles (id, email, display_name)
  values (
    new.id,
    coalesce(new.email, ''),
    coalesce(new.raw_user_meta_data ->> 'display_name', split_part(coalesce(new.email, ''), '@', 1))
  )
  on conflict (id) do nothing;
  return new;
end;
$$;

drop trigger if exists trg_profiles_updated_at on public.profiles;
create trigger trg_profiles_updated_at
  before update on public.profiles
  for each row execute function public.loxvlt_set_updated_at();

drop trigger if exists trg_vaults_updated_at on public.vaults;
create trigger trg_vaults_updated_at
  before update on public.vaults
  for each row execute function public.loxvlt_set_updated_at();

drop trigger if exists trg_vaults_immutable_user on public.vaults;
create trigger trg_vaults_immutable_user
  before update on public.vaults
  for each row execute function public.loxvlt_enforce_immutable_user();

drop trigger if exists trg_vaults_key_version on public.vaults;
create trigger trg_vaults_key_version
  before update on public.vaults
  for each row execute function public.loxvlt_enforce_key_version_monotonic();

drop trigger if exists trg_credentials_updated_at on public.encrypted_credentials;
create trigger trg_credentials_updated_at
  before update on public.encrypted_credentials
  for each row execute function public.loxvlt_set_updated_at();

drop trigger if exists trg_credentials_immutable_child on public.encrypted_credentials;
create trigger trg_credentials_immutable_child
  before update on public.encrypted_credentials
  for each row execute function public.loxvlt_enforce_immutable_vault_child();

drop trigger if exists trg_categories_updated_at on public.encrypted_categories;
create trigger trg_categories_updated_at
  before update on public.encrypted_categories
  for each row execute function public.loxvlt_set_updated_at();

drop trigger if exists trg_categories_immutable_child on public.encrypted_categories;
create trigger trg_categories_immutable_child
  before update on public.encrypted_categories
  for each row execute function public.loxvlt_enforce_immutable_vault_child();

drop trigger if exists trg_devices_updated_at on public.trusted_devices;
create trigger trg_devices_updated_at
  before update on public.trusted_devices
  for each row execute function public.loxvlt_set_updated_at();

drop trigger if exists trg_devices_immutable_child on public.trusted_devices;
create trigger trg_devices_immutable_child
  before update on public.trusted_devices
  for each row execute function public.loxvlt_enforce_immutable_vault_child();

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.loxvlt_handle_new_user();

-- -----------------------------------------------------------------------------
-- PRIVILEGES (revoke anonymous access; RLS enforces per-user isolation)
-- -----------------------------------------------------------------------------
revoke all on table public.profiles from anon;
revoke all on table public.vaults from anon;
revoke all on table public.encrypted_credentials from anon;
revoke all on table public.encrypted_categories from anon;
revoke all on table public.trusted_devices from anon;

grant select, insert, update, delete on table public.profiles to authenticated;
grant select, insert, update, delete on table public.vaults to authenticated;
grant select, insert, update, delete on table public.encrypted_credentials to authenticated;
grant select, insert, update, delete on table public.encrypted_categories to authenticated;
grant select, insert, update, delete on table public.trusted_devices to authenticated;

-- -----------------------------------------------------------------------------
-- ROW LEVEL SECURITY (enabled and forced on every table)
-- -----------------------------------------------------------------------------
alter table public.profiles enable row level security;
alter table public.profiles force row level security;

alter table public.vaults enable row level security;
alter table public.vaults force row level security;

alter table public.encrypted_credentials enable row level security;
alter table public.encrypted_credentials force row level security;

alter table public.encrypted_categories enable row level security;
alter table public.encrypted_categories force row level security;

alter table public.trusted_devices enable row level security;
alter table public.trusted_devices force row level security;

-- profiles policies
drop policy if exists "profiles_select_own" on public.profiles;
create policy "profiles_select_own" on public.profiles
  for select to authenticated
  using (auth.uid() = id);

drop policy if exists "profiles_insert_own" on public.profiles;
create policy "profiles_insert_own" on public.profiles
  for insert to authenticated
  with check (auth.uid() = id);

drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles
  for update to authenticated
  using (auth.uid() = id)
  with check (auth.uid() = id);

drop policy if exists "profiles_delete_own" on public.profiles;
create policy "profiles_delete_own" on public.profiles
  for delete to authenticated
  using (auth.uid() = id);

-- vaults policies
drop policy if exists "vaults_select_own" on public.vaults;
create policy "vaults_select_own" on public.vaults
  for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "vaults_insert_own" on public.vaults;
create policy "vaults_insert_own" on public.vaults
  for insert to authenticated
  with check (auth.uid() = user_id);

drop policy if exists "vaults_update_own" on public.vaults;
create policy "vaults_update_own" on public.vaults
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

drop policy if exists "vaults_delete_own" on public.vaults;
create policy "vaults_delete_own" on public.vaults
  for delete to authenticated
  using (auth.uid() = user_id);

-- encrypted_credentials policies
drop policy if exists "credentials_select_own" on public.encrypted_credentials;
create policy "credentials_select_own" on public.encrypted_credentials
  for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "credentials_insert_own" on public.encrypted_credentials;
create policy "credentials_insert_own" on public.encrypted_credentials
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and exists (
      select 1 from public.vaults v
      where v.id = vault_id and v.user_id = auth.uid()
    )
  );

drop policy if exists "credentials_update_own" on public.encrypted_credentials;
create policy "credentials_update_own" on public.encrypted_credentials
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and exists (
      select 1 from public.vaults v
      where v.id = vault_id and v.user_id = auth.uid()
    )
  );

drop policy if exists "credentials_delete_own" on public.encrypted_credentials;
create policy "credentials_delete_own" on public.encrypted_credentials
  for delete to authenticated
  using (auth.uid() = user_id);

-- encrypted_categories policies
drop policy if exists "categories_select_own" on public.encrypted_categories;
create policy "categories_select_own" on public.encrypted_categories
  for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "categories_insert_own" on public.encrypted_categories;
create policy "categories_insert_own" on public.encrypted_categories
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and exists (
      select 1 from public.vaults v
      where v.id = vault_id and v.user_id = auth.uid()
    )
  );

drop policy if exists "categories_update_own" on public.encrypted_categories;
create policy "categories_update_own" on public.encrypted_categories
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and exists (
      select 1 from public.vaults v
      where v.id = vault_id and v.user_id = auth.uid()
    )
  );

drop policy if exists "categories_delete_own" on public.encrypted_categories;
create policy "categories_delete_own" on public.encrypted_categories
  for delete to authenticated
  using (auth.uid() = user_id);

-- trusted_devices policies
drop policy if exists "devices_select_own" on public.trusted_devices;
create policy "devices_select_own" on public.trusted_devices
  for select to authenticated
  using (auth.uid() = user_id);

drop policy if exists "devices_insert_own" on public.trusted_devices;
create policy "devices_insert_own" on public.trusted_devices
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and exists (
      select 1 from public.vaults v
      where v.id = vault_id and v.user_id = auth.uid()
    )
  );

drop policy if exists "devices_update_own" on public.trusted_devices;
create policy "devices_update_own" on public.trusted_devices
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and exists (
      select 1 from public.vaults v
      where v.id = vault_id and v.user_id = auth.uid()
    )
  );

drop policy if exists "devices_delete_own" on public.trusted_devices;
create policy "devices_delete_own" on public.trusted_devices
  for delete to authenticated
  using (auth.uid() = user_id);

-- -----------------------------------------------------------------------------
-- Optional: Backfill profiles for any auth users created before this script
-- -----------------------------------------------------------------------------
insert into public.profiles (id, email, display_name)
select
  u.id,
  coalesce(u.email, ''),
  coalesce(u.raw_user_meta_data ->> 'display_name', split_part(coalesce(u.email, ''), '@', 1))
from auth.users u
on conflict (id) do nothing;
