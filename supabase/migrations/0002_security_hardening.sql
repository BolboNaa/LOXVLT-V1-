-- =============================================================================
-- LOXVLT — Security Hardening Migration
-- Migration: 0002_security_hardening.sql
--
-- Safe, idempotent hardening applied on top of 0001_initial_schema.sql:
--   1. Upper-bound CHECK constraints on ciphertext & JSONB envelopes (quota DoS protection)
--   2. Strict monotonic key_version increment when wrapped_dek_by_master changes
--   3. Immutable device revocation (revoked devices cannot be flipped back to trusted)
-- =============================================================================

-- 1. Upper-bound size limits on opaque ciphertext & key envelopes
alter table public.encrypted_credentials
  drop constraint if exists chk_cred_ciphertext_max_len;
alter table public.encrypted_credentials
  add constraint chk_cred_ciphertext_max_len check (length(ciphertext) <= 65536);

alter table public.encrypted_categories
  drop constraint if exists chk_cat_ciphertext_max_len;
alter table public.encrypted_categories
  add constraint chk_cat_ciphertext_max_len check (length(ciphertext) <= 16384);

alter table public.vaults
  drop constraint if exists chk_vault_kdf_params_size;
alter table public.vaults
  add constraint chk_vault_kdf_params_size check (pg_column_size(kdf_parameters) <= 2048);

alter table public.vaults
  drop constraint if exists chk_vault_master_env_size;
alter table public.vaults
  add constraint chk_vault_master_env_size check (pg_column_size(wrapped_dek_by_master) <= 8192);

alter table public.vaults
  drop constraint if exists chk_vault_recovery_env_size;
alter table public.vaults
  add constraint chk_vault_recovery_env_size check (pg_column_size(wrapped_dek_by_recovery) <= 8192);

alter table public.vaults
  drop constraint if exists chk_vault_meta_size;
alter table public.vaults
  add constraint chk_vault_meta_size check (
    encrypted_vault_meta is null or pg_column_size(encrypted_vault_meta) <= 65536
  );

-- 2. Require strict key_version bump whenever wrapped_dek_by_master changes
create or replace function public.loxvlt_enforce_key_version_monotonic()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if new.key_version < old.key_version then
    raise exception 'vault key_version cannot move backwards';
  end if;
  if new.wrapped_dek_by_master is distinct from old.wrapped_dek_by_master
     and new.key_version <= old.key_version then
    raise exception 'vault key_version must strictly increment when rotating master key envelope';
  end if;
  return new;
end;
$$;

-- 3. Prevent un-revoking a revoked trusted device via direct UPDATE
create or replace function public.loxvlt_enforce_revocation_immutable()
returns trigger
language plpgsql
set search_path = ''
as $$
begin
  if old.pairing_status = 'revoked' and new.pairing_status <> 'revoked' then
    raise exception 'Revoked devices cannot be restored; pair as a new device instead';
  end if;
  if old.revoked_at is not null and new.revoked_at is distinct from old.revoked_at then
    raise exception 'revoked_at timestamp is immutable once set';
  end if;
  return new;
end;
$$;

drop trigger if exists trg_devices_revocation_immutable on public.trusted_devices;
create trigger trg_devices_revocation_immutable
  before update on public.trusted_devices
  for each row execute function public.loxvlt_enforce_revocation_immutable();
