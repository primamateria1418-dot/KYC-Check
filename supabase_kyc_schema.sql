-- =====================================================================
-- Assay Check: KYC submission capture for OUP Studio
-- Run this once in the Supabase SQL editor for project mjafwykjquonbxopckla
-- (the same Supabase OUP Studio / Datawealth CRM use).
--
-- Ties every KYC submission back to the CRM contacts table, and stores the
-- submitted files plus the full risk report so OUP Studio can show them.
-- =====================================================================

create extension if not exists "uuid-ossp";

-- One row per upload batch (a counterparty's document set).
create table if not exists kyc_submissions (
  id uuid primary key default uuid_generate_v4(),
  created_at timestamptz default now(),
  updated_at timestamptz default now(),

  -- Optional link to an existing CRM contact (the counterparty). Nullable so
  -- a submission can be captured before the person is in the CRM.
  contact_id uuid references contacts(id) on delete set null,
  counterparty_name text,

  -- Who sent it to us (the submitter), captured for the confirmation email.
  submitter_email text,

  -- Where it came from: 'assay-check-local', 'assay-check-web', 'oup-studio'.
  source text default 'assay-check-local',

  -- The verdict.
  risk_score integer,
  routing text check (routing in ('clean','review','escalate')),
  status text default 'received',          -- received / verified / failed
  report_json jsonb                        -- full case report, every finding
);

-- One row per file inside a submission.
create table if not exists kyc_files (
  id uuid primary key default uuid_generate_v4(),
  created_at timestamptz default now(),
  submission_id uuid references kyc_submissions(id) on delete cascade,
  filename text,
  detected_type text,                       -- real type from magic bytes
  mime text,
  sha256 text,
  size_bytes bigint,
  storage_path text,                        -- path inside the kyc-documents bucket
  findings_json jsonb                       -- per-file findings
);

create index if not exists kyc_submissions_contact_idx on kyc_submissions(contact_id);
create index if not exists kyc_submissions_email_idx on kyc_submissions(submitter_email);
create index if not exists kyc_files_submission_idx on kyc_files(submission_id);

-- Lock the tables down: only the service role (server-side) can read/write.
-- The public Cloudflare site writes through a Pages Function that holds this
-- key server-side, so the browser never sees it.
alter table kyc_submissions enable row level security;
alter table kyc_files enable row level security;

-- Private bucket for the raw uploaded files.
insert into storage.buckets (id, name, public)
values ('kyc-documents', 'kyc-documents', false)
on conflict (id) do nothing;

-- Storage access: private by default. If OUP Studio's dashboard needs to read
-- files, add a SELECT storage-objects政策 for the authenticated role later;
-- for now the service role (server-side) is the only reader.