begin;

create table public.forge_scan_audit (
    owner_id uuid not null default auth.uid() references auth.users(id) on delete cascade,
    scan_id text not null check (scan_id ~ '^[0-9a-f]{32}$'),
    project_id text not null check (project_id ~ '^[0-9a-f]{32}$'),
    completed_at_ms bigint not null check (completed_at_ms between 0 and 8640000000000000),
    received_at timestamptz not null default now(),
    files_scanned integer not null check (files_scanned >= 0),
    files_skipped integer not null check (files_skipped >= 0),
    parse_errors integer not null check (parse_errors between 0 and files_scanned),
    critical integer not null check (critical >= 0),
    high integer not null check (high >= 0),
    medium integer not null check (medium >= 0),
    low integer not null check (low >= 0),
    info integer not null check (info >= 0),
    primary key (owner_id, scan_id)
);

alter table public.forge_scan_audit enable row level security;
revoke all on public.forge_scan_audit from public, anon, authenticated;
grant select on public.forge_scan_audit to authenticated;
grant insert (owner_id, scan_id, project_id, completed_at_ms, files_scanned, files_skipped,
              parse_errors, critical, high, medium, low, info)
    on public.forge_scan_audit to authenticated;
create policy "Read own scan events" on public.forge_scan_audit
    for select to authenticated using ((select auth.uid()) = owner_id);
create policy "Append own scan events" on public.forge_scan_audit
    for insert to authenticated with check ((select auth.uid()) = owner_id);

create index forge_scan_audit_project_latest
    on public.forge_scan_audit (owner_id, project_id, completed_at_ms desc, received_at desc, scan_id desc);
create index forge_scan_audit_owner_recent
    on public.forge_scan_audit (owner_id, completed_at_ms desc, received_at desc, scan_id desc);

create view public.forge_project_summary with (security_invoker = true) as
select distinct on (owner_id, project_id)
    owner_id, project_id, scan_id, completed_at_ms, files_scanned, files_skipped,
    parse_errors, critical, high, medium, low, info,
    count(*) over (partition by owner_id, project_id) as scan_count
from public.forge_scan_audit
order by owner_id, project_id, completed_at_ms desc, received_at desc, scan_id desc;

revoke all on public.forge_project_summary from public, anon, authenticated;
grant select on public.forge_project_summary to authenticated;

commit;
