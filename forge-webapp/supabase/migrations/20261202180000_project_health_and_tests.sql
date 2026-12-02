begin;

alter table public.forge_scan_audit
    add column if not exists project_name text,
    add column if not exists tests_run text[] not null default '{}',
    add column if not exists health_status text,
    add column if not exists risk_score integer,
    add column if not exists risk_grade text;

grant insert (project_name, tests_run, health_status, risk_score, risk_grade)
    on public.forge_scan_audit to authenticated;

drop view if exists public.forge_project_summary;

create view public.forge_project_summary with (security_invoker = true) as
select distinct on (owner_id, project_id)
    owner_id,
    project_id,
    scan_id,
    completed_at_ms,
    files_scanned,
    files_skipped,
    parse_errors,
    critical,
    high,
    medium,
    low,
    info,
    project_name,
    tests_run,
    health_status,
    risk_score,
    risk_grade,
    count(*) over (partition by owner_id, project_id) as scan_count
from public.forge_scan_audit
order by owner_id, project_id, completed_at_ms desc, received_at desc, scan_id desc;

revoke all on public.forge_project_summary from public, anon, authenticated;
grant select on public.forge_project_summary to authenticated;

commit;
