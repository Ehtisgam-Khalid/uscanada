create table if not exists public.submissions (
  id uuid primary key default gen_random_uuid(),
  name text not null,
  contact text not null,
  service text not null default 'General Inquiry',
  package_name text not null default 'Not specified',
  details text not null default '',
  status text not null default 'New' check (status in ('New', 'Contacted', 'In Progress', 'Completed', 'Archived')),
  created_at timestamptz not null default now(),
  updated_at timestamptz
);

create index if not exists submissions_created_at_idx on public.submissions (created_at desc);

alter table public.submissions enable row level security;
