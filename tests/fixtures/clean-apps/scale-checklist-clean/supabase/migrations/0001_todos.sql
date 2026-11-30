create table public.projects (
  id bigint generated always as identity primary key,
  name text not null
);

create table public.todos (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users (id) on delete cascade,
  project_id bigint references public.projects (id),
  title text not null
);

create index todos_user_id_idx on public.todos (user_id);
create index todos_project_id_idx on public.todos (project_id);

alter table public.projects enable row level security;
alter table public.todos enable row level security;

create policy "Users read their own todos" on public.todos for select
  using ((select auth.uid()) = user_id);

create policy "Users add their own todos" on public.todos for insert
  with check ((select auth.uid()) = user_id);

create policy "Projects are readable" on public.projects for select using (true);
