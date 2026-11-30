-- #2: the page that got slower while you changed nothing.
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

alter table public.projects enable row level security;
alter table public.todos enable row level security;

create policy "Users read their own todos" on public.todos for select
  using (auth.uid() = user_id);

create policy "Users add their own todos" on public.todos for insert
  with check (auth.uid() = user_id);

create policy "Projects are readable" on public.projects for select using (true);
