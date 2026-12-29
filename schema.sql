create table users(id serial primary key, pseudo text unique not null, email text unique not null, pass text not null,
 verified bool default false, code text, code_exp timestamptz, tries int default 0, locked_until timestamptz,
 totp text, totp_pending text, admin bool default false, banned text, newsletter bool default false, created timestamptz default now());
create table sessions(token text primary key, user_id int references users on delete cascade, expires timestamptz not null);
create table tracks(id serial primary key, user_id int references users on delete cascade, title text not null, url text not null, created timestamptz default now());
create table likes(user_id int references users on delete cascade, track_id int references tracks on delete cascade, primary key(user_id,track_id));
create table reports(user_id int references users on delete cascade, track_id int references tracks on delete cascade, reason text not null, primary key(user_id,track_id));
create table warnings(id serial primary key, user_id int references users on delete cascade, reason text not null, created timestamptz default now());
