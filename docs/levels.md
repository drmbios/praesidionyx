# File levels and zones

LPS gives every file and every confined program a **level** from 0 to 9. Level 0 is the
most trusted and holds system and home files. Level 9 is the least trusted and holds
downloads and other files you don't trust. Each level is also a **zone**, named after the
firewalld zone that fits it, and the zone decides what network a program at that level
gets.

The idea is SELinux-style mandatory isolation and firewalld-style zones, with rules you
can read: `~/Downloads 9` instead of `system_u:object_r:user_home_t:s0`.

## Zones

| Level | Zone | firewalld zone | Network for programs at this level |
|---|---|---|---|
| 0 | core | — (LPS itself) | not a sandbox: `lps run` refuses level 0 |
| 1 | trusted | trusted | no limits |
| 2 | internal | internal | any TCP; no raw or packet sockets |
| 3 | home | home | any TCP; no raw or packet sockets |
| 4 | work | work | outgoing TCP only; cannot listen |
| 5 | dmz | dmz | outgoing TCP to 22, 25, 53, 80, 443, 465, 587, 853, 993 |
| 6 | external | external | outgoing TCP to 53, 80, 443, 853 |
| 7 | public | public | outgoing TCP to 53, 443, 853 |
| 8 | block | block | no network (Unix sockets only) |
| 9 | drop | drop | no network, and no signals or abstract sockets outside itself |

The `home` zone is firewalld's name for a trusted home network. It has nothing to do with
your home folder, which is level 0.

`lps zone list` prints this table; `lps zone show public` explains one zone.

## The three rules

A program running at level **P** and a file at level **F**:

1. **Read.** Allowed, unless the file is *private* and more trusted than the program
   (F < P). So nothing confined reads `~/.ssh`, `/root` or `/var/lib`.
2. **Change.** Allowed only for files at the program's level or less trusted (F ≥ P).
   *System* files are never changed by a confined program, at any level.
3. **Run.** Allowed only when the program could read the file and the file is at least
   as trusted as the program (F ≤ P). So a download (level 9) runs only at level 9,
   and then it has no network and can change only level 9 files.

Files have one of three **kinds**: `system` (operating system files), `private` (personal
or secret files) and `data` (everything else, the default).

Ask LPS before you try:

```sh
lps explain public write ~/.bashrc
lps explain 9 run ~/Downloads/setup.sh
lps level check ~/Projects/app --level work
```

## Built-in levels

These are always loaded first. Anything not listed inherits from its nearest listed parent.

| Path | Level | Kind |
|---|---|---|
| `/`, `/boot`, `/etc`, `/usr`, `/opt`, `/srv`, `/var`, `/run`, `/proc`, `/sys`, `/dev` | 0 | system |
| `/var/lib`, `/root`, `/home`, `/run/user` | 0 | private |
| `/media`, `/mnt` | 3 | data |
| `/tmp`, `/var/tmp`, `/dev/shm`, `/dev/tty`, `/dev/pts`, `/dev/ptmx` | 8 | data |
| `/dev/null`, `/dev/zero`, `/dev/full`, `/dev/random`, `/dev/urandom`, `~/Downloads` | 9 | data |

So your whole home folder starts at level 0. Give confined programs a place to work by
lowering the trust of a folder:

```sh
lps level set ~/Projects 3          # your code, for everyday tools
lps level set ~/Sandbox drop        # a scratch folder for untrusted programs
lps level set "/srv/My Site" 5 data # quotes for spaces; sudo for paths outside $HOME
lps level unset ~/Projects
lps level list
```

## Rules files

- System rules: `/etc/lps/levels.conf` (root only).
- Your rules: `~/.config/lps/levels.conf`, for paths inside your home folder only.

One rule per line: `<path> <level or zone> [system|private|data]`. `#` starts a comment,
`~` means your home folder, and paths with spaces go in double quotes. `lps level set`
rewrites the file in one step and keeps your comments.

```
# ~/.config/lps/levels.conf
~/Projects     home
~/Sandbox      9
"~/Shared Docs" 4 data
```

## Marks on single files

A mark lowers the trust of one file without a rule, using the extended attribute
`user.lps.level`. Marks can only make a file *less* trusted than its folder's rule.

```sh
lps level mark ~/bin/tool 9
lps level unmark ~/bin/tool
```

Files your browser saved from the internet (they carry `user.xdg.origin.url`) are
treated as level 9 wherever they are.

## Running programs

```sh
lps run --zone public -- firefox
lps run --level 9 -- ./downloaded-tool
lps run --zone dmz --dry-run -- nginx   # print what it could touch, run nothing
```

`lps run` applies Landlock (files and TCP ports) and seccomp (sockets, terminal
injection, namespaces), then starts the program with `LPS_LEVEL` and `LPS_ZONE` set.
A program already running under LPS can only start others at its own level or less
trusted. It refuses to run a program whose own level forbids running at that level.

## Decisions LPS makes for you

- **Fail closed.** If the kernel lacks Landlock ABI 3, or ABI 4 where a zone limits TCP,
  `lps run` refuses to start the program instead of running it unconfined.
- **No terminal injection.** Every level blocks the `TIOCSTI` and `TIOCLINUX` ioctls, so a
  confined program cannot type commands into your shell.
- **No hidden networks.** Levels 2 to 7 cannot open raw or packet sockets.
- **No escape hatches.** Levels 5 to 9 cannot create namespaces or join others', and get
  Landlock scoping (signals and abstract Unix sockets stay inside) where the kernel has it.
- **Symlinks are never trusted.** Access is granted on real paths only.
- **AI agents have levels too.** Each agent in the supervisor has a level (default 7,
  public). Levels 8 and 9 start with untrusted context and have no `http.get`; a child
  agent can never be more trusted than its parent.

## Limits

- Landlock decides on paths when a file is opened. A hard link to a file in another
  folder gets the rights of the folder it is reached through.
- When a folder has a more restrictive folder inside it, LPS grants the folder's other
  entries one by one. Entries created there after the program starts get the folder's
  shared rights only.
- UDP is not limited by port (Landlock only covers TCP); levels 8 and 9 still have no
  network at all.
- Marks are read by `lps run` (for the program it starts), `lps level show` and
  `lps explain`. Inside a running sandbox, files are judged by rules, not marks.
- Rules protect files from programs started with `lps run` and from agents. They do not
  change what your normal, unconfined shell can do.
- Requires Linux 6.7 or newer for TCP rules (6.2 for file rules only).
